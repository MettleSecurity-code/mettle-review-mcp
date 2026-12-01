"""Session-local CodeGraph index of the grant's eligible source files."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory, TemporaryFile
from threading import Event, Lock

from audit_workspace import TOTAL_BYTES, issues_from, read_source
from codegraph_runtime import VERSION, cli_environment, ensure_cli
from report_values import redact


class CodeGraphSession:
    def __init__(self, audit):
        self.audit = audit
        self.pool = ThreadPoolExecutor(max_workers=1)
        self.lock = Lock()
        self.closing = Event()
        self.future = None
        self.temp = None

    def close(self):
        self.closing.set()
        self.pool.shutdown(wait=True)
        if self.temp:
            self.temp.cleanup()

    def check(self):
        if self.closing.is_set():
            raise ValueError("CodeGraph session closed")
        self.audit.grant.check()

    def prepare(self):
        self.check()
        with self.lock:
            if self.future is None:
                self.future = self.pool.submit(self._build)
            future = self.future
        try:
            result = future.result(timeout=3)
        except FutureTimeout:
            self.check()
            return {"status": "preparing", "version": VERSION, "copied_files": None, "indexed_files": None,
                    "coverage_gaps": []}
        self.check()
        return result

    def require_ready(self):
        self.check()
        if self.future is None or not self.future.done():
            raise ValueError("Call prepare_code_graph until it returns ready")
        self.future.result()

    def _run(self, args, *, as_json=False):
        self.check()
        with TemporaryFile() as stdout:
            try:
                result = subprocess.run([self.cli, *args], env=self.env, cwd=self.project, stdin=subprocess.DEVNULL,
                                        stdout=stdout, stderr=subprocess.DEVNULL, timeout=180)
            except (OSError, subprocess.TimeoutExpired) as error:
                raise ValueError(f"CodeGraph {args[0]} could not complete") from error
            self.check()
            if result.returncode:
                raise ValueError(f"CodeGraph {args[0]} failed (exit {result.returncode}). Check the runtime and reconnect.")
            if not as_json:
                return
            if stdout.tell() > 8 * 1024 * 1024:
                raise ValueError("CodeGraph output exceeded the limit. Narrow the symbol or file.")
            stdout.seek(0)
            output = stdout.read()
        # In 1.6.7 both commands print a brief human message for an empty result, even with --json.
        if args[0] == "files" and output.strip().endswith(
                (b'No files indexed. Run "codegraph index" first.', b"No files found matching the criteria.")):
            return []
        if args[0] in ("callers", "callees") and b"not found" in output and not output.lstrip().startswith(b"{"):
            return {args[0]: [], "targets": [], "total": 0}
        try:
            return json.loads(output)
        except (ValueError, RecursionError) as error:
            raise ValueError(f"Invalid CodeGraph {args[0]} response") from error

    def _build(self):
        self.temp = TemporaryDirectory(prefix=".mettle-graph-")
        try:
            root = Path(self.temp.name)
            home = root / "home"
            home.mkdir()
            self.project = root / "project"
            self.project.mkdir()
            scope = Path(self.audit.grant.data["workspace"])
            self.env = cli_environment(scope, home)
            self.cli = ensure_cli(scope, self.env, self.check)
            paths, gaps = self.audit.source_inventory
            self.hashes = {}
            skipped = Counter()
            size = 0
            for name in paths:
                self.check()
                try:
                    raw = read_source(self.audit.root, name)
                    raw.decode("utf-8-sig")
                    if b"\0" in raw:
                        raise ValueError
                except (ValueError, OSError):
                    skipped["unavailable or non-text source files"] += 1
                    continue
                if size + len(raw) > TOTAL_BYTES:
                    skipped["files outside the graph byte budget"] += 1
                    continue
                size += len(raw)
                path = self.project / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw)
                self.hashes[name] = hashlib.sha256(raw).hexdigest()
            self._run(["init", "--yes", "--local-only"])
            files = self._run(["files", "--json"], as_json=True)
            indexed = {row["path"] for row in files if row.get("path") in self.hashes}
            if not self.hashes:
                skipped["no eligible source files copied"] += 1
            absent = len(self.hashes.keys() - indexed)
            if absent:
                skipped["copied files absent from the CodeGraph index"] += absent
            errors = sum(bool(row.get("errors")) for row in files if row.get("path") in indexed)
            if errors:
                skipped["indexed files with parser diagnostics"] += errors
            return {"status": "ready", "version": VERSION, "copied_files": len(self.hashes), "indexed_files": len(indexed),
                    "coverage_gaps": [*gaps, *issues_from(skipped)]}
        except Exception:
            self.temp.cleanup()
            raise

    def source(self, path, offset, expected_sha256):
        self.require_ready()
        sha = self.hashes.get(path)
        if sha is None:
            raise ValueError("File was not included in this CodeGraph snapshot")
        if expected_sha256 is not None and expected_sha256 != sha:
            raise ValueError("Digest differs from the CodeGraph snapshot")
        try:
            return self.audit.read_source_file(path, offset, sha)
        except ValueError as error:
            if "revision changed" in str(error):
                raise ValueError("Workspace file changed after indexing. Reconnect to rebuild the graph.") from None
            raise

    def query(self, relation, symbol, file, limit):
        self.require_ready()
        if not symbol.strip() or len(symbol) > 200 or not symbol.isprintable() or not 1 <= limit <= 50:
            raise ValueError("Use a printable symbol of 1–200 characters and limit of 1–50")
        if file is not None and (relation == "search" or file not in self.hashes):
            raise ValueError("Use an indexed source path to narrow callers or callees")
        command = {"search": "query", "callers": "callers", "callees": "callees"}[relation]
        args = [command, "--json", "--limit", str(limit)]
        if file is not None:
            args.extend(["--file", file])
        result = self._run([*args, "--", symbol], as_json=True)

        def locations(nodes, *, include_calls=False):
            rows = []
            for node in nodes:
                path = node["filePath"]
                if path in self.hashes:
                    rows.append({"name": redact(node["name"])[:240], "kind": node["kind"], "path": path,
                                 "line": node["startLine"], "sha256": self.hashes[path],
                                 "call_lines": node.get("lines", [])[:50] if include_calls else []})
            return rows

        if relation == "search":
            rows = locations(item["node"] for item in result)
            return {"matches": rows, "definitions": [], "ambiguous": False, "limit_reached": len(rows) == limit}
        # Upstream falls back to all definitions on a missing --file match. Enforce the caller's exact file.
        groups = [g for g in result.get("definitions", []) if file is None or g["definition"]["filePath"] == file]
        definitions = locations(g["definition"] for g in groups)
        nodes = {n["id"]: n for group in groups for n in group[relation]}
        rows = locations(nodes.values(), include_calls=relation == "callers")
        return {"matches": rows[:limit], "definitions": definitions[:limit], "ambiguous": len(definitions) > 1,
                "limit_reached": len(rows) > limit or len(definitions) > limit or any(g["truncated"] for g in groups)}
