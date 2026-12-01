"""Locate the supported CLI or atomically install its official platform package."""
import base64
import fcntl
import hashlib
import os
from pathlib import Path
import platform
import shutil
import subprocess
from tempfile import TemporaryDirectory
import time
import urllib.error
import urllib.request

VERSION = "1.6.7"
# dist.integrity of the upstream platform packages on registry.npmjs.org.
INTEGRITY = {
    "darwin-arm64": "hWWj5/pz5pmU2VAlGHIpYFU3AHnVWDDalAs4kmakm6whvtn/LtwKp8W2Oa3LewyCTakcywaYN944dgqF6KglqA==",
    "darwin-x64": "hGTy6bdG8RV5zlz64gHXNjMok1i9AIMxw+JBCVlabfUPZDlMDBn83avctJ5oqLP4wSAr0QFIrnBkE08ksmvYog==",
    "linux-arm64": "C8uVoa8NjTMw34/oXIhiRjCnoXb67BPGRjfLplRkXtlXtNc+aZ4HVWeOv8VrSH0mx8dVqZGvHwGOYXiZWRXrEQ==",
    "linux-x64": "9ar7iSDcTwvPCXzB2UYRfsZ+i+sLSsQ5P03PzXsxZKAekHSfGcHTI+j9fVKdQkKzOh6y7ZUxRnCQtADcLoHn5A==",
}


def cli_environment(workspace, private_home):
    # Never resolve helpers from the audited project or a relative PATH entry.
    path = [p for p in os.get_exec_path() if os.path.isabs(p) and not Path(p).resolve().is_relative_to(workspace)]
    return {"PATH": os.pathsep.join(path), "HOME": str(private_home), "LC_ALL": "C", "CI": "1",
            "CODEGRAPH_TELEMETRY": "0", "DO_NOT_TRACK": "1", "CODEGRAPH_NO_DAEMON": "1", "NO_COLOR": "1"}


def supported(cli, env):
    try:
        result = subprocess.run([cli, "--version"], cwd=env["HOME"], env=env, capture_output=True,
                                stdin=subprocess.DEVNULL, timeout=10)
        return result.returncode == 0 and result.stdout.strip() == VERSION.encode()
    except (OSError, subprocess.TimeoutExpired):
        return False


def download_bundle(target, archive, check):
    name = "codegraph-" + target
    url = f"https://registry.npmjs.org/@colbymchenry/{name}/-/{name}-{VERSION}.tgz"
    digest = hashlib.sha512()
    try:
        with urllib.request.urlopen(url, timeout=45) as remote, archive.open("xb") as stream:
            while chunk := remote.read(256 * 1024):
                check()
                if stream.tell() + len(chunk) > 96 * 1024 * 1024:
                    raise ValueError("CodeGraph platform download exceeded its size limit")
                stream.write(chunk)
                digest.update(chunk)
    except (OSError, urllib.error.URLError) as error:
        raise ValueError(f"CodeGraph download failed. Check registry.npmjs.org connectivity or install CodeGraph {VERSION} on PATH.") from error
    if digest.digest() != base64.b64decode(INTEGRITY[target]):
        raise ValueError("CodeGraph package integrity check failed")


def ensure_cli(workspace, env, check):
    existing = shutil.which("codegraph", path=env["PATH"])
    if existing and not Path(existing).resolve().is_relative_to(workspace) and supported(existing, env):
        return Path(existing)
    arch = {"aarch64": "arm64", "x86_64": "x64"}.get(platform.machine().lower(), platform.machine().lower())
    target = f"{platform.system().lower()}-{arch}"
    if target not in INTEGRITY:
        raise ValueError(f"CodeGraph {VERSION} requires a supported macOS or Linux x64/arm64 runtime")
    base = Path.home() / ".local/share/mettle/codegraph"
    base.mkdir(mode=0o700, exist_ok=True, parents=True)
    dest = base / f"{VERSION}-{target}"
    binary = dest / "bin/codegraph"
    with (base / ".install.lock").open("a") as lock:
        while True:
            check()
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(0.25)
        check()
        if dest.exists():
            if supported(binary, env):
                return binary
            raise ValueError(f"Managed CodeGraph {VERSION} is damaged. Remove its version directory and retry.")
        with TemporaryDirectory(prefix=".install-", dir=base) as staging:
            root = Path(staging)
            archive = root / "bundle.tgz"
            download_bundle(target, archive, check)
            # Only extract the exact, publisher-pinned archive verified above.
            subprocess.run(["tar", "-xzf", str(archive)], check=True, cwd=root, env=env,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
            if not supported(root / "package/bin/codegraph", env):
                raise ValueError("Downloaded CodeGraph could not run on this system")
            check()
            (root / "package").rename(dest)
    return binary
