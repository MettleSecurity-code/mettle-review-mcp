"""Report vocabulary, URL normalization and output redaction."""
import ipaddress
import re
from urllib.parse import quote, unquote, urlsplit

MAX_BYTES = 2 * 1024 * 1024
SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("confirmed", "probable", "unconfirmed")
STATUSES = ("open", "remediated", "accepted-risk")
CHECK_STATUSES = ("pending", "running", "passed", "finding", "skipped", "error")


def fail(message):
    raise ValueError(message)


def target(value, scope=False):
    if not isinstance(value, str) or re.search(r"[\s\\\x00-\x1f\x7f]", value):
        fail("URL contains whitespace, controls or backslashes")
    parsed = urlsplit(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or "@" in parsed.netloc:
        fail("Use an explicit HTTP(S) URL without embedded credentials")
    if scope and (parsed.query or parsed.fragment):
        fail("Scope URLs must not contain queries or fragments")
    host = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    if "%" in host:
        fail("IPv6 zone identifiers are unsupported")
    try:
        address = ipaddress.ip_address(host)
        host = f"[{address.compressed}]" if address.version == 6 else str(address)
    except ValueError:
        labels = host.split(".")
        if len(host) > 253 or re.fullmatch(r"[0-9.]+", host) or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in labels
        ):
            fail("Ambiguous or invalid hostname")
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    if not 1 <= port <= 65535:
        fail("Invalid port")
    suffix = "" if port == (443 if parsed.scheme == "https" else 80) else f":{port}"
    origin = f"{parsed.scheme}://{host}{suffix}"
    path = parsed.path or "/"
    if re.search(r"%(?![0-9a-fA-F]{2})", path):
        fail("Malformed path encoding")
    for _ in range(4):
        decoded = unquote(path, errors="strict")
        if decoded == path:
            break
        path = decoded
    if "%" in path or re.search(r"[\\;?#\x00-\x1f\x7f]", path) or "//" in path:
        fail("Ambiguous path encoding")
    if not path.startswith("/") or any(part in (".", "..") for part in path.split("/")):
        fail("Dot-segment paths are unsupported")
    return {"origin": origin, "path": path.rstrip("/") or "/"}


def redact(value, *, keep_lines=False):
    def substitute(pattern, replacement, text, flags=0):
        if not keep_lines:
            return re.sub(pattern, replacement, text, flags=flags)

        def replace(match):
            masked = match.expand(replacement)
            return masked + "\n" * (match[0].count("\n") - masked.count("\n"))

        return re.sub(pattern, replace, text, flags=flags)

    value = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)
    value = substitute(r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----",
                       "[REDACTED PRIVATE KEY]", value, flags=re.S)
    value = re.sub(r"(?im)^([^\S\n]*(?:authorization|proxy-authorization|cookie|set-cookie)[^\S\n]*:).*$",
                   r"\1 [REDACTED]", value)
    value = substitute(
        r"(?i)([\"']?(?:password|passwd|secret|client_secret|api[_-]?key|access[_-]?token|refresh[_-]?token|token)[\"']?\s*[:=]\s*)"
        r"(?:\"[^\"]*\"|'[^']*'|[^\s,;}]+)", r"\1[REDACTED]", value)
    value = re.sub(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b", "[REDACTED JWT]", value)
    value = re.sub(r"\b(?:AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b",
                   "[REDACTED TOKEN]", value)

    def url(match):
        try:
            parsed = target(match.group(0))
            parts = parsed["path"].split("/")
            hide_next = False
            for i, part in enumerate(parts):
                original = part
                if (hide_next or len(part) >= 32) and not re.fullmatch(r"\{[A-Za-z0-9_.-]+\}", part):
                    parts[i] = "[REDACTED]"
                hide_next = original.lower() in ("reset", "invite", "token", "secret", "verify")
            return parsed["origin"] + quote("/".join(parts), safe="/:@-._~[]{}")
        except (ValueError, UnicodeError):
            return "[REDACTED URL]"

    return re.sub(r"https?://[^\s<>\"']+", url, value)


def sanitize(value):
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [sanitize(item) for item in value]
    if isinstance(value, dict):
        return {key: sanitize(item) for key, item in value.items()}
    return value
