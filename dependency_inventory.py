"""Inventory resolved packages from local npm v2/v3 lockfiles."""
import json
import re


def npm_packages(raw):
    try:
        lock = json.loads(raw)
    except (ValueError, RecursionError):
        raise ValueError('invalid npm lockfile') from None
    if (not isinstance(lock, dict) or lock.get('lockfileVersion') not in (2, 3)
            or not isinstance(lock.get('packages'), dict)):
        raise ValueError('unsupported npm lockfile format')
    packages = set()
    skipped = 0
    for location, item in lock['packages'].items():
        if not location:
            continue  # The root entry describes the project.
        prefix, token, name = location.rpartition('node_modules/')
        if not token or (prefix and not prefix.endswith('/')):
            skipped += 1
            continue
        version = item.get('version') if isinstance(item, dict) else None
        name = item.get('name', name) if isinstance(item, dict) else name
        if (not isinstance(name, str) or not re.fullmatch(r'(?:@[\w.-]+/)?[\w.-]{1,214}', name, re.ASCII)
                or not isinstance(version, str) or not re.fullmatch(r'[0-9][0-9A-Za-z.+-]{0,127}', version)):
            skipped += 1
            continue
        packages.add((name, version))
    return sorted(packages), skipped
