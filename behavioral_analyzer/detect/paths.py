from __future__ import annotations

import ipaddress


def normalize_name(name: str) -> str:
    base = (name or "").strip().replace("\\", "/").split("/")[-1]
    if base.lower().endswith(".exe"):
        base = base[:-4]
    return base.lower()


def name_in(name: str, names: set[str]) -> bool:
    current = normalize_name(name)
    if current in names:
        return True
    for item in names:
        if current.startswith(item) and (
            len(current) == len(item) or current[len(item)] in ".-_"
        ):
            return True
    return False


def split_cmd(cmdline: str) -> list[str]:
    tokens: list[str] = []
    for raw in (cmdline or "").split():
        token = raw.strip().strip('"').strip("'")
        if token and not token.startswith("-"):
            tokens.append(token)
    return tokens


def _norm(path: str) -> str:
    text = (path or "").strip().strip('"').strip("'")
    if text.endswith(" (deleted)"):
        text = text[: -len(" (deleted)")]
    return text.replace("\\", "/").lower().rstrip("/")


def path_is_staging(path: str, prefixes: list[str]) -> bool:
    current = _norm(path)
    if not current:
        return False
    for prefix in prefixes:
        base = _norm(prefix)
        if not base:
            continue
        if current == base or current.startswith(base + "/"):
            return True
    return False


def staging_hit(exe: str, cmdline: str, prefixes: list[str]) -> str:
    if path_is_staging(exe, prefixes):
        return exe
    for token in split_cmd(cmdline):
        if path_is_staging(token, prefixes) and ("/" in token.replace("\\", "/")):
            return token
    return ""


def is_sensitive(path: str, markers: list[str]) -> bool:
    current = (path or "").replace("\\", "/").lower()
    return any(marker in current for marker in markers)


def is_input_path(path: str) -> bool:
    current = (path or "").replace("\\", "/")
    return current.startswith("/dev/input/") or "/dev/input/" in current


def is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def is_global_ip(ip: str) -> bool:
    try:
        return bool(ipaddress.ip_address(ip).is_global)
    except ValueError:
        return False


def remote_endpoints(connections) -> list[str]:
    endpoints: list[str] = []
    for conn in connections:
        if not conn.raddr:
            continue
        endpoints.append(f"{conn.raddr}:{conn.rport}")
    return endpoints
