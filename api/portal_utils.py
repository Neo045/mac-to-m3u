"""Shared, conservative Stalker/Ministra portal and stream URL helpers.

The module intentionally returns an empty URL for unresolved placeholders or
malformed commands; it never exports localhost URLs as playable streams.
"""
import json
import re
import time
from urllib.parse import urlencode, urlsplit, urlunsplit, urljoin
import urllib.request


def build_headers(mac, token=""):
    headers = {
        "User-Agent": ("Mozilla/5.0 (QtEmbedded; U; Linux; C) AppleWebKit/533.3 "
                       "(KHTML, like Gecko) MAG200 stbapp ver: 2 rev: 250 Safari/533.3"),
        "X-User-Agent": "Model: MAG200; Link: Ethernet",
        "Cookie": f"mac={mac}; stb_lang=en; timezone=Europe/London",
        "Accept": "*/*",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def http_get(url, headers, timeout=20):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        raw = response.read()
    stripped = raw.lstrip()
    if stripped[:9].lower().startswith((b"<!doctype", b"<html")):
        raise ValueError("Portal returned HTML instead of JSON (wrong endpoint, blocked MAC, or portal restriction).")
    try:
        data = json.loads(raw.decode("utf-8-sig", errors="strict"))
    except Exception as exc:
        raise ValueError("Portal response is not valid JSON.") from exc
    if not isinstance(data, dict):
        raise ValueError("Portal returned an unexpected JSON structure.")
    return data


def _candidate_endpoints(raw_portal):
    parsed = urlsplit(raw_portal.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Portal URL must start with http:// or https:// and include a host.")
    origin = f"{parsed.scheme}://{parsed.netloc}"
    path = parsed.path or ""
    if path.lower().endswith(("/portal.php", "/load.php")):
        return [urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))]
    if path.lower().endswith("index.html"):
        path = path.rsplit("/", 1)[0]
    path = path.rstrip("/")

    candidates = []
    def add(p):
        p = "/" + p.strip("/") if p.strip("/") else "/portal.php"
        full = origin + p
        if full not in candidates:
            candidates.append(full)

    # Honor the supplied directory first, then try common Ministra layouts.
    if path:
        add(path + "/portal.php")
        add(path + "/server/load.php")
        if path.endswith("/c"):
            prefix = path[:-2]
            add(prefix + "/stalker_portal/c/portal.php")
            add(prefix + "/stalker_portal/server/load.php")
        if path.endswith("/stalker_portal"):
            add(path + "/c/portal.php")
            add(path + "/server/load.php")
    add("/portal.php")
    add("/c/portal.php")
    add("/stalker_portal/c/portal.php")
    add("/server/load.php")
    add("/stalker_portal/server/load.php")
    add("/stalker_portal/portal.php")
    return candidates


def portal_url(endpoint, action, **params):
    params["action"] = action
    endpoint = endpoint.rstrip("/")
    if not endpoint.lower().endswith(("/portal.php", "/load.php")):
        endpoint += "/portal.php"
    return endpoint + "?" + urlencode(params)


def resolve_and_handshake(raw_portal, mac):
    """Probe common portal script locations and return (token, exact endpoint)."""
    errors = []
    for endpoint in _candidate_endpoints(raw_portal):
        try:
            url = portal_url(endpoint, "handshake", type="stb", prehash=0)
            data = http_get(url, build_headers(mac), timeout=8)
            js = data.get("js")
            token = (js.get("token") if isinstance(js, dict) else None) or data.get("token")
            if token:
                return str(token), endpoint
            errors.append(f"{endpoint}: handshake returned no token")
        except Exception as exc:
            errors.append(f"{endpoint}: {str(exc)[:120]}")
    # Keep diagnostics short and useful; don't leak auth headers or tokens.
    raise RuntimeError("No supported Stalker endpoint completed handshake. " + " | ".join(errors[:4]))


def _unwrap_command(value):
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in ("cmd", "url", "stream_url", "play_url", "link"):
            candidate = value.get(key)
            if isinstance(candidate, (str, dict)):
                result = _unwrap_command(candidate)
                if result:
                    return result
        for key in ("js", "data", "result"):
            if key in value:
                result = _unwrap_command(value[key])
                if result:
                    return result
    return ""


def clean_cmd(command, portal_endpoint=""):
    """Extract a valid playable URL from a Stalker command/response value."""
    if not isinstance(command, str):
        command = _unwrap_command(command)
    candidate = (command or "").strip().strip("\"'")
    if not candidate:
        return ""
    candidate = re.sub(r"^(?:ffmpeg|ffrt\d*|auto)\s+", "", candidate, flags=re.I).strip()
    # Some middleware wraps the URL with whitespace or a trailing control token.
    candidate = candidate.split("\r", 1)[0].split("\n", 1)[0].strip().strip("\"'")
    if not candidate:
        return ""

    parsed = urlsplit(candidate)
    if parsed.scheme.lower() in ("http", "https", "rtsp", "rtmp", "udp") and parsed.netloc:
        host = (parsed.hostname or "").lower()
        if host in ("localhost", "127.0.0.1", "::1"):
            return ""
        return candidate

    # Relative play paths are legitimate on some portals; resolve against host only.
    if candidate.startswith("/") and portal_endpoint:
        p = urlsplit(portal_endpoint)
        origin = f"{p.scheme}://{p.netloc}/"
        resolved = urljoin(origin, candidate)
        rp = urlsplit(resolved)
        if rp.hostname and rp.hostname.lower() not in ("localhost", "127.0.0.1", "::1"):
            return resolved
    return ""


def create_link(endpoint, mac, token, command, media_type="itv"):
    """Resolve one channel command. Query encoding is performed exactly once."""
    if not command:
        return ""
    params = {
        "type": media_type or "itv",
        "cmd": command,
        "forced_storage": "undefined",
        "fav": 0,
        "disable_ad": 0,
        "download": 0,
        "JsHttpRequest": f"{int(time.time() * 1000)}-xml",
    }
    try:
        data = http_get(portal_url(endpoint, "create_link", **params),
                        build_headers(mac, token), timeout=18)
        raw = _unwrap_command(data)
        return clean_cmd(raw, endpoint)
    except Exception:
        return ""
