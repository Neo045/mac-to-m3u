"""
api/convert.py  —  Vercel serverless function.

POST /api/convert
  Body (JSON):
    portal      : str   required  http://HOST:PORT
    mac         : str   required  00:1A:79:XX:XX:XX
    types       : list  optional  ["live","vod","series"]  default ["live"]
    maxPages    : int   internal safety ceiling (automatic pagination by default)
    epgUrl      : str   optional
    format      : str   optional  "m3u" | "json"           default "m3u"
    skipKnown   : str   optional  existing M3U text; channels whose URLs already
                                  appear in it will be omitted (diff / recheck mode)

Response modes
  format=m3u  (default) — buffered M3U file download, backward-compatible.
  format=json           — NDJSON stream; one JSON object per line.

NDJSON event types (format=json)
  {"event":"meta",     "portal":…, "types":…, "maxPages":…, "epgUrl":…, "knownUrls":N}
  {"event":"profile",  "profile":{…}}
  {"event":"channel",  "count":N, "channel":{name,logo,group,number,stream_url,
                                             epg_id,raw_cmd,uncheckable,stream_type,media_type}}
  {"event":"progress", "scope":"live"|"vod"|"series", "page":N,
                        "count":N, "typeCount":N, "estimatedTotal":N,
                        "done":true|false}
  {"event":"error",    "scope":…, "message":…, "page":N}
  {"event":"done",     "total":N, "errors":[…], "profile":{…}, "epgUrl":"…"}
"""

from http.server import BaseHTTPRequestHandler
import json, hashlib, re, time
from concurrent.futures import ThreadPoolExecutor
import urllib.request, urllib.parse, urllib.error
from urllib.parse import urlencode

try:
    from .portal_utils import (build_headers as _shared_headers, http_get as _shared_http_get,
        portal_url as _shared_portal_url, resolve_and_handshake as _resolve_and_handshake,
        clean_cmd as _shared_clean_cmd, create_link as _shared_create_link)
except ImportError:
    from portal_utils import (build_headers as _shared_headers, http_get as _shared_http_get,
        portal_url as _shared_portal_url, resolve_and_handshake as _resolve_and_handshake,
        clean_cmd as _shared_clean_cmd, create_link as _shared_create_link)


# ── Stream-type classification ─────────────────────────────────────────────────
STREAM_TYPE_MAP = {
    '.m3u8': 'video', '.m3u': 'video', '.ts': 'video', '.mp4': 'video',
    '.avi': 'video', '.mkv': 'video', '.flv': 'video',
    '.mp3': 'audio', '.aac': 'audio', '.pls': 'audio', '.ogg': 'audio',
    '/stream': 'audio', '/radio/': 'audio',
}

def classify_stream_type(url: str) -> str:
    low = url.lower().split('?')[0]
    for pat, typ in STREAM_TYPE_MAP.items():
        if pat in low:
            return typ
    return 'video'


def sanitize_url(url: str) -> str:
    """Strip ad-injected query params from .m3u8 URLs."""
    try:
        idx = url.find('.m3u8?')
        if idx != -1:
            qs = url[idx + 6:].lower()
            if any(kw in qs for kw in ['ads.', 'ad=', 'adv=', 'vast=', 'ima=']):
                return url[:idx + 6].rstrip('?')
    except Exception:
        pass
    return url


def is_uncheckable(url: str) -> bool:
    UNCHECKABLE_KEYWORDS = ['token', 'auth', 'login', 'key', 'signature', 'drm']
    if len(url) > 250:
        return True
    low = url.lower()
    return any(kw in low for kw in UNCHECKABLE_KEYWORDS)


# ── M3U helpers ────────────────────────────────────────────────────────────────

def extract_known_urls(m3u_text: str) -> set:
    if not m3u_text:
        return set()
    return {line.strip() for line in m3u_text.splitlines()
            if line.strip() and not line.strip().startswith('#')}


# ── Stalker portal helpers ─────────────────────────────────────────────────────

def mac_to_serial(mac):
    return hashlib.md5(mac.replace(":", "").upper().encode()).hexdigest()[:13].upper()

def mac_to_device_id(mac):
    return hashlib.sha256(mac.replace(":", "").upper().encode()).hexdigest()[:64].upper()

def mac_to_signature(mac):
    return hashlib.sha256((mac.replace(":", "").upper() + "stalker").encode()).hexdigest()[:64].upper()

def build_headers(mac, token=""):
    h = {
        "User-Agent": ("Mozilla/5.0 (QtEmbedded; U; Linux; C) AppleWebKit/533.3 "
                       "(KHTML, like Gecko) MAG200 stbapp ver: 2 rev: 250 Safari/533.3"),
        "X-User-Agent": "Model: MAG200; Link: Ethernet",
        "Cookie": f"mac={mac}; stb_lang=en; timezone=Europe/London",
        "Accept": "*/*",
    }
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h

def portal_url(base, action, **params):
    params["action"] = action
    return f"{base.rstrip('/')}/portal.php?{urlencode(params)}"

def http_get(url, headers, timeout=20):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))

def handshake(base, mac):
    data = http_get(portal_url(base, "handshake", type="stb", prehash=0), build_headers(mac))
    token = data.get("js", {}).get("token") or data.get("token")
    if not token:
        raise RuntimeError("No token in handshake response")
    return token

def get_profile(base, mac, token):
    url = portal_url(base, "get_profile",
        hd=1, ver="ImageDescription: 0.2.18-r14-pub-250;",
        num_banks=2, sn=mac_to_serial(mac), stb_type="MAG200",
        image_version=218, video_out="hdmi",
        device_id=mac_to_device_id(mac), device_id2=mac_to_device_id(mac),
        signature=mac_to_signature(mac), auth_second_step=1,
        hw_version="1.7-BD-00", not_valid_token=0,
        client_type="STB", hw_version_2=mac_to_serial(mac))
    return http_get(url, build_headers(mac, token)).get("js", {})

def fetch_genres(base, mac, token, media_type):
    action = "get_genres" if media_type == "live" else "get_categories"
    t = {"live": "itv", "vod": "vod", "series": "series"}.get(media_type, "itv")
    try:
        data = http_get(portal_url(base, action, type=t), build_headers(mac, token))
        js = data.get("js") or []
        if isinstance(js, dict):
            js = list(js.values())
        return {str(g.get("id", "")): (g.get("title") or g.get("name", "")).strip()
                for g in js if g.get("id")}
    except Exception:
        return {}

def clean_cmd(cmd):
    """Strip ffmpeg/auto prefix; return a plain URL or empty string."""
    if not cmd:
        return ""
    cmd = cmd.strip()
    if re.match(r'^https?://', cmd) or cmd.startswith("rtsp://"):
        candidate = cmd
    else:
        m = re.match(r'^(?:ffmpeg|auto|ffrt)\s+(https?://\S+|rtsp://\S+)', cmd, re.I)
        candidate = m.group(1) if m else cmd
    if re.match(r'^https?://(?:localhost|127\.0\.0\.1)(?::\d+)?/ch/', candidate, re.I):
        return ""
    if re.match(r'^(?:https?://|rtsp://)', candidate, re.I):
        return sanitize_url(candidate)
    return candidate

def fetch_page(base, mac, token, media_type, page, genre="*"):
    t = {"live": "itv", "vod": "vod", "series": "series"}.get(media_type, "itv")
    url = portal_url(base, "get_ordered_list",
        type=t, genre=(str(genre) if genre not in (None, "", "*") else "*"),
        force_ch_link_check=0, fav=0, sortby="number", hd=0,
        p=page, JsHttpRequest=f"{int(time.time() * 1000)}-xml")
    js = http_get(url, build_headers(mac, token)).get("js", {})
    if isinstance(js, list):
        return js, len(js)
    data  = js.get("data") or []
    total = int(js.get("total_items") or js.get("total") or 0)
    return data, total

def create_link(base, mac, token, cmd):
    try:
        url = portal_url(base, "create_link", type="itv",
                         cmd=cmd,
                         JsHttpRequest=f"{int(time.time() * 1000)}-xml")
        raw = http_get(url, build_headers(mac, token)).get("js", {}).get("cmd", "")
        return clean_cmd(raw)
    except Exception:
        return ""

def build_channel(ch, genres, media_type, base, mac, token, known_urls, fallback_number, resolve_link=True):
    """Normalize one raw portal channel dict into our schema.
    Returns None if the channel should be skipped (already in known_urls).
    """
    genre_id = str(ch.get("tv_genre_id") or ch.get("category_id") or "")
    raw_cmd  = ch.get("cmd") or ""
    stream   = clean_cmd(raw_cmd)

    if resolve_link and not stream and raw_cmd and media_type == "live":
        stream = create_link(base, mac, token, raw_cmd)

    if stream and stream in known_urls:
        return None

    return {
        "name":        (ch.get("name") or ch.get("title") or "Unknown").strip(),
        "logo":        ch.get("logo") or ch.get("screenshot_uri") or "",
        "group":       genres.get(genre_id, "Uncategorized"),
        "number":      ch.get("number") or ch.get("ch_number") or fallback_number,
        "stream_url":  stream,
        "epg_id":      ch.get("xmltv_id") or ch.get("tvg_id") or "",
        "raw_cmd":     raw_cmd,
        "uncheckable": is_uncheckable(stream) if stream else False,
        "stream_type": classify_stream_type(stream or raw_cmd or ""),
        "media_type":  media_type,
    }

def build_channels_batch(items, genres, media_type, base, mac, token, known_urls, start_number):
    """Resolve required channel links concurrently with a bounded worker pool."""
    built_items, pending = [], []
    for offset, ch in enumerate(items):
        built = build_channel(ch, genres, media_type, base, mac, token, known_urls,
                              start_number + offset, resolve_link=False)
        if built is None:
            continue
        built_items.append(built)
        if media_type == "live" and not built.get("stream_url") and (ch.get("cmd") or ""):
            pending.append((len(built_items) - 1, ch.get("cmd") or ""))
    if pending:
        with ThreadPoolExecutor(max_workers=min(8, len(pending))) as pool:
            futures = {pool.submit(create_link, base, mac, token, cmd): idx for idx, cmd in pending}
            for future, idx in futures.items():
                try:
                    url = future.result()
                except Exception:
                    url = ""
                if url:
                    built_items[idx]["stream_url"] = url
                    built_items[idx]["uncheckable"] = is_uncheckable(url)
                    built_items[idx]["stream_type"] = classify_stream_type(url)
    return [ch for ch in built_items if not ch.get("stream_url") or ch["stream_url"] not in known_urls]


def fetch_all(base, mac, token, media_type, max_pages=50, known_urls=None, genre="*"):
    """Buffered fetch — used by format=m3u path."""
    genres     = fetch_genres(base, mac, token, media_type)
    channels, seen, total = [], set(), None
    known_urls = known_urls or set()

    # Auto-paginate until the portal returns an empty page. max_pages is retained
    # only as a hard safety ceiling for malformed portals that never terminate.
    page = 1
    page_limit = max(1, min(int(max_pages or 10000), 10000))
    while page <= page_limit:
        try:
            items, total_items = fetch_page(base, mac, token, media_type, page, genre)
        except Exception:
            break
        if total is None and total_items:
            total = total_items
        if not items:
            break
        unique_items = []
        for ch in items:
            cid = str(ch.get("id", "") or ch.get("cmd", ""))
            if cid in seen:
                continue
            seen.add(cid)
            unique_items.append(ch)
        channels.extend(build_channels_batch(unique_items, genres, media_type, base, mac, token,
                                             known_urls, len(channels) + 1))
        page += 1

    return channels

def build_m3u(channels, epg_url=""):
    lines = [f'#EXTM3U url-tvg="{epg_url}"' if epg_url else "#EXTM3U"]
    for ch in channels:
        url = ch.get("stream_url") or ""
        if not url:
            continue
        name  = ch["name"]
        stype = classify_stream_type(url)
        # Probe/auth status must not overwrite the portal's real category.
        # "uncheckable" only means a HEAD probe cannot verify the stream.
        group = ch.get("group") or "Uncategorized"
        lines.append(
            f'#EXTINF:-1 tvg-id="{ch["epg_id"]}" tvg-name="{name}" '
            f'tvg-logo="{ch["logo"]}" group-title="{group}" '
            f'tvg-chno="{ch["number"]}" tvg-type="{stype}",{name}'
        )
        lines.append(url)
    return "\n".join(lines) + "\n"


# ── Vercel handler ─────────────────────────────────────────────────────────────

# Use one tested protocol implementation across inspection and conversion.
build_headers = _shared_headers
http_get = _shared_http_get
portal_url = _shared_portal_url
clean_cmd = _shared_clean_cmd
create_link = _shared_create_link

class handler(BaseHTTPRequestHandler):

    def log_message(self, *a): pass

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def send_json(self, status, data):
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def send_m3u(self, content):
        body = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/x-mpegurl; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="playlist.m3u"')
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    # ── NDJSON streaming helpers ───────────────────────────────────────────────

    def start_ndjson(self):
        """Send streaming response headers — no Content-Length."""
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-transform")
        self.send_header("X-Accel-Buffering", "no")  # disable nginx proxy buffering
        self._cors()
        self.end_headers()

    def emit(self, payload: dict):
        """Write one NDJSON line and flush immediately."""
        line = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        self.wfile.write(line)
        self.wfile.flush()

    # ── HTTP verbs ─────────────────────────────────────────────────────────────

    def do_OPTIONS(self):
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_POST(self):
        try:
            length  = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length))
        except Exception:
            return self.send_json(400, {"error": "Invalid JSON body"})

        portal     = (payload.get("portal")    or "").strip().rstrip("/")
        mac        = (payload.get("mac")       or "").strip()
        types      = payload.get("types")      or ["live"]
        # Automatic pagination; 10,000 is a safety ceiling, not a user-facing cap.
        max_pgs    = 10000
        epg_url    = (payload.get("epgUrl")    or "").strip()
        fmt        = (payload.get("format")    or "m3u").lower()
        skip_known = (payload.get("skipKnown") or "").strip()
        category_ids = payload.get("categoryIds") or []
        # Backward compatibility with the former single-category request.
        if not category_ids and payload.get("categoryId"):
            category_ids = [{"id": payload.get("categoryId"), "mediaType": payload.get("categoryType") or ""}]
        if not isinstance(category_ids, list):
            category_ids = []
        category_ids = [c for c in category_ids if isinstance(c, dict) and c.get("id") not in (None, "")]
        categories_by_type = {}
        for category in category_ids:
            categories_by_type.setdefault(str(category.get("mediaType") or ""), []).append(str(category.get("id")))

        if not portal or not mac:
            return self.send_json(400, {"error": "Missing required fields: portal, mac"})
        if not re.match(r'^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$', mac):
            return self.send_json(400, {"error": f"Invalid MAC: {mac}"})

        known_urls = extract_known_urls(skip_known)

        try:
            token, portal = _resolve_and_handshake(portal, mac)
        except Exception as e:
            return self.send_json(502, {"error": f"Handshake failed: {e}"})

        if fmt == "categories":
            # Return the category list immediately. Counting every group here
            # made the whole Load Categories request wait on dozens of portal
            # requests and could leave the UI stuck on "Loading…".
            requested_types = payload.get("types") or ["live"]
            categories = []
            for mt in requested_types:
                try:
                    action = "get_genres" if mt == "live" else "get_categories"
                    portal_type = {"live": "itv", "vod": "vod", "series": "series"}.get(mt, "itv")
                    raw = http_get(portal_url(portal, action, type=portal_type), build_headers(mac, token)).get("js") or []
                    if isinstance(raw, dict):
                        raw = list(raw.values())
                    for item in raw:
                        if isinstance(item, dict) and item.get("id") is not None:
                            categories.append({"id": str(item.get("id")), "name": str(item.get("title") or item.get("name") or "Untitled"), "mediaType": mt})
                except Exception:
                    continue
            return self.send_json(200, {"ok": True, "categories": categories})

        if fmt == "category_counts":
            requested = payload.get("categories") or []
            requested = [c for c in requested if isinstance(c, dict) and c.get("id") is not None]
            def _group_count(category):
                try:
                    _items, total = fetch_page(portal, mac, token,
                                               category.get("mediaType") or "live", 1,
                                               category.get("id"))
                    return str(category.get("id")), category.get("mediaType"), (int(total) if total is not None else None)
                except Exception:
                    return str(category.get("id")), category.get("mediaType"), None
            counts = {}
            if requested:
                with ThreadPoolExecutor(max_workers=min(6, len(requested))) as pool:
                    for cid, mt, count in pool.map(_group_count, requested):
                        counts[f"{mt}::{cid}"] = count
            return self.send_json(200, {"ok": True, "counts": counts})

        profile = {}
        try:
            profile = get_profile(portal, mac, token)
        except Exception:
            pass

        # ── format=m3u  (buffered, backward-compatible) ────────────────────────
        if fmt != "json":
            all_channels, errors = [], []
            for t in types:
                try:
                    selected_ids = categories_by_type.get(t, [])
                    if selected_ids:
                        for selected_id in selected_ids:
                            all_channels.extend(fetch_all(portal, mac, token, t, max_pgs, known_urls, selected_id))
                    else:
                        all_channels.extend(fetch_all(portal, mac, token, t, max_pgs, known_urls, "*"))
                except Exception as e:
                    errors.append(f"{t}: {e}")
            if not all_channels and errors:
                return self.send_json(502, {"error": "No channels fetched", "details": errors})
            return self.send_m3u(build_m3u(all_channels, epg_url))

        # ── format=json  (NDJSON streaming) ───────────────────────────────────
        self.start_ndjson()
        self.emit({
            "event":     "meta",
            "portal":    portal,
            "types":     types,
            "maxPages":  max_pgs,
            "epgUrl":    epg_url,
            "knownUrls": len(known_urls),
        })
        self.emit({"event": "profile", "profile": profile})

        sent   = 0
        errors = []
        # Seed estimate; the portal's actual total refines this as pages arrive.
        estimated_total = max(len(types) * 20, 20)

        for media_type in types:
            genres    = fetch_genres(portal, mac, token, media_type)
            seen      = set()
            type_sent = 0

            selected_ids = categories_by_type.get(media_type, [])
            category_runs = selected_ids or ["*"]
            for selected_id in category_runs:
                page = 1
                while page <= max_pgs:
                    try:
                        items, total_items = fetch_page(portal, mac, token, media_type, page, selected_id)
                    except Exception as e:
                        err_msg = str(e)
                        errors.append(f"{media_type} category {selected_id} p{page}: {err_msg}")
                        self.emit({"event": "error", "scope": media_type,
                                   "message": err_msg, "page": page})
                        break

                    if total_items:
                        estimated_total = max(estimated_total, sent + total_items)
                    if not items:
                        break

                    unique_items = []
                    for ch in items:
                        cid = str(ch.get("id", "") or ch.get("cmd", ""))
                        if cid in seen:
                            continue
                        seen.add(cid)
                        unique_items.append(ch)
                    page_channels = build_channels_batch(unique_items, genres, media_type,
                                                         portal, mac, token, known_urls, sent + 1)
                    for built in page_channels:
                        sent += 1
                        type_sent += 1
                        self.emit({"event": "channel", "count": sent, "channel": built})

                    self.emit({
                        "event": "progress", "scope": media_type,
                        "page": page, "count": sent, "typeCount": type_sent,
                        "estimatedTotal": estimated_total, "done": False,
                    })
                    page += 1

                if page > max_pgs:
                    msg = f"Safety limit reached at {max_pgs} pages for {media_type} category {selected_id}; results may be incomplete."
                    errors.append(msg)
                    self.emit({"event": "error", "scope": media_type, "message": msg, "page": page - 1})

            # Signal end-of-type
            self.emit({
                "event":          "progress",
                "scope":          media_type,
                "count":          sent,
                "typeCount":      type_sent,
                "estimatedTotal": estimated_total,
                "done":           True,
            })

        self.emit({
            "event":   "done",
            "total":   sent,
            "errors":  errors,
            "profile": profile,
            "epgUrl":  epg_url,
        })
