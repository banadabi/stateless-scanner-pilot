"""Minimal stateless HTTP probe & catalogue parser for Render Free Web Service.

Security:
- All /v1/* endpoints require Authorization: Bearer <SCANNER_TOKEN> (constant-time compare).
- Target URLs must be https:// and match ALLOWED_HOSTS env var (comma-separated).
- Redirects are checked against ALLOWED_HOSTS at every hop.
- Zero local disk state; pure Python 3 stdlib (~20 MB RAM).
"""

import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import time
import urllib.error
import urllib.request
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urljoin, urlsplit
from xml.etree import ElementTree


PORT = int(os.environ.get("PORT", "10000"))
SCANNER_TOKEN = os.environ.get("SCANNER_TOKEN", "")
ALLOWED_HOSTS = {
    h.strip().lower()
    for h in os.environ.get("ALLOWED_HOSTS", "").split(",")
    if h.strip()
}
USER_AGENT = os.environ.get(
    "SCANNER_USER_AGENT",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
)
MAX_BATCH = 10
MAX_SITEMAP_BYTES = 4 * 1024 * 1024
MAX_DETAIL_BYTES = 512 * 1024
MAX_VTT_BYTES = 256 * 1024
MAX_RANGE_BYTES = 65536
MAX_FETCH_BYTES = 4 * 1024 * 1024
ALLOWED_FETCH_REQ_HEADERS = {"accept", "accept-language", "referer", "user-agent"}
PASSTHROUGH_RESP_HEADERS = ("content-type", "location", "retry-after", "cache-control", "etag", "last-modified")
START_TS = time.time()

TURKISH_RE = re.compile(
    r"[çğıöşüÇĞİÖŞÜ]|\b(?:bir|için|ama|değil|evet|hayır|benim|senin|yok|bunu|nasıl)\b",
    re.I,
)
HYDRATION_RE = re.compile(
    r'window\.__staticRouterHydrationData\s*=\s*JSON\.parse\(("(?:\\.|[^"\\])*")\)\s*;?\s*'
)
TIMING_RE = re.compile(
    r"(?m)^\s*(?:\d{2,}:)?[0-5]\d:[0-5]\d\.\d{3}\s+-->\s+(?:\d{2,}:)?[0-5]\d:[0-5]\d\.\d{3}[^\n]*\n[^\n\s][^\n]*"
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _check_url(url: str) -> str:
    if not isinstance(url, str) or len(url) > 2048:
        raise ValueError("invalid_url")
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("https_required")
    host = parsed.hostname.lower()
    if not ALLOWED_HOSTS or host not in ALLOWED_HOSTS:
        raise ValueError(f"host_not_allowed:{host}")
    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_global:
            raise ValueError("non_global_ip")
    except ValueError as exc:
        if str(exc) == "non_global_ip":
            raise
        # Hostname: verify resolved IP is global
        infos = socket.getaddrinfo(host, parsed.port or 443, type=socket.SOCK_STREAM)
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if not ip.is_global:
                raise ValueError("non_global_resolved_ip")
    return url


def _fetch(url: str, max_bytes: int, timeout: float = 12.0, extra_headers=None, max_redirects: int = 3):
    current = _check_url(url)
    t0 = time.monotonic()
    for _ in range(max_redirects + 1):
        headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(current, headers=headers, method="GET")
        try:
            with _OPENER.open(req, timeout=timeout) as resp:
                raw = resp.read(max_bytes + 1)
                truncated = len(raw) > max_bytes
                if truncated:
                    raw = raw[:max_bytes]
                return {
                    "status": resp.status,
                    "final_url": current,
                    "elapsed_ms": int((time.monotonic() - t0) * 1000),
                    "headers": {k.lower(): v for k, v in resp.headers.items()},
                    "body": raw,
                    "truncated": truncated,
                }
        except urllib.error.HTTPError as err:
            if err.code in (301, 302, 303, 307, 308):
                loc = err.headers.get("Location")
                if not loc:
                    return {
                        "status": err.code,
                        "final_url": current,
                        "elapsed_ms": int((time.monotonic() - t0) * 1000),
                        "headers": {k.lower(): v for k, v in err.headers.items()},
                        "body": b"",
                        "truncated": False,
                    }
                current = _check_url(urljoin(current, loc))
                continue
            raw = err.read(4096) if err.fp else b""
            return {
                "status": err.code,
                "final_url": current,
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
                "headers": {k.lower(): v for k, v in err.headers.items()},
                "body": raw,
                "truncated": False,
            }
    raise ValueError("too_many_redirects")


class _HydrationParser(HTMLParser):
    def __init__(self, html_text: str):
        super().__init__()
        self._in_script = False
        self.values = []
        self.feed(html_text)

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self._in_script = not dict(attrs).get("src")

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            m = HYDRATION_RE.fullmatch(data.strip())
            if m:
                self.values.append(json.loads(json.loads(m.group(1))))


def _check_vtt(url: str, timeout: float, extra_headers=None):
    res = _fetch(url, MAX_VTT_BYTES, timeout=timeout, extra_headers=extra_headers)
    if res["status"] != 200:
        return {"status": res["status"], "elapsed_ms": res["elapsed_ms"], "valid_tr_vtt": False}
    text = res["body"].decode("utf-8-sig", errors="replace")
    cues = TIMING_RE.findall(text)
    has_header = bool(re.match(r"WEBVTT(?:[ \t][^\r\n]*)?\r?\n", text))
    has_tr = any(TURKISH_RE.search(c.splitlines()[-1]) for c in cues)
    return {
        "status": 200,
        "elapsed_ms": res["elapsed_ms"],
        "cue_count": len(cues),
        "valid_tr_vtt": has_header and bool(cues) and has_tr,
        "sha256": hashlib.sha256(res["body"]).hexdigest(),
    }


def _run_target(spec: dict, timeout: float):
    url = spec.get("url", "")
    kind = spec.get("kind", "http")
    extra_headers = {}
    if isinstance(spec.get("referer"), str) and spec["referer"].startswith("https://"):
        extra_headers["Referer"] = spec["referer"]
    try:
        if kind == "vtt":
            return {"url": url, "kind": kind, **_check_vtt(url, timeout, extra_headers=extra_headers or None)}

        if kind == "range":
            hdrs = {"Range": f"bytes=0-{MAX_RANGE_BYTES - 1}", **extra_headers}
            res = _fetch(
                url,
                MAX_RANGE_BYTES,
                timeout=timeout,
                extra_headers=hdrs,
            )
            has_ftyp = b"ftyp" in res["body"][:64]
            return {
                "url": url,
                "kind": kind,
                "status": res["status"],
                "elapsed_ms": res["elapsed_ms"],
                "content_type": res["headers"].get("content-type"),
                "content_range": res["headers"].get("content-range"),
                "bytes_read": len(res["body"]),
                "mp4_ftyp": has_ftyp,
            }

        if kind == "sitemap":
            res = _fetch(url, MAX_SITEMAP_BYTES, timeout=timeout)
            out = {
                "url": url,
                "kind": kind,
                "status": res["status"],
                "elapsed_ms": res["elapsed_ms"],
                "bytes_read": len(res["body"]),
                "server": res["headers"].get("server"),
                "cf_ray": bool(res["headers"].get("cf-ray")),
            }
            if res["status"] == 200 and b"<!" not in res["body"] and b"\x00" not in res["body"]:
                root = ElementTree.fromstring(res["body"].decode("utf-8"))
                ns = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
                entries = []
                for u in root.findall(f"{ns}url"):
                    loc = u.findtext(f"{ns}loc")
                    lm = u.findtext(f"{ns}lastmod")
                    if loc:
                        entries.append({"loc": loc, "lastmod": lm})
                out["url_count"] = len(entries)
                out["sample_first"] = entries[:3]
                out["sample_last"] = entries[-3:]
            return out

        if kind == "bamcle_detail":
            res = _fetch(url, MAX_DETAIL_BYTES, timeout=timeout)
            out = {
                "url": url,
                "kind": kind,
                "status": res["status"],
                "elapsed_ms": res["elapsed_ms"],
                "bytes_read": len(res["body"]),
            }
            if res["status"] != 200:
                out["server"] = res["headers"].get("server")
                return out
            parsed_vals = _HydrationParser(res["body"].decode("utf-8", errors="replace")).values
            if len(parsed_vals) != 1 or not isinstance(parsed_vals[0].get("loaderData"), dict):
                out["error"] = "hydration_not_found"
                return out
            slug = urlsplit(url).path.rstrip("/").split("/")[-1]
            shows = [
                v
                for v in parsed_vals[0]["loaderData"].values()
                if isinstance(v, dict) and v.get("tr_slug") == slug and isinstance(v.get("id"), str)
            ]
            if len(shows) != 1:
                out["error"] = f"show_match_count:{len(shows)}"
                return out
            show = shows[0]
            seasons = show.get("seasons") or []
            eps = seasons[0].get("episodes") if seasons else []
            tr_ep_count = sum(
                1
                for ep in eps
                if any((t or {}).get("language") == "tr" for t in (ep.get("subtitles") or []))
            )
            out.update(
                {
                    "listing_key": "bamcle_" + show["id"],
                    "title": show.get("title"),
                    "platform": (show.get("source") or {}).get("name"),
                    "language": show.get("language"),
                    "episode_count": len(eps),
                    "declared_tr_sub_episodes": tr_ep_count,
                }
            )
            if spec.get("verify_three_vtt") and eps:
                idxs = sorted({0, len(eps) // 2, len(eps) - 1})
                samples = []
                for idx in idxs:
                    ep = eps[idx]
                    tr_track = next(
                        (t for t in (ep.get("subtitles") or []) if (t or {}).get("language") == "tr"),
                        None,
                    )
                    if tr_track and tr_track.get("url"):
                        vtt_res = _check_vtt(tr_track["url"], timeout)
                        samples.append({"episode": ep.get("number"), **vtt_res})
                    else:
                        samples.append({"episode": ep.get("number"), "valid_tr_vtt": False, "reason": "no_tr_track"})
                out["vtt_samples"] = samples
            if spec.get("verify_b1_range") and eps and eps[0].get("stream_url"):
                out["b1_range"] = _run_target({"url": eps[0]["stream_url"], "kind": "range"}, timeout)
            return out

        # Default: lightweight http probe
        res = _fetch(url, 32768, timeout=timeout)
        title_m = re.search(rb"<title[^>]*>(.*?)</title>", res["body"], re.I | re.S)
        title = title_m.group(1).decode("utf-8", errors="replace").strip()[:120] if title_m else None
        return {
            "url": url,
            "kind": kind,
            "status": res["status"],
            "elapsed_ms": res["elapsed_ms"],
            "content_type": res["headers"].get("content-type"),
            "server": res["headers"].get("server"),
            "cf_ray": bool(res["headers"].get("cf-ray")),
            "cf_mitigated": res["headers"].get("cf-mitigated"),
            "bytes_read": len(res["body"]),
            "title": title,
        }
    except Exception as exc:
        return {"url": url, "kind": kind, "error": f"{type(exc).__name__}: {exc}"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        # Never log Authorization headers or tokens
        pass

    def _send_json(self, code: int, payload: dict):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        if not SCANNER_TOKEN:
            return False
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return False
        return hmac.compare_digest(auth[7:], SCANNER_TOKEN)

    def do_GET(self):
        if self.path == "/health":
            self._send_json(
                200,
                {
                    "ok": True,
                    "mode": "stateless",
                    "uptime_s": int(time.time() - START_TS),
                    "allowlist_count": len(ALLOWED_HOSTS),
                },
            )
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self):
        if self.path == "/v1/fetch":
            if not self._authorized():
                self._send_json(401, {"error": "unauthorized"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 16384:
                    self._send_json(400, {"error": "invalid_content_length"})
                    return
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                self._send_json(400, {"error": "invalid_json"})
                return
            url = payload.get("url")
            try:
                _check_url(url)
            except Exception as exc:
                self._send_json(403, {"error": str(exc)})
                return
            timeout = min(max(float(payload.get("timeout", 12.0)), 2.0), 20.0)
            req_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
            raw_hdrs = payload.get("headers")
            if isinstance(raw_hdrs, dict):
                for k, v in raw_hdrs.items():
                    if isinstance(k, str) and isinstance(v, str) and k.lower() in ALLOWED_FETCH_REQ_HEADERS and len(v) <= 512:
                        req_headers[k] = v
            t0 = time.monotonic()
            req = urllib.request.Request(url, headers=req_headers, method="GET")
            try:
                with _OPENER.open(req, timeout=timeout) as resp:
                    raw = resp.read(MAX_FETCH_BYTES + 1)
                    if len(raw) > MAX_FETCH_BYTES:
                        self._send_json(502, {"error": "response_too_large"})
                        return
                    status = resp.status
                    resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            except urllib.error.HTTPError as err:
                status = err.code
                resp_hdrs = {k.lower(): v for k, v in err.headers.items()}
                raw = err.read(min(MAX_FETCH_BYTES, 65536)) if err.fp else b""
            except Exception as exc:
                self._send_json(502, {"error": f"{type(exc).__name__}: {exc}"})
                return
            elapsed_ms = int((time.monotonic() - t0) * 1000)
            self.send_response(200)
            self.send_header("X-Remote-Status", str(status))
            self.send_header("X-Remote-Elapsed-Ms", str(elapsed_ms))
            self.send_header("X-Remote-Provider", "render")
            for h in PASSTHROUGH_RESP_HEADERS:
                if h in resp_hdrs:
                    if h == "content-type":
                        self.send_header("Content-Type", resp_hdrs[h])
                    else:
                        self.send_header(f"X-Upstream-{h.title()}", resp_hdrs[h])
            if "content-type" not in resp_hdrs:
                self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return

        if self.path != "/v1/probe":
            self._send_json(404, {"error": "not_found"})
            return
        if not self._authorized():
            self._send_json(401, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 65536:
                self._send_json(400, {"error": "invalid_content_length"})
                return
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": "invalid_json"})
            return

        targets = payload.get("targets")
        if not isinstance(targets, list) or not 1 <= len(targets) <= MAX_BATCH:
            self._send_json(400, {"error": f"targets_must_be_1_to_{MAX_BATCH}"})
            return
        timeout = min(max(float(payload.get("timeout", 12.0)), 2.0), 25.0)
        t0 = time.monotonic()
        results = [_run_target(t, timeout) for t in targets if isinstance(t, dict)]
        self._send_json(
            200,
            {
                "ok": True,
                "elapsed_ms": int((time.monotonic() - t0) * 1000),
                "results": results,
            },
        )


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.serve_forever()
