# core/http_client.py
import http.client
from urllib.parse import urlparse


def request(method: str, url: str, headers=None, body=None, timeout=10) -> dict:
    """Petición HTTP cruda. Devuelve status, headers y body como dict."""
    u = urlparse(url)
    if u.scheme not in ("http", "https"):
        raise ValueError(f"Esquema no soportado: {u.scheme}")

    ConnCls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
    conn = ConnCls(u.hostname, u.port, timeout=timeout)

    path = u.path or "/"
    if u.query:
        path += "?" + u.query

    hdrs = {"User-Agent": "CISA-Safer/1.0", "Accept": "application/json"}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)

    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        return {
            "status":  resp.status,
            "reason":  resp.reason,
            "headers": dict(resp.getheaders()),
            "body":    raw.decode("utf-8", errors="replace"),
        }
    finally:
        conn.close()
