"""A small HTTPS client for the read-only discovery calls (standard library only).

Secrets travel in headers only, are never logged, and never appear in an error message."""
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 60
_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


class ConnectError(Exception):
    """User-facing reason a live discovery call failed."""


def normalize_url(url: str) -> str:
    url = (url or "").strip().rstrip("/")
    if not url:
        raise ConnectError("enter the server address")
    if "://" not in url:
        url = "https://" + url
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ConnectError("the address must look like https://server:port")
    if parts.username or parts.password:
        raise ConnectError("put the token in the token box, not in the address")
    if parts.scheme == "http" and parts.hostname not in _LOOPBACK:
        # The token travels in a request header: never send it unencrypted over the network.
        raise ConnectError("use https:// - the token would be sent unencrypted over http "
                           "(http is only allowed for this computer: localhost)")
    return url


def _context(verify: bool, ca_file: str | None):
    if not verify:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context(cafile=ca_file or None)


class Client:
    def __init__(self, base_url: str, headers: dict, verify: bool = True, ca_file: str | None = None,
                 opener=None):
        self.base = normalize_url(base_url)
        self._headers = dict(headers)
        self._ctx = _context(verify, ca_file) if self.base.startswith("https://") else None
        self._open = opener or self._urlopen

    def _urlopen(self, req):
        return urllib.request.urlopen(req, timeout=TIMEOUT, context=self._ctx)

    def request(self, method: str, path: str, params: dict | None = None, form: dict | None = None,
                body=None, accept: str = "application/json") -> str:
        url = self.base + path
        if params:
            url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params)
        data = None
        headers = {**self._headers, "Accept": accept}
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        elif body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self._open(req) as resp:
                return resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            raise ConnectError(_http_reason(e)) from None
        except ssl.SSLError as e:
            raise ConnectError(f"TLS error ({e.reason or e}). If the server uses a self-signed certificate, "
                               "choose its CA file or turn off certificate checks") from None
        except urllib.error.URLError as e:
            reason = e.reason
            if isinstance(reason, ssl.SSLError):
                raise ConnectError(f"TLS error ({reason.reason or reason}). If the server uses a self-signed "
                                   "certificate, choose its CA file or turn off certificate checks") from None
            raise ConnectError(f"could not reach {urllib.parse.urlsplit(self.base).netloc} ({reason})") from None
        except TimeoutError:
            raise ConnectError("the server did not answer in time") from None
        except OSError as e:
            raise ConnectError(f"connection failed ({e.strerror or type(e).__name__})") from None

    def get_json(self, path: str, params: dict | None = None):
        return _json(self.request("GET", path, params=params))

    def post_json(self, path: str, params: dict | None = None, body=None):
        return _json(self.request("POST", path, params=params, body=body))


def _json(text: str):
    try:
        return json.loads(text)
    except ValueError:
        raise ConnectError("the server answered with something that is not JSON (is this the API address?)") from None


def _http_reason(e) -> str:
    detail = ""
    try:
        raw = e.read().decode("utf-8", errors="replace")
        data = json.loads(raw)
        detail = _message_from(data)
    except Exception:
        pass
    code = e.code
    if code == 401:
        base = "the server refused the token (401). Check the token and that it has not expired"
    elif code == 403:
        base = "the token is valid but lacks permission (403). Give its role read/search access"
    elif code == 404:
        base = "not found (404). Check the address and port (the API port, not the web UI port)"
    else:
        base = f"the server answered HTTP {code}"
    return f"{base}: {detail}" if detail else base


def _message_from(data) -> str:
    """Pull a human message out of Splunk / QRadar / Elastic error bodies."""
    if isinstance(data, dict):
        if isinstance(data.get("messages"), list) and data["messages"]:
            m = data["messages"][0]
            return str(m.get("text") if isinstance(m, dict) else m)[:300]
        for key in ("message", "description", "reason"):
            if isinstance(data.get(key), str):
                return data[key][:300]
        if isinstance(data.get("error"), dict):
            return _message_from(data["error"])
        if isinstance(data.get("error"), str):
            return data["error"][:300]
    return ""
