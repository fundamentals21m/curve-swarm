"""Standard-library HTTP client for the curve review swarm coordinator.

Usable by deterministic workers, human operators' scripts, or AI agents (curl-equivalent Python API).
Handles Idempotency-Key on retries, Retry-After backoff on 429/503, and background heartbeats.
"""
import json
import threading
import time
import urllib.error
import urllib.request
import uuid


class SwarmAPIError(Exception):
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self.payload = payload
        msg = payload.get("error", str(payload)) if isinstance(payload, dict) else str(payload)
        super().__init__(f"HTTP {status_code}: {msg}")


class SwarmClient:
    def __init__(self, server_url, token, timeout=60.0, max_retries=4):
        self.base = server_url.rstrip("/")
        if not self.base.endswith("/api/v1"):
            self.base = self.base + "/api/v1"
        self.token = token
        self.timeout = timeout
        self.max_retries = max_retries

    def _request(self, method, path, body=None, raw=False, timeout=None):
        url = self.base + path
        data = None
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        idem = None
        if method == "POST" and body is not None and "heartbeat" not in path:
            idem = uuid.uuid4().hex
            headers["Idempotency-Key"] = idem
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        attempt = 0
        while True:
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=timeout or self.timeout) as resp:
                    content = resp.read()
                    if raw:
                        return resp.status, content, dict(resp.headers)
                    if not content:
                        return resp.status, {}
                    return resp.status, json.loads(content.decode("utf-8"))
            except urllib.error.HTTPError as e:
                content = e.read()
                try:
                    payload = json.loads(content.decode("utf-8")) if content else {}
                except Exception:
                    payload = {"raw": content[:500].decode("utf-8", errors="replace")}
                if e.code in (429, 503) and attempt < self.max_retries:
                    ra = e.headers.get("Retry-After") or payload.get("retry_after") or (2 ** attempt)
                    time.sleep(min(30.0, float(ra)) + 0.1)
                    attempt += 1
                    continue
                raise SwarmAPIError(e.code, payload)
            except (urllib.error.URLError, TimeoutError) as e:
                if attempt < self.max_retries:
                    time.sleep(min(20.0, 2 ** attempt))
                    attempt += 1
                    continue
                raise

    # Public / meta:
    def status(self):
        return self._request("GET", "/status")[1]

    def me(self):
        return self._request("GET", "/me")[1]

    def targets(self):
        return self._request("GET", "/targets")[1]["baselines"]

    def fetch_baseline_file(self, baseline_id, relpath):
        st, raw, hdrs = self._request("GET", f"/files/{baseline_id}/{relpath}", raw=True)
        import hashlib
        got_sha = hashlib.sha256(raw).hexdigest()
        expected = hdrs.get("X-Content-SHA256")
        if expected and got_sha != expected:
            raise SwarmAPIError(502, {"error": f"baseline file SHA-256 mismatch on fetch for {baseline_id}/{relpath}"})
        return raw.decode("utf-8")

    # Leases:
    def claim(self, **filters):
        return self._request("POST", "/leases/next", body=filters)[1]

    def claim_review(self, submission_id=None):
        b = {"lease_type": "review"}
        if submission_id:
            b["submission_id"] = submission_id
        return self._request("POST", "/leases/next", body=b)[1]

    def heartbeat(self, lease_id):
        return self._request("POST", f"/leases/{lease_id}/heartbeat", body={})[1]

    def note(self, lease_id, text, note_type="progress"):
        return self._request("POST", f"/leases/{lease_id}/notes", body={"type": note_type, "text": text})[1]

    def release(self, lease_id, reason="submitted", note=None):
        b = {"reason": reason}
        if note:
            b["note"] = note
        return self._request("POST", f"/leases/{lease_id}/release", body=b)[1]

    def extend(self, lease_id):
        return self._request("POST", f"/leases/{lease_id}/extend", body={})[1]

    def submit(self, submission_body):
        return self._request("POST", "/submissions", body=submission_body, timeout=300.0)[1]

    def review(self, review_body):
        return self._request("POST", "/reviews", body=review_body, timeout=180.0)[1]


class LeaseSession:
    """Context manager maintaining background heartbeats on a task lease."""

    def __init__(self, client, packet, interval_sec=60.0, stop_on_exit=True):
        self.client = client
        self.packet = packet
        self.lease = packet["lease"]
        self.lease_id = self.lease["id"]
        self.interval_sec = interval_sec
        self.stop_on_exit = stop_on_exit
        self._stop = threading.Event()
        self._t = None
        self.error = None

    def __enter__(self):
        def run():
            while not self._stop.wait(self.interval_sec):
                try:
                    self.client.heartbeat(self.lease_id)
                except Exception as e:
                    self.error = e
        self._t = threading.Thread(target=run, daemon=True)
        self._t.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._stop.set()
        return False
