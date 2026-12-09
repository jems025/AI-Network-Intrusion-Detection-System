"""Send extracted flows to the backend (which runs the AI engine). Buffers when offline."""
import logging
from collections import deque

import requests

log = logging.getLogger("monitor")


class BackendClient:
    def __init__(self, base_url, api_key, timeout=5, max_buffer=100):
        self.base = base_url.rstrip("/")
        self.headers = {"X-API-Key": api_key}
        self.timeout = timeout
        self.buffer = deque(maxlen=max_buffer)     # oldest batches dropped when full

    def _post(self, path, payload):
        r = requests.post(self.base + path, json=payload, headers=self.headers,
                          timeout=self.timeout)
        r.raise_for_status()
        return r.json()

    def send(self, flows, interface):
        self.buffer.append({"interface": interface or "default", "flows": flows})
        while self.buffer:
            try:
                res = self._post("/api/ingest", self.buffer[0])
            except requests.HTTPError as e:
                code = e.response.status_code if e.response is not None else None
                if code == 400:        # malformed batch: drop it, never retry
                    log.error("Backend rejected batch: %s", e.response.text)
                    self.buffer.popleft()
                    continue
                log.warning("Backend error %s; %d batch(es) buffered", code, len(self.buffer))
                return False
            except requests.RequestException as e:
                log.warning("Backend unreachable (%s); %d batch(es) buffered",
                            e.__class__.__name__, len(self.buffer))
                return False
            self.buffer.popleft()
            log.info("Sent %d flows -> %d malicious", res.get("processed", 0), res.get("attacks", 0))
        return True

    def heartbeat(self, interface, status="running"):
        try:
            self._post("/api/heartbeat", {"interface": interface or "default", "status": status})
        except requests.RequestException:
            pass
