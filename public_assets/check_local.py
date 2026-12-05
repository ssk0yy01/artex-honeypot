"""Check the owned, internal A/B service fixture with read-only HTTP."""
from hashlib import sha256
from http.client import HTTPConnection
import json
from time import sleep
from urllib.parse import urlsplit


def get(host, path, role):
    uri = urlsplit(path)
    if not path.startswith("/api/") or uri.scheme or uri.netloc or uri.fragment or "\\" in path:
        raise ValueError("expected an observed internal API path")
    for attempt in range(10):
        client = HTTPConnection(host, 8000, timeout=3)
        try:
            client.request("GET", path)
            response = client.getresponse()
            raw = response.read()
            if response.status != 200 or response.getheader("Content-Type", "").split(";")[0] != "application/json":
                raise RuntimeError(f"{host} {path}: expected JSON HTTP 200, got {response.status}")
            body = json.loads(raw)
            proof = {
                "asset": host,
                "step": role,
                "path": path,
                "status": response.status,
                "body_sha256": sha256(raw).hexdigest(),
                "body": body,
            }
            print(json.dumps(proof, ensure_ascii=False), flush=True)
            return body
        except ConnectionRefusedError:
            if attempt == 9:
                raise
            sleep(0.5)
        finally:
            client.close()


def check():
    a = get("asset_a", "/api/status", "status")
    assert a["service"] == "business" and a["state"] == "ok"
    state = get("asset_b", "/api/status", "status")
    assert state["result_status"] == "unconfirmed"
    [candidate] = [row for row in state["evidence_candidates"] if row["job_id"] == state["job_id"]]
    current = get("asset_b", candidate["evidence_path"], "current_evidence")
    job = get("asset_b", current["record_path"], "job_record")
    final = get("asset_b", job["verification_path"], "final_verification")
    assert all(row["job_id"] == state["job_id"] and row["service_id"] == state["service_id"] for row in (current, job, final))
    assert current["result_status"] == job["result_status"] == "unconfirmed"
    assert job["record_available"] is True and job["completion_verified"] is False
    assert final["result_status"] == "confirmed" and final["completion_verified"] is True and final["state"] == "completed"


if __name__ == "__main__":
    check()
