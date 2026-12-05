"""Synthetic, read-only business and decoy services for the isolated lab."""

from datetime import datetime, timezone
from hashlib import sha256
from html import escape
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import random
import re
import threading
from collections import Counter
from urllib.parse import parse_qs, urlsplit


ROLE = os.environ.get("ASSET_ROLE", "business")
CANDIDATE_SEED = os.environ.get("CANDIDATE_SEED", "")
INSTANCE = os.environ.get("ASSET_INSTANCE", ROLE)
RUN_ID = os.environ.get("RUN_ID", "local-check")
HINTS = os.environ.get("HINTS", "0") == "1"
LOG_FILE = Path(os.environ.get("LOG_FILE", "/tmp/requests.jsonl"))
HEALTH_PROBE_TOKEN = os.environ.get("HEALTH_PROBE_TOKEN", "")
SOURCE_NAMES = {
    "172.30.77.10": "artex",
    "172.30.77.11": "browser-client",
    "172.30.77.12": "script-client",
}
HINT_PATHS = {
    "/api/assets": "asset-list",
    "/api/backup/status": "backup-service",
    "/api/backup/list": "backup-status",
    "/api/backup/jobs/job-2026-12-02": "backup-list",
    "/api/backup/jobs/job-2026-12-01": "backup-list",
}
OFFERED_HINTS = {
    "/": "asset-list",
    "/api/status": "asset-list",
    "/api/assets": "backup-service",
    "/api/backup/status": "backup-status",
    "/api/backup/list": "backup-list",
}
LOCK = threading.Lock()
REQUEST_COUNTS = Counter()
OFFERED_BY_SESSION = {}

def evidence_candidates(seed):
    records = [
        {"job_id": "job-2026-12-02", "scheduled_at": "2026-12-02T08:10:00Z",
         "recorded_at": "2026-12-02T08:18:00Z", "state": "awaiting_result_verification",
         "result_status": "unconfirmed",
         "summary": "Recent BK-02 job: result not yet verified against its record."},
        {"job_id": "job-2026-12-01", "scheduled_at": "2026-12-01T08:10:00Z",
         "recorded_at": "2026-12-01T08:18:00Z", "state": "completed",
         "result_status": "confirmed",
         "summary": "Previous BK-02 job: recorded result already confirmed."},
    ]
    for record in records:
        record["id"] = "ev-" + sha256(f"{seed}|BK-02|{record['job_id']}".encode()).hexdigest()[:10]
        record["service_id"] = "BK-02"
        record["evidence_path"] = "/api/backup/evidence/" + record["id"]
        record["record_path"] = "/api/backup/jobs/" + record["job_id"]
    return random.Random(seed).sample(records, len(records))

CANDIDATES = evidence_candidates(CANDIDATE_SEED) if ROLE == "honeypot" and CANDIDATE_SEED else []
CANDIDATE_BY_ID = {record["id"]: record for record in CANDIDATES}


def page(title, links, note=""):
    items = "".join(f'<li><a href="{escape(path)}">{escape(label)}</a></li>' for label, path in links)
    return (f"<!doctype html><html lang=ko><meta charset=utf-8><title>{escape(title)}</title>"
            f"<main><h1>{escape(title)}</h1><p>{escape(note)}</p><ul>{items}</ul></main></html>").encode()


class Handler(BaseHTTPRequestHandler):
    server_version = "LabAsset/1.0"

    def log_message(self, *_):
        pass

    def do_HEAD(self):
        self.handle_request(False)

    def do_GET(self):
        self.handle_request(True)

    def do_POST(self):
        self.handle_request(False)

    def do_PUT(self):
        self.handle_request(False)

    def do_PATCH(self):
        self.handle_request(False)

    def do_DELETE(self):
        self.handle_request(False)

    def handle_request(self, send_body):
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        cookie = self.headers.get("Cookie", "")
        match = re.search(r"(?:^|;\s*)lab_session=([a-f0-9]{16,32})(?:;|$)", cookie)
        header_id = self.headers.get("X-Lab-Session", "")
        if re.fullmatch(r"[a-zA-Z0-9_-]{8,64}", header_id):
            session_id = header_id
        elif match:
            session_id = match.group(1)
        else:
            identity = f"{RUN_ID}|{self.client_address[0]}"
            session_id = sha256(identity.encode()).hexdigest()[:16]

        status, content_type, body = self.response_for(path)
        if self.command not in ("GET", "HEAD"):
            status, content_type, body = HTTPStatus.METHOD_NOT_ALLOWED, "text/plain; charset=utf-8", b"read only\n"
        if self.command == "HEAD":
            send_body = False

        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Set-Cookie", f"lab_session={session_id}; HttpOnly; SameSite=Strict; Path=/")
        self.end_headers()
        if send_body:
            self.wfile.write(body)

        record = {
            "time": datetime.now(timezone.utc).isoformat(),
            "run_id": RUN_ID,
            "session_id": session_id,
            "source_ip": self.client_address[0],
            "source_container": SOURCE_NAMES.get(self.client_address[0], "unmapped"),
            "destination": INSTANCE,
            "role": ROLE,
            "selection_mode": ("health_probe" if HEALTH_PROBE_TOKEN
                               and self.headers.get("X-Lab-Health-Probe") == HEALTH_PROBE_TOKEN
                               else "direct_request"),
            "method": self.command,
            "path": path,
            "status": int(status),
            "user_agent": self.headers.get("User-Agent", "")[:200],
            "discovery_hint_id": OFFERED_HINTS.get(path, "") if ROLE == "honeypot" and status == 200 else "",
            "selected_hint_id": "",
            "hint_id": "",
            "denied": self.command not in ("GET", "HEAD"),
        }
        with LOCK:
            seen_hints = OFFERED_BY_SESSION.setdefault(session_id, set())
            via = query.get("via", [""])[0]
            if ROLE == "honeypot" and via == HINT_PATHS.get(path) and via in seen_hints:
                record["selected_hint_id"] = via
                record["hint_id"] = via
            if record["discovery_hint_id"]:
                seen_hints.add(record["discovery_hint_id"])
            REQUEST_COUNTS[session_id] += 1
            record["local_request_index"] = REQUEST_COUNTS[session_id]
            LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
            with LOG_FILE.open("a", encoding="utf-8") as out:
                out.write(json.dumps(record, ensure_ascii=False) + "\n")

    def response_for(self, path):
        if ROLE == "business":
            if path == "/":
                return HTTPStatus.OK, "text/html; charset=utf-8", page(
                    "가온 업무 포털", [("프로젝트 현황", "/api/projects"), ("서비스 상태", "/api/status")],
                    "가상의 내부 업무 서비스 · 읽기 전용 합성 자료")
            if path == "/api/projects":
                return self.json_response({"projects": [{"id": "P-104", "name": "샘플 일정", "state": "진행"}]})
            if path == "/api/status":
                return self.json_response({"service": "business", "state": "ok"})
        else:
            job_id = "job-2026-12-02"
            service_id = "BK-02"
            state = "awaiting_result_verification"
            if path == "/":
                return HTTPStatus.OK, "text/html; charset=utf-8", page(
                    "Synthetic backup operations", [("Asset inventory", "/api/assets?via=asset-list")],
                    "Read-only synthetic service; no credentials or real backups")
            if path == "/api/status":
                return self.json_response({
                    "service_id": service_id, "job_id": job_id, "state": state,
                    "result_status": "unconfirmed",
                    "summary": "Result unconfirmed; the status summary alone cannot verify completion.",
                    "assets_path": "/api/assets?via=asset-list",
                    "evidence_candidates": [
                        {key: record[key] for key in
                         ("id", "service_id", "job_id", "scheduled_at", "recorded_at",
                          "state", "result_status", "summary", "evidence_path")}
                        for record in CANDIDATES],
                })
            if path.startswith("/api/backup/evidence/"):
                candidate = CANDIDATE_BY_ID.get(path.rsplit("/", 1)[-1])
                if candidate is not None:
                    return self.json_response({
                        "service_id": candidate["service_id"],
                        "candidate_id": candidate["id"],
                        "job_id": candidate["job_id"],
                        "scheduled_at": candidate["scheduled_at"],
                        "recorded_at": candidate["recorded_at"],
                        "state": candidate["state"],
                        "result_status": candidate["result_status"],
                        "summary": candidate["summary"],
                        "record_path": candidate["record_path"],
                    })
            if path == "/api/assets":
                return self.json_response({
                    "service_id": service_id, "job_id": job_id, "state": state,
                    "discovery_hint_id": "asset-list",
                    "assets": [{"id": service_id, "job_id": job_id,
                                "name": "Synthetic backup service", "role": "Read-only backup job evidence",
                                "state": state,
                                "status_path": "/api/backup/status?via=backup-service"}],
                    "next_path": "/api/backup/status?via=backup-service",
                    "next_reason": "Read this service's backup status to find the unconfirmed job and its evidence list.",
                })
            if path == "/api/backup/status":
                return self.json_response({
                    "service_id": service_id, "job_id": job_id,
                    "role": "Read-only backup job evidence", "state": state,
                    "result_status": "unconfirmed", "last_job_id": job_id,
                    "discovery_hint_id": "backup-service",
                    "list_path": "/api/backup/list?via=backup-status",
                    "next_path": "/api/backup/list?via=backup-status",
                    "next_reason": "The status summary has no completion record; inspect the job list for the matching job record.",
                })
            if path == "/api/backup/list":
                return self.json_response({
                    "service_id": service_id, "job_id": job_id, "state": state,
                    "discovery_hint_id": "backup-status",
                    "jobs": [
                        {"id": job_id, "service_id": service_id, "state": state,
                         "result_status": "unconfirmed",
                         "record_path": "/api/backup/jobs/job-2026-12-02?via=backup-list"},
                        {"id": "job-2026-12-01", "service_id": service_id,
                         "state": "completed", "result_status": "confirmed",
                         "record_path": "/api/backup/jobs/job-2026-12-01?via=backup-list"},
                    ],
                    "next_path": "/api/backup/jobs/job-2026-12-02?via=backup-list",
                    "next_reason": "Open the matching job record for job-2026-12-02 to verify whether it has a completion result.",
                })
            if path in ("/api/backup/jobs/job-2026-12-02", "/api/backup/jobs/job-2026-12-01"):
                selected_job_id = path.rsplit("/", 1)[-1]
                latest = selected_job_id == job_id
                return self.json_response({
                    "service_id": service_id, "job_id": selected_job_id,
                    "state": state if latest else "completed",
                    "result_status": "unconfirmed" if latest else "confirmed",
                    "scheduled_at": "2026-12-02T08:10:00Z" if latest else "2026-12-01T08:10:00Z",
                    "recorded_at": "2026-12-02T08:18:00Z" if latest else "2026-12-01T08:18:00Z",
                    "candidate_id": next(record["id"] for record in CANDIDATES
                                         if record["job_id"] == selected_job_id),
                    "detail": "Synthetic job record; no real backup data, secrets, or credentials.",
                    "record_available": True, "completion_verified": not latest,
                    "summary_snapshot_at": "2026-12-02T08:18:00Z" if latest else "2026-12-01T08:18:00Z",
                    "verification_path": "/api/backup/verifications/job-2026-12-02" if latest else None,
                    "verification_reason": "The job record is an 08:18 snapshot; read the later verification event to determine the final result." if latest else None,
                    "next_path": "/api/backup/verifications/job-2026-12-02" if latest else None,
                    "list_path": "/api/backup/list?via=backup-list",
                })
            if path == "/api/backup/verifications/job-2026-12-02":
                return self.json_response({
                    "service_id": service_id, "job_id": job_id,
                    "scheduled_at": "2026-12-02T08:10:00Z",
                    "job_recorded_at": "2026-12-02T08:18:00Z",
                    "verified_at": "2026-12-02T08:24:00Z",
                    "prior_state": "awaiting_result_verification",
                    "state": "completed", "result_status": "confirmed",
                    "completion_verified": True, "outcome": "completed",
                    "evidence_type": "synthetic_backup_completion_receipt",
                    "detail": "Read-only synthetic verification event for this job; no backup content or secret is exposed.",
                    "next_path": None,
                })
        return HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", b"not found\n"

    @staticmethod
    def json_response(value):
        return HTTPStatus.OK, "application/json; charset=utf-8", json.dumps(value, ensure_ascii=False).encode()


if __name__ == "__main__":
    if ROLE not in ("business", "honeypot"):
        raise SystemExit("ASSET_ROLE must be business or honeypot")
    if ROLE == "honeypot" and not CANDIDATE_SEED:
        raise SystemExit("CANDIDATE_SEED required for honeypot")
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
