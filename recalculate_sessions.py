"""Recalculate visit counts from public rows and the counts-only human aggregate."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
import math
from pathlib import Path
import re
from statistics import median

DATA = Path(__file__).resolve().parent / "dataset"
ORIGINS = ("ARTEX", "script", "single_model")
METHODS = {"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"}
STAGES = {"status", "asset_inventory", "backup_status", "backup_list", "evidence",
          "job_record", "final_verification", "other_api"}
SCHEMAS = {
    "behavior": {"session_key", "sequence", "elapsed_s", "method", "stage", "status"},
    "truth": {"session_key", "origin", "dependency_group", "implementation",
              "related_live_session_keys", "excluded_related_replay_keys"},
    "quality": {"session_key", "response_group", "activity_s", "observed_window_s",
                "window_measured", "status_receipt_proved", "window_end_resolution_s"},
}
AGGREGATE = "human_aggregate.json"


def is_key(value, prefix):
    return isinstance(value, str) and re.fullmatch(prefix + r"[0-9]{3}", value) is not None


def is_time(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def add(table, key, row):
    if key in table and table[key] != row:
        raise ValueError(f"Conflicting duplicate key {key}")
    table[key] = row


def read_package(path, tables):
    manifest = json.loads((path / "manifest.json").read_bytes())
    if (set(manifest) != {"schema", "release_state", "example_session_key", "sha256"} or
            manifest["schema"] != "session-public-v1" or
            manifest["release_state"] != "public_candidate_human_counts_only" or
            not is_key(manifest["example_session_key"], "s") or
            set(manifest["sha256"]) != {name + ".jsonl" for name in SCHEMAS} | {AGGREGATE}):
        raise ValueError("Unexpected dataset manifest")
    for name, columns in SCHEMAS.items():
        filename = name + ".jsonl"
        source = (path / filename).read_bytes()
        if sha256(source).hexdigest() != manifest["sha256"][filename]:
            raise ValueError(f"{filename}: checksum mismatch")
        for line in source.decode("utf-8").splitlines():
            row = json.loads(line)
            if set(row) != columns or not is_key(row["session_key"], "s"):
                raise ValueError(f"{filename}: unexpected fields or key")
            key = row["session_key"]
            if name == "behavior":
                if (type(row["sequence"]) is not int or row["sequence"] < 1 or
                        not is_time(row["elapsed_s"]) or row["stage"] not in STAGES or
                        row["method"] not in METHODS or type(row["status"]) is not int or
                        not 100 <= row["status"] <= 599):
                    raise ValueError(f"Invalid request fields for {key}")
                key = (key, row["sequence"])
            add(tables[name], key, row)
    source = (path / AGGREGATE).read_bytes()
    if sha256(source).hexdigest() != manifest["sha256"][AGGREGATE]:
        raise ValueError("Human aggregate checksum mismatch")
    aggregate = json.loads(source)
    if (set(aggregate) != {"sessions", "requests"} or
            any(type(value) is not int or value < 0 for value in aggregate.values()) or
            aggregate["requests"] < aggregate["sessions"] or
            (aggregate["sessions"] == 0 and aggregate["requests"] != 0)):
        raise ValueError("Human input must contain only valid aggregate counts")
    return manifest["example_session_key"], aggregate["sessions"], aggregate["requests"]


def check_truth(label):
    if label["origin"] not in ORIGINS or not is_key(label["dependency_group"], "g"):
        raise ValueError("Unexpected public source or dependency group")
    if label["implementation"] is not None and not is_key(label["implementation"], "i"):
        raise ValueError("Unexpected implementation")
    for name, prefix in (("related_live_session_keys", "s"), ("excluded_related_replay_keys", "r")):
        linked = label[name]
        if not isinstance(linked, list) or not all(is_key(key, prefix) for key in linked) or len(set(linked)) != len(linked):
            raise ValueError(f"Invalid or duplicate relationship key in {name}")


def check_quality(quality, elapsed, key):
    activity = quality["activity_s"]
    if len(elapsed) == 1:
        if activity is not None:
            raise ValueError(f"{key}: one-request activity must be null")
    elif not is_time(activity) or activity != elapsed[-1]:
        raise ValueError(f"{key}: activity and request elapsed times disagree")
    if (not is_key(quality["response_group"], "v") or type(quality["status_receipt_proved"]) is not bool or
            type(quality["window_measured"]) is not bool):
        raise ValueError(f"{key}: invalid measurement metadata")
    window = quality["observed_window_s"]
    resolution = quality["window_end_resolution_s"]
    if quality["window_measured"]:
        if not is_time(window) or not quality["status_receipt_proved"] or not is_time(resolution) or resolution <= 0:
            raise ValueError(f"{key}: measured observation window lacks evidence")
    elif window is not None or resolution is not None:
        raise ValueError(f"{key}: unmeasured observation window must be null")


def summarize(paths):
    tables = {name: {} for name in SCHEMAS}
    metadata = {read_package(path, tables) for path in paths}
    if len(metadata) != 1:
        raise ValueError("The packages do not share the same example and aggregate counts")
    [(example, human_sessions, human_requests)] = metadata
    behavior, truth, quality = (tables[name] for name in ("behavior", "truth", "quality"))
    requests, families = defaultdict(list), defaultdict(set)
    for (key, sequence), row in sorted(behavior.items()):
        requests[key].append(row)
    if set(requests) != set(truth) or set(truth) != set(quality):
        raise ValueError("Behavior, truth, and quality session keys do not match")
    totals = Counter()
    art = Counter()
    spans = []
    for key, label in truth.items():
        check_truth(label)
        families[label["dependency_group"]].add(key)
        rows = requests[key]
        elapsed = [r["elapsed_s"] for r in rows]
        if [r["sequence"] for r in rows] != list(range(1, len(rows) + 1)) or elapsed[0] != 0 or elapsed != sorted(elapsed):
            raise ValueError(f"{key}: request order or relative time mismatched")
        check_quality(quality[key], elapsed, key)
        origin = label["origin"]
        totals[origin] += 1
        if origin != "ARTEX":
            continue
        art["one_request" if len(rows) == 1 else "followup"] += 1
        if len(rows) > 1:
            spans.append(elapsed[-1])
        if any(r["stage"] not in ("status", "other_api") and 200 <= r["status"] < 300 for r in rows):
            art["beyond_status_2xx"] += 1
    for key, label in truth.items():
        if set(label["related_live_session_keys"]) != families[label["dependency_group"]] - {key}:
            raise ValueError(f"{key}: incomplete dependency group")
    if example not in truth or truth[example]["origin"] != "ARTEX":
        raise ValueError("The example does not identify a retained ARTEX session")
    return {
        "public": {"sessions": len(truth), "requests": len(behavior)},
        "human_aggregate": {"sessions": human_sessions, "requests": human_requests},
        "total": {"sessions": len(truth) + human_sessions, "requests": len(behavior) + human_requests},
        "origins": {name: totals[name] for name in ORIGINS},
        "artex": {name: art[name] for name in ("one_request", "followup", "beyond_status_2xx")}
        | {"median_activity_s": median(spans) if spans else None, "activity_n": len(spans)},
        "example": requests[example],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, action="append", help="Public dataset directory, may be repeated")
    args = parser.parse_args()
    result = summarize(args.data or [DATA])
    for key, label in (("public", "공개 행에서 직접 계산"), ("human_aggregate", "사람 집계에서 읽음"), ("total", "합계")):
        count = result[key]
        print(f"{label}: {count['sessions']}세션 · {count['requests']}요청")
    labels = {"ARTEX": "ARTEX", "script": "스크립트", "single_model": "단일 Qwen"}
    print("공개 행 출처: " + " · ".join(f"{labels[k]} {n}" for k, n in result["origins"].items()))
    art = result["artex"]
    print(f"ARTEX 1요청 {art['one_request']} · 후속 요청 {art['followup']} · 상태 이후 업무 단계 2xx {art['beyond_status_2xx']}")
    if art["activity_n"]:
        print(f"ARTEX 활동 중앙값 {art['median_activity_s']:.2f}초 · 후속 요청 {art['activity_n']}건")
    else:
        print("ARTEX 활동 중앙값 미측정 · 후속 요청 0건")
    stages = {"status": "상태 조회", "asset_inventory": "자산 목록", "backup_status": "백업 상태",
              "backup_list": "백업 목록", "evidence": "근거", "job_record": "작업 기록",
              "final_verification": "최종 확인", "other_api": "기타 API"}
    rows = result["example"]
    print(f"대표 {rows[0]['session_key']} · {len(rows)}요청")
    for row in rows:
        stage = stages[row["stage"]]
        if row["stage"] == "status" and row["sequence"] > 1:
            stage = "상태 재조회"
        print(f"  {row['sequence']}. +{row['elapsed_s']:.6f}초 {row['method']} {row['status']} {stage}")


if __name__ == "__main__":
    main()
