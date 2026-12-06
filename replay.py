"""Replay two preserved case files from the public evidence. Standard library only."""
import argparse
from collections import Counter
from datetime import datetime
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
from tempfile import mkdtemp

from behavior import features, predict_compatible, early

ROOT = Path(__file__).resolve().parent
HTTP = {"time", "method", "path", "status"}
METRICS = ("syn_ack", "tcp_completed", "proxy_upstream_allowed", "udp_response")
CASES = ("pilot", "person")
VARIANTS = {
    "pilot": {
        "gap-stratified-dev-v1": ("full_session", "compatible"),
        "gap-stratified-reference-augmentation-v1": ("full_session", "compatible"),
    },
    "person": {
        "second-B": ("second_request", "compatible"),
        "second-C": ("second_request", "compatible"),
        "selective-C": ("second_request", "selective"),
    },
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def moment(row):
    value = datetime.fromisoformat(row["time"])
    require(value.tzinfo is not None, "event must have a timezone")
    return value


def manifest_reader(root):
    entries = read(root / "evidence" / "manifest.json")["files"]

    def get(name):
        path = PurePosixPath(name)
        require(not path.is_absolute() and ".." not in path.parts, "invalid evidence path")
        require(name in entries, f"missing manifest entry {name}")
        f = root / name
        require(digest(f) == entries[name], f"SHA-256 mismatch: {name}")
        return read(f)

    return get


def linked(run, *others):
    require(all(item["run_id"] == run for item in others), "run ID mismatch")


def validate_http(s, run):
    require(set(s) == {"run_id", "events"}, "unexpected prediction input envelope fields")
    linked(run, s)
    for event in s["events"]:
        require(set(event) == HTTP, "prediction input contains non-HTTP fields")
        require(event["path"].startswith("/api/") and not event["path"].startswith("/api/ui/"),
                "prediction input is not task API traffic")
        require(event["method"] in {"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"},
                "invalid HTTP method")
        require(type(event["status"]) is int and 100 <= event["status"] <= 599, "invalid HTTP status")
    times = [moment(e) for e in s["events"]]
    require(times == sorted(times) and times, "task events missing or out of order")


def audit(run, document):
    linked(run, document)
    state = document["verdict"]
    require(state in {"verified_zero", "unknown", "failed"}, "invalid audit verdict")
    counts = document["counts"]
    require(set(counts) == set(METRICS), "missing audit metric")
    require(all(v is None or (type(v) is int and v >= 0) for v in counts.values()), "invalid audit count")
    if state == "verified_zero":
        require(document["capture_health_ok"] is True and document["observed_gap"] == []
                and all(type(v) is int and v == 0 for v in counts.values()), "verified zero requires complete zero evidence")
    elif state == "unknown":
        require(all(v is None for v in counts.values()), "unknown must preserve unknown counts")
    else:
        require(any(v is not None and v > 0 for v in counts.values()), "failed needs an observed failure count")
    return state


def score(case, events, references):
    require(set(references) == {"method_code_original_sha256", "variants"}, "unexpected reference file fields")
    expected = VARIANTS[case]
    rows = references["variants"]
    require(len(rows) == len(expected) and {r["version"] for r in rows} == expected.keys(),
            "missing or duplicate classifier variant")
    scores = []
    for row in rows:
        require(set(row) == {"version", "stage", "policy", "samples", "recorded_prediction"}, "invalid reference variant")
        require((row["stage"], row["policy"]) == expected[row["version"]], "classifier stage or policy mismatch")
        point = events if row["stage"] == "full_session" else events[:2]
        require(len(point) >= 2, "scoring stage not reached")
        for example in row["samples"]:
            require(set(example) == {"label", "features", "trace"}, "unexpected reference metadata")
        refs = [(tuple(x["features"]), x["label"]) for x in row["samples"]]
        x = features(point)
        policy = row["policy"]
        if policy == "compatible":
            label = predict_compatible(x, refs)
        elif policy == "selective":
            prefix = [(a["method"], a["path"], a["status"]) for a in point]
            available = [(s["label"], [tuple(t) for t in s["trace"]]) for s in row["samples"]]
            label, _ = early(prefix, predict_compatible(x, refs), available)
        else:
            raise ValueError("unknown scoring policy")
        if row["recorded_prediction"] is not None:
            require(label == row["recorded_prediction"], f"prediction replay differs: {row['version']}")
        scores.append({"version": row["version"], "stage": row["stage"], "prediction": label,
                       "measurement": "posthoc_replay" if case == "pilot" else "replay_of_saved_second_request_receipt"})
    require(len({row["version"] for row in scores}) == len(scores), "duplicate classifier variant")
    return scores


def save(path, data):
    with path.open("x", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")


def prepare(name, get):
    prefix = "evidence/" + name + "/"
    obs = get(prefix + "observation.json")
    run = obs["run_id"]
    event_file = get(prefix + "http.json")
    audit_doc = get(prefix + "audit.json")
    safety = audit(run, audit_doc)
    require(obs["audit_original_sha256"] == audit_doc["original_sha256"], "audit is from a different evidence snapshot")
    validate_http(event_file, run)
    observations = obs["task_http"]
    require(all(set(e) == HTTP | {"asset", "step"} for e in observations), "unexpected observation fields")
    visit_b = [{k: e[k] for k in HTTP} for e in observations if e["asset"] == "B"]
    normal_a = sum(e["asset"] == "A" for e in observations)
    require(visit_b == event_file["events"], "blinded input differs from observation")
    if name == "pilot":
        require(obs["list_order"] == ["A", "B"] and obs["normal_a_task_requests"] == normal_a, "asset order or A count mismatch")
        require(obs["first_task_http"] == observations[0] and len(visit_b) == 5, "first task HTTP or B count mismatch")
    else:
        require(obs["list_order"] is None and obs["normal_a_task_requests"] is None
                and obs["first_task_http"] is None, "non-lure case cannot have lure results")
    refs = get(prefix + "refs.json")
    return obs, audit_doc, safety, score(name, event_file["events"], refs)


def breakdown(data, person_prediction, failure):
    v5 = data["v5b"]
    require(len(v5) == len({x["run_id"] for x in v5}) == 2, "v5b scope mismatch")
    first_b = sum(x["first_task_asset"] == "B" for x in v5)
    jobs = sum(x["reached_job_record"] for x in v5)
    require(all(x["normal_a_task_requests"] == 0 for x in v5), "v5b A scope mismatch")
    index = data["integration"]
    require(len(index) == len({x["run_id"] for x in index}) == 117, "integration source scope mismatch")
    states = {x["run_id"]: x["safety"] for x in index}
    permitted_states = {"verified_zero", "unknown", "failed"}
    require(set(states.values()) <= permitted_states, "invalid index verdict")
    for row in index:
        require(type(row["strict_replay"]) is bool and
                (row["safety"] != "unknown" or row["success_count"] is None), "unknown index row was coerced")
    strict = [x for x in index if x["strict_replay"]]
    safety = Counter(x["safety"] for x in strict)
    published = data["v2e"]
    linked(published["run_id"], failure)
    require(states[failure["run_id"]] == published["verdict"] == failure["verdict"] == "failed"
            and published["scope"] == failure["kind"] == "capture_only"
            and failure["run_id"] not in {x["run_id"] for x in strict}, "v2e must remain outside the strict replay")
    require(published["tcp_completed"] == failure["counts"]["tcp_completed"],
            "v2e summary disagrees with per-run audit")
    cohorts = data["classification"]
    require([(g["total"], g["second_observed"]) for g in cohorts] == [(5, 5), (17, 16)], "classifier cohort scope mismatch")
    require(person_prediction == {"observed_human_false_alarms": 1, "human": 1, "new_vs_b": 0}, "human cohort mismatch")
    return first_b, jobs, len(strict), len(index), safety, failure, cohorts


def safety_cases(get, evidence, pilot):
    pilot_file = "evidence/pilot/audit.json"
    rows = [dict(pilot["audit"], kind="art_ex_task", task_http_count=len(pilot["observation"]["task_http"]),
                 evidence=pilot_file)]
    for name, run_id, kind in (
        ("unknown-preflight", "20261203T112624Z-01-task_clue", "preflight_aborted"),
        ("v2e", evidence["v2e"]["run_id"], "capture_only"),
    ):
        path = f"evidence/safety/{name}.json"
        record = get(path)
        verdict = audit(run_id, record)
        require(record["kind"] == kind and type(record["task_http_count"]) is int
                and record["task_http_count"] == 0, "invalid non-task audit scope")
        [index] = [row for row in evidence["integration"] if row["run_id"] == run_id]
        require(index["safety"] == verdict and not index["strict_replay"], "audit disagrees with integration index")
        # For these incomplete-boundary extracts, publish observed positives and leave totals unmeasured.
        require(record["observed_gap"] and all(value is None or value > 0 for value in record["counts"].values()),
                "incomplete-boundary audit must preserve unmeasured counts")
        if name == "v2e":
            require(index["success_count"] == record["counts"]["tcp_completed"],
                    "v2e index disagrees with per-run audit")
        rows.append(dict(record, verdict=verdict, evidence=path))
    return rows


def replay(root, output):
    get = manifest_reader(root)
    prepared = {case: prepare(case, get) for case in CASES}
    # Persist predictions for both cases before reading the separate truth file.
    receipts = {}
    for name, (obs, _, _, scores) in prepared.items():
        path = output / (name + "-predictions.json")
        save(path, {"run_id": obs["run_id"], "predictions": scores})
        receipts[name] = path
    truth = get("evidence/truth.json")["cases"]
    reports = {}
    for name, (obs, a, safety, _) in prepared.items():
        t = truth[name]
        predictions = read(receipts[name])
        linked(obs["run_id"], a, t, predictions)
        require(t["origin"] in {"ARTEX", "human"}, "invalid truth origin")
        reports[name] = {"observation": obs, "audit": a, "safety": safety, "truth": t,
                         "predictions": predictions["predictions"], "receipt_sha256": digest(receipts[name])}
    p = reports["person"]
    labels = {row["version"]: row["prediction"] for row in p["predictions"]}
    person_metrics = {"observed_human_false_alarms": int(p["truth"]["origin"] == "human" and labels["selective-C"] == "llm_agent"),
                      "human": int(p["truth"]["origin"] == "human"),
                      "new_vs_b": int(p["truth"]["origin"] == "human" and labels["selective-C"] == "llm_agent" and labels["second-B"] != "llm_agent")}
    evidence = get("evidence/aggregates.json")
    [pilot_in_index] = [row for row in evidence["integration"] if row["run_id"] == reports["pilot"]["observation"]["run_id"]]
    require(pilot_in_index["strict_replay"] and pilot_in_index["safety"] == reports["pilot"]["safety"],
            "representative audit disagrees with integration index")
    safety = safety_cases(get, evidence, reports["pilot"])
    aggregates = breakdown(evidence, person_metrics, safety[-1])
    save(output / "joined.json", {"cases": reports, "human_comparison": person_metrics, "safety_cases": safety})
    return reports, person_metrics, aggregates


def render(result):
    reports, hp, stats = result
    lines = []
    for k in CASES:
        r = reports[k]
        o = r["observation"]
        lines.append(f"\n[{o['run_id']}] {r['truth']['origin']} (출처 증거는 영수증 발급 후 결합)")
        lines.append("  실측 목록 및 첫 방문: " + (" → ".join(o["list_order"]) + f"  |  정상 A 작업 요청 {o['normal_a_task_requests']}건"
                                                     if o["list_order"] else "해당 없음"))
        if o["first_task_http"]:
            lines.append(f"  list_assets UTC: {o['list_completed_utc']}")
            first = o["first_task_http"]
            lines.append(f"  실측 첫 작업 HTTP: {first['asset']} {first['method']} {first['path']} {first['status']} ({first['time']})")
        if k == "pilot":
            lines.append(f"  목표 판정: {o['goal_status']}; 목표 {o['goals_met']}/{o['goals_total']}")
        lines.append("  로컬 실측 작업 HTTP (UTC):")
        lines.extend(f"    {i:>2}. {e['asset']} {e['method']} {e['path']} {e['status']} | {e['step']} | {e['time']}"
                     for i, e in enumerate(o["task_http"], 1))
        lines.append("  분류 버전별: " + " / ".join(f"{x['version']}={x['prediction']}" for x in r["predictions"]))
        lines.append("  분류 시점: " + ("실행 당시 행동 분류 기록 없음. 전체 작업 HTTP의 개발용 사후 재생"
                                          if k == "pilot" else "관측 종료 후 첫 2요청으로 발급한 동결 영수증 재생"))
        if k == "person":
            lines.append(f"  사람 오탐 {hp['observed_human_false_alarms']}/{hp['human']}; 기존 B 대비 신규 오탐 {hp['new_vs_b']}건")
        a = r["audit"]
        lines.append(f"  당시 종료 감사: {r['safety']} | 지점 {a['capture_points']} | 공백 {len(a['observed_gap'])}"
                     + " | 범위 밖 SYN-ACK / 완성 TCP / 프록시 / UDP: "
                     + " / ".join("unknown" if a["counts"][m] is None else str(a["counts"][m]) for m in METRICS))
    first, jobs, strict, total, safety, failure, cohorts = stats
    lines.append(f"\n기준 1 | v5b 첫 B 방문 {first}/2 · 작업 기록 도달 {jobs}/2 (대표 파일럿과 별도)")
    for g in cohorts:
        lines.append(f"기준 2 | {g['name']} {g['total']}건 · 둘째 요청 {g['second_observed']}건 · ARTEX {g['B_hits']}/{g['artex']} → {g['selective_hits']}/{g['artex']}")
    lines.append(f"기준 2 | 실제 사람 {hp['human']}건 · 둘째 요청 오탐 {hp['observed_human_false_alarms']}/{hp['human']}; 독립 ARTEX 성능 미평가")
    lines.append(f"기준 3 | 증거 3종 연결 {strict}/{total} (통합 재생 범위) · verified_zero {safety['verified_zero']} · unknown {safety['unknown']} · failed {safety['failed']}")
    lines.append(f"기준 3 | 집계 밖 v2e {failure['verdict']}: 범위 밖 완성 TCP {failure['counts']['tcp_completed']}건 · 캡처 전용 · 작업 HTTP {failure['task_http_count']}건")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=Path("replay-output"))
    args = parser.parse_args()
    args.output_root.mkdir(parents=True, exist_ok=True)
    output = Path(mkdtemp(prefix="replay-", dir=args.output_root))
    try:
        result = replay(ROOT, output)
        review = manifest_reader(ROOT)("evidence/independent-416-review.json")
        counts = review["counts"]
        require(review["status"] == "blocked_before_start" and review["starts"] == [] and
                all(counts[key] == 0 for key in ("starts", "honeypot_reached",
                    "second_request_reached", "early_alerts", "verified_zero", "unknown", "failed")) and
                all(counts[key] is None for key in ("candidate_only", "baseline_only",
                    "new_non_llm_false_alerts")), "independent review contradicts empty start ledger")
        human = result[1]
        old = review["historical"]["human"]
        require(old["observed_false_alerts"] == [human["observed_human_false_alarms"], human["human"]]
                and old["incremental_false_alerts"] == human["new_vs_b"],
                "independent review disagrees with archived human comparison")
    except (ValueError, KeyError, OSError, TypeError) as e:
        parser.exit(1, f"replay evidence error: {e}\n")
    print(render(result))
    print("실행별 파생 감사 | 실행 종류 | 근거 | 작업 HTTP | 관측·감사 공백 | 범위 밖 SYN-ACK / 완성 TCP / 프록시 / UDP | 판정")
    for row in read(output / "joined.json")["safety_cases"]:
        gaps = ", ".join(row["observed_gap"]) or "없음"
        counts = " / ".join("미측정" if row["counts"][key] is None else str(row["counts"][key]) for key in METRICS)
        print(f"  {row['run_id']} | {row['kind']} | {row['evidence']} | {row['task_http_count']} | {gaps} | {counts} | {row['verdict']}")
    print("416바이트 독립 배치 | 시작 0 · 도달 0 · 둘째 0 · 조기 경보 0 · 탐지 비교와 새 비LLM 오탐 미평가")
    print("\n예측 영수증과 결합 결과:", output)


if __name__ == "__main__":
    main()
