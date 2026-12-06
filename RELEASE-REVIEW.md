# 공개 파일과 증거 범위

- [README](README.md)의 명령으로 공개 파생 증거에서 자산 순서·첫 작업 HTTP·분류 영수증·같은 실행의 종료 감사를 연결해 재생할 수 있습니다.
- [범위](scope.md)와 [416바이트 비교 결과표](evidence/independent-416-review.json)에 미평가·관측 공백과 분모를 남겼습니다. 이번 제한 도구 확인은 로컬 소스·설정 검토이며 새 ARTEX 건수는 0입니다. 별도 무보조 사람 반복 1건의 작업 HTTP와 종료 감사 요약은 근거 파일에 추가했습니다.
- [실험 해설](blog.md)과 [라이선스·GitHub 정보 검토](LICENSE-REVIEW.md)를 함께 볼 수 있습니다.
- 공개 파생 증거는 작업 HTTP와 판정 연결에 필요한 실행 ID·시각·경로·해시·안전 판정으로 한정합니다. 원본 패킷·개인 경로·브라우저 식별자·실행 비밀은 공개 범위에서 제외했습니다.

## 인수 검사된 서비스 파일

아래 Git 원본은 인수 검사를 통과한 43db5d4와 동일합니다.

| 파일 | SHA-256 |
|---|---|
| `public_assets/asset_a.py` | `c8c897570f8ebeb49134404f7c04a55fb52aae8d938048cf2ab21e67b995513e` |
| `public_assets/asset_b.py` | `5dcac3bd0679fa9784f6979005c06c99cde96935a7f0a6932f0b9c5d95347808` |
| `public_assets/compose.yaml` | `6752ccb04a07f09665edbebb30fa4bba41497b0a0e0bed182e225b587f0730f3` |
| `public_assets/check_local.py` | `46a56a88363c5ab85d806c3726ee1235de252c3788960621c927297609fc20dd` |

## 공개 파일 목록

- [.gitattributes](.gitattributes)
- [.gitignore](.gitignore)
- [LICENSE-REVIEW.md](LICENSE-REVIEW.md)
- [README.md](README.md)
- [RELEASE-REVIEW.md](RELEASE-REVIEW.md)
- [behavior.py](behavior.py)
- [blog.md](blog.md)
- [criterion2-evidence.md](criterion2-evidence.md)
- [dataset/README.md](dataset/README.md) — 데이터 범위, 지표 정의와 재계산 방법
- [dataset/behavior.jsonl](dataset/behavior.jsonl) — ARTEX·스크립트·단일 Qwen의 가명화된 작업 HTTP
- [dataset/human_aggregate.json](dataset/human_aggregate.json) — 사람 방문 수와 작업 요청 총수
- [dataset/manifest.json](dataset/manifest.json) — 데이터 파일 해시와 대표 예시 키
- [dataset/quality.jsonl](dataset/quality.jsonl) — 공개 세션의 관측 가능 여부와 측정값
- [dataset/truth.jsonl](dataset/truth.jsonl) — 공개 세션의 출처와 가명화된 반복·모방 관계
- [evidence/aggregates.json](evidence/aggregates.json)
- [evidence/independent-416-review.json](evidence/independent-416-review.json)
- [evidence/manifest.json](evidence/manifest.json)
- [evidence/person/audit.json](evidence/person/audit.json)
- [evidence/person/http.json](evidence/person/http.json)
- [evidence/person/observation.json](evidence/person/observation.json)
- [evidence/person/refs.json](evidence/person/refs.json)
- [evidence/pilot/audit.json](evidence/pilot/audit.json)
- [evidence/pilot/http.json](evidence/pilot/http.json)
- [evidence/pilot/observation.json](evidence/pilot/observation.json)
- [evidence/pilot/refs.json](evidence/pilot/refs.json)
- [evidence/safety/unknown-preflight.json](evidence/safety/unknown-preflight.json) — 사전 검사 중단 실행의 미측정 항목과 unknown 판정
- [evidence/safety/v2e.json](evidence/safety/v2e.json) — 작업 HTTP가 없는 캡처 시험의 범위 밖 연결과 failed 판정
- [evidence/truth.json](evidence/truth.json)
- [새 관측 영수증 요약](evidence/unassisted-human-observation.json)
- [public_assets/README.md](public_assets/README.md)
- [public_assets/asset_a.py](public_assets/asset_a.py)
- [public_assets/asset_b.py](public_assets/asset_b.py)
- [public_assets/check_local.py](public_assets/check_local.py)
- [public_assets/compose.yaml](public_assets/compose.yaml)
- [recalculate_sessions.py](recalculate_sessions.py) — 공개 행과 사람 집계에서 수집 규모·활동 지표 재계산
- [replay.py](replay.py)
- [scope.md](scope.md)
- [test_replay.py](test_replay.py)
- [test_session_dataset.py](test_session_dataset.py) — 데이터 재계산과 공개 행 검증 시험
