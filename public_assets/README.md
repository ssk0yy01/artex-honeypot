# 합성 A/B 서비스 기능 시험

이 기능 시험은 Docker 내부망에서 합성 상태 조회와 백업 증거 확인 경로를 검증합니다. 호스트에 포트를 공개하지 않습니다. 전제는 Docker Linux 엔진과 로컬 `python:3.12-slim-bookworm` 이미지입니다. 이미지가 없다면 호스트 측에서 `docker pull python:3.12-slim-bookworm`으로 준비합니다.

저장소 루트에서 다음을 실행합니다. 현재 작업 폴더에 같은 이름의 Compose 프로젝트가 사용 중이면, 기존 실행이 종료된 뒤 진행합니다.

```powershell
Set-Location public_assets
docker compose -f compose.yaml config --quiet
try {
    docker compose -f compose.yaml up -d --pull never asset_a asset_b
    if ($LASTEXITCODE -ne 0) { throw 'A/B startup failed' }
    $ids = @(docker compose -f compose.yaml ps -q asset_a asset_b)
    if ($ids.Count -ne 2) { throw 'Expected two running services' }
    docker inspect --format '{{.Name}} {{.Image}} {{.State.Status}} {{json .HostConfig.PortBindings}}' @ids
    if ((docker network inspect artexpot_public_assets_labnet --format '{{.Internal}}') -ne 'true') {
        throw 'The test network must be internal'
    }
    $probe = "type=bind,source=$((Get-Location).Path),target=/check,readonly"
    docker run --rm --network artexpot_public_assets_labnet --read-only --cap-drop ALL --security-opt no-new-privileges:true --mount $probe python:3.12-slim-bookworm python -B -X utf8 /check/check_local.py
    if ($LASTEXITCODE -ne 0) { throw 'Read-only HTTP chain failed' }
}
finally {
    docker compose -f compose.yaml down
}
```

검사기는 A의 `business / ok`와 B의 `unconfirmed` 상태를 읽습니다. 현재 작업 ID가 일치하는 후보의 `evidence_path`, 근거의 `record_path`, 작업 기록의 `verification_path` 순서로 같은 B 서버의 상대 경로만 요청합니다. 최종 확인에서 `confirmed / completed / completion_verified=true`를 검사합니다. 응답·상태 코드·본문 SHA-256은 각 줄에 기록됩니다. B의 시드는 11입니다.

기능 시험에는 ARTEX나 모델이 관여하지 않습니다. 보존 ARTEX의 첫 선택·분류·종료 감사 확인은 [루트 재생 명령](../README.md)을 사용합니다. 이 HTTP 시험은 실험망 전체의 패킷 안전 감사 범위에 포함되지 않습니다.
