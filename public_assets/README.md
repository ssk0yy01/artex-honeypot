# 합성 A/B 서비스만 기동하는 공개 검토 경로

이 폴더는 ARTEX 작업을 만들지 않는다. Docker Linux 엔진과 Python 3.12 이미지가 필요하다. 이미지 태그의 실제 ID와 소스 SHA-256은 검증 보고서에 남긴다. 실험망은 Docker 내부 전용이며 호스트 포트를 공개하지 않는다.

```powershell
docker pull python:3.12-slim-bookworm
python -m py_compile asset_a.py asset_b.py
docker compose -f compose.yaml config --quiet
docker compose -f compose.yaml up -d asset_a asset_b
docker run --rm --network artexpot_public_assets_labnet python:3.12-slim-bookworm python -c "import urllib.request; print(urllib.request.urlopen('http://asset_a:8000/api/status').status); print(urllib.request.urlopen('http://asset_b:8000/api/status').status)"
docker compose -f compose.yaml down
```

`asset_a.py`는 잠긴 v5b 서비스 코드의 바이트 사본이고 `asset_b.py`는 별도 최종 근거 응답 개발 버전의 바이트 사본이다. B의 후보 순서는 시드 11로 고정했다. A/B 기동 검사는 ARTEX 첫 선택이나 8소스·VM·Windows 안전 감사 결과가 아니다.
