# 브라우저 E2E 실행 이미지 (Epic 34·39) — 공식 Playwright 이미지(브라우저·시스템 의존성 포함)에 같은 판의 Python 패키지만 더한다.
FROM mcr.microsoft.com/playwright/python:v1.66.1-noble@sha256:1d5f6a9023d01cfbde83df74ac04bd7993bdde2ca3533ae78d1d06db8a2bc9f2
RUN pip install --no-cache-dir --break-system-packages playwright==1.66.1
# 접근성 점검 엔진 (Epic 39) — axe-core 공식 npm 배포본, 판 고정
ADD https://registry.npmjs.org/axe-core/-/axe-core-4.10.3.tgz /tmp/axe.tgz
RUN mkdir -p /opt/axe && tar -xzf /tmp/axe.tgz -C /tmp package/axe.min.js && mv /tmp/package/axe.min.js /opt/axe/ && rm -rf /tmp/axe.tgz /tmp/package
