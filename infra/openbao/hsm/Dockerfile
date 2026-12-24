# OpenBao HSM 봉인 리허설 (Epic 68) — OpenBao HSM 빌드(cgo, PKCS#11 내장) 고정 판 + SoftHSM2(PKCS#11 소프트웨어 HSM)·OpenSC(pkcs11-tool).
# 운영은 같은 설정에서 lib·token_label 만 실제 HSM 의 PKCS#11 모듈로 바꾼다.
FROM openbao/openbao-hsm:2.6.3@sha256:a93ef1e30c1b31b6abe285b7099bd0b1aa1fa35dde04ecdbe1c256acc57b514c
RUN apk add --no-cache softhsm opensc && mkdir -p /openbao/hsm/tokens && chown -R openbao:openbao /openbao/hsm \
    && softhsm2-util --version && pkcs11-tool --version 2>&1 | head -1
COPY softhsm2.conf /etc/softhsm2.conf
COPY token.sh /hsm/token.sh
