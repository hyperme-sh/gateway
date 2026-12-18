# syntax=docker/dockerfile:1
# Build only the context produced by scripts/prepare-runtime-context.py.
FROM python:3.15-alpine AS ckzg-wheel
RUN apk add --no-cache gcc make musl-dev
COPY --from=ghcr.io/astral-sh/uv:0.13.17@sha256:8378047194bd6f361220fb1a9af9cebb3f348ae967f2c7d5997d47fc3dd64fe9 /uv /usr/local/bin/uv
WORKDIR /ckzg
ENV UV_PYTHON_DOWNLOADS=never UV_NO_CACHE=1
COPY ckzg-source.json ./
COPY fetch-locked-ckzg.py ckzg-build-requirements.txt ./
RUN uv venv /ckzg/tools \
    && uv pip sync --no-build --require-hashes --python /ckzg/tools/bin/python ckzg-build-requirements.txt \
    && python fetch-locked-ckzg.py \
    && mkdir wheels \
    && chown 65532:65532 wheels
USER 65532:65532
RUN --network=none set -eu; \
    set -- /ckzg/ckzg-*.tar.gz; \
    source_name=${1##*/}; \
    uv build --wheel --offline --no-build-isolation --python /ckzg/tools/bin/python --out-dir /ckzg/wheels "$1"; \
    set -- /ckzg/wheels/*.whl; \
    test "$#" -eq 1; test -f "$1"; test ! -L "$1"; \
    case "${1##*/}" in "${source_name%.tar.gz}"-*.whl) ;; *) exit 1 ;; esac

FROM python:3.15-alpine AS builder
COPY --from=ghcr.io/astral-sh/uv:0.13.17@sha256:8378047194bd6f361220fb1a9af9cebb3f348ae967f2c7d5997d47fc3dd64fe9 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_HTTP_TIMEOUT=120
COPY requirements.txt /packages/requirements.txt
COPY wheels/ /packages/wheels/
COPY --from=ckzg-wheel /ckzg/wheels/ckzg-*.whl /ckzg-wheel/
RUN uv venv --python /usr/local/bin/python /app/.venv \
    && uv pip sync --python /app/.venv/bin/python --require-hashes --no-build /packages/requirements.txt \
    && uv pip install --python /app/.venv/bin/python --no-build --no-index --no-deps /packages/wheels/*.whl /ckzg-wheel/*.whl \
    && uv pip check --python /app/.venv/bin/python

FROM python:3.15-alpine
RUN apk add --no-cache ca-certificates iproute2 wireguard-tools nftables \
    && addgroup -S -g 10001 gateway \
    && adduser -S -D -H -u 10001 -G gateway gateway
WORKDIR /app
COPY --from=builder /app/.venv /app/.venv
COPY docker-entrypoint.sh /docker-entrypoint.sh
ARG SOURCE_SHA
ARG BUILT_AT
LABEL org.opencontainers.image.source="https://github.com/hyperme-sh/hypermesh-gateway" \
      org.opencontainers.image.revision="${SOURCE_SHA}"
ENV PATH="/app/.venv/bin:${PATH}" PYTHONPATH="" PYTHONDONTWRITEBYTECODE=1 \
    GIT_SHA=${SOURCE_SHA} HYPERMESH_GATEWAY_SOURCE_SHA=${SOURCE_SHA} BUILT_AT=${BUILT_AT}
# Direct WireGuard deployments explicitly select root and supply NET_ADMIN.
USER 10001:10001
ENTRYPOINT ["/bin/sh", "/docker-entrypoint.sh"]
CMD ["/app/.venv/bin/python", "-I", "-m", "hypermesh_gateway_service.main"]
