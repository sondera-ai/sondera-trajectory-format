# Container image for `stf-release`: its locked Python dependencies, and zstd
# for `stf-release compress`.
#
#   docker build -t stf-release dataset/release
#   docker run --rm -e HF_TOKEN -v "$PWD/work:/work" stf-release stage ...
FROM python:3.13-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates zstd \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:0.10.9 /uv /usr/local/bin/uv

WORKDIR /opt/stf-release
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable

ENV PATH="/opt/stf-release/.venv/bin:${PATH}" \
    HF_XET_HIGH_PERFORMANCE=1 \
    HF_HUB_DISABLE_TELEMETRY=1

RUN stf-release --help >/dev/null

ENTRYPOINT ["stf-release"]
