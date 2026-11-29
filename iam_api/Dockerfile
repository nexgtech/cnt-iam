# syntax=docker/dockerfile:1
# Base images are pinned to multi-arch index digests (BRD §9.6): builds are
# reproducible and a re-tagged upstream image cannot slip in. To upgrade, pull
# the new tag, take its index digest (`docker buildx imagetools inspect <tag>`),
# update both lines and run scripts/check.sh plus an image smoke test.
#   python:3.12-slim (3.12.16)   ghcr.io/astral-sh/uv:0.11
ARG PYTHON_IMAGE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.11@sha256:77280f2f771df71f90786c314fe1bbc1e023feac652969bbf139c280babf2eb7

FROM ${UV_IMAGE} AS uv

# Build: locked dependencies only, no dev tools in the runtime image.
FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --locked --no-dev --no-install-project
COPY app ./app
RUN uv sync --locked --no-dev --no-editable

# Runtime: non-root, no build tooling, read-only friendly.
FROM ${PYTHON_IMAGE}
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PATH="/app/.venv/bin:$PATH"
RUN useradd --system --uid 10001 --no-create-home appuser
WORKDIR /app
COPY --from=build --chown=root:root /app/.venv /app/.venv
USER 10001
EXPOSE 8000
# Proxy headers are handled in the app from TRUSTED_PROXIES, so uvicorn's own
# handling (which defaults to trusting 127.0.0.1) is turned off.
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", \
     "--no-access-log", "--no-server-header", "--no-proxy-headers"]
