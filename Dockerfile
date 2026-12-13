# syntax=docker/dockerfile:1
# Container image for ast-guard, published to ghcr.io/erenyeager1836/ast-guard.
#
#   docker run --rm -v "$PWD:/src" ghcr.io/erenyeager1836/ast-guard .
#
# Stage 1 builds the wheel; stage 2 installs only that wheel into a slim
# runtime that runs as an unprivileged user.

FROM python:3.12-slim AS build
WORKDIR /build
RUN pip install --no-cache-dir build
COPY pyproject.toml README.md LICENSE ./
COPY ast_guard ./ast_guard
RUN python -m build --wheel --outdir /dist

FROM python:3.12-slim AS runtime
LABEL org.opencontainers.image.description="AST-based SAST scanner for Python with SARIF 2.1.0 output"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm -f /tmp/*.whl

RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin scanner
USER 10001
WORKDIR /src
ENTRYPOINT ["ast-guard"]
CMD ["--help"]
