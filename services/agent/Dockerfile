# 분석 에이전트. 근거 문서 색인도 같은 이미지로 한다. 저장소 루트에서 만든다: just images
FROM ghcr.io/astral-sh/uv:0.13.17-python3.14-trixie-slim@sha256:4648f52de7c1fa4f0c72f5db9e57aac7eb079ffa2c0be692b7fe39ac0fd50fd3 AS build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY services/agent/pyproject.toml services/agent/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY services/agent/src src
RUN uv sync --frozen --no-dev --no-editable

FROM python:3.14.11-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
COPY --from=build /app/.venv /app/.venv
COPY services/agent/knowledge /app/knowledge
WORKDIR /app
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 8091
CMD ["python", "-m", "defenseloop_agent.server"]
