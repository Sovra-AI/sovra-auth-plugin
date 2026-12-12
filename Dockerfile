FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_LINK_MODE=copy
WORKDIR /app
RUN python -m pip install --no-cache-dir uv==0.9.17
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY src ./src
RUN uv sync --locked --no-dev --no-editable && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin sovra
USER 10001:10001
ENTRYPOINT ["/app/.venv/bin/sovra-auth"]
