FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY examples ./examples
COPY scenarios ./scenarios
RUN pip install . \
    && useradd --uid 10001 --create-home guard \
    && mkdir /app/.run \
    && chown guard:guard /app/.run

USER guard
ENTRYPOINT ["mcp-guard"]
CMD ["demo"]
