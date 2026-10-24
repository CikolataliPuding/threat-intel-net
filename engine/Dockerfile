# Analysis engine image (PROJECT_SPEC Section 7.2). Build context: repository root.
FROM python:3.12-slim
WORKDIR /app
COPY shared/ shared/
COPY engine/ engine/
RUN pip install --no-cache-dir ./shared ./engine
# No root inside the container; the engine needs no privileges.
RUN useradd --system --uid 10001 engine
USER engine
CMD ["python", "-m", "threatnet_engine.main"]
