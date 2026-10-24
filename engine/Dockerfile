# Analysis engine image (PROJECT_SPEC Section 7.2). Build context: repository root.
# Stage 1 builds wheels of our own packages; stage 2 installs wheels only (`--only-binary :all:`),
# so no third-party setup script runs, and only the hashed versions in requirements.lock.
FROM python:3.12-slim AS build
WORKDIR /src
COPY shared/ shared/
COPY engine/ engine/
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /wheels ./shared ./engine

FROM python:3.12-slim
COPY engine/requirements.lock /tmp/requirements.lock
COPY --from=build /wheels /wheels
# No root inside the container; the engine needs no privileges.
RUN pip install --no-cache-dir --only-binary :all: --require-hashes -r /tmp/requirements.lock \
    && pip install --no-cache-dir --only-binary :all: --no-deps --no-index /wheels/*.whl \
    && pip check \
    && rm -rf /wheels /tmp/requirements.lock \
    && useradd --system --uid 10001 engine
USER engine
CMD ["python", "-m", "threatnet_engine.main"]
