# HTTP honeypot (PROJECT_SPEC Sections 6 and 7.2). Role 5.
# The honeypot has no outbound connections and does not use the shared package (T-09).
# Wiring into docker-compose.yml (networks, volumes, sensor agent) belongs to Role 2.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

RUN pip install --no-cache-dir "fastapi>=0.111" "uvicorn>=0.30" \
    && useradd --system --no-create-home --uid 10001 honeypot \
    && mkdir -p /var/log/http-honeypot \
    && chown honeypot /var/log/http-honeypot

WORKDIR /srv/http-honeypot
COPY honeypot_app.py honeypot_classify.py ./

USER honeypot

# Listens on 8080 (non-root); the PUBLIC port is mapped by Compose and reported to the engine
# through HTTP_HONEYPOT_PUBLIC_PORT (default 80). --no-server-header: uvicorn's own header
# would give the honeypot away (Section 9.2).
EXPOSE 8080
CMD ["uvicorn", "honeypot_app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8080", \
     "--no-server-header", "--no-access-log"]
