# ServerShield dashboard. Build:  docker build -t servershield .
# Run:  docker run -p 127.0.0.1:8000:8000 -v servershield-data:/data servershield
# Put an HTTPS proxy in front, and add -e TRUST_PROXY=1 only when that proxy is the only way in (see DEPLOY.md).
# Then open /signup to create an account.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SERVERSHIELD_DB=/data/servershield.db

WORKDIR /app
COPY server/requirements.txt server/requirements.txt
RUN pip install --no-cache-dir -r server/requirements.txt

COPY server server
COPY agent agent

# Run as a normal user; the database lives on a volume so it survives redeploys.
RUN useradd --system --no-create-home servershield \
    && mkdir -p /data && chown servershield /data
USER servershield
VOLUME ["/data"]
WORKDIR /app/server
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"

# One worker (see gunicorn.conf.py): background jobs run exactly once. It reads $PORT when the platform sets one.
CMD ["gunicorn", "app:app", "-c", "gunicorn.conf.py"]
