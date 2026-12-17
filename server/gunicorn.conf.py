"""Production settings for gunicorn (used by render.yaml and the Dockerfile).

One worker with threads: ServerShield keeps its data in SQLite and runs a background watchdog (quiet-agent alerts,
scheduled outside scans) in each worker process. A single process means every job runs exactly once.
"""
import os

bind = f"0.0.0.0:{os.environ.get('PORT', '8000')}"
workers = 1
threads = int(os.environ.get("GUNICORN_THREADS", "8"))
timeout = 60                 # outside scans run in the background, so requests themselves are short
graceful_timeout = 20
keepalive = 5
accesslog = "-"
errorlog = "-"
loglevel = "info"
