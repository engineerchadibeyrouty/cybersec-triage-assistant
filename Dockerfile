# ── Base image ──────────────────────────────────────────
FROM python:3.11-slim

# ── Non-root user for security ──────────────────────────
RUN useradd -m -u 1000 appuser

# ── Working directory ───────────────────────────────────
WORKDIR /app

# ── Install dependencies ────────────────────────────────
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# ── Copy project files ──────────────────────────────────
COPY app/ ./app/
COPY data/ ./data/

# ── Give appuser ownership and ensure data dir is writable ──
RUN mkdir -p /app/data && chown -R appuser:appuser /app && chmod -R 777 /app/data

# ── Switch to non-root user ─────────────────────────────
USER appuser

# ── Expose Gradio port ──────────────────────────────────
EXPOSE 7860

# ── Health check ────────────────────────────────────────
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:7860')"

# ── Start the app ───────────────────────────────────────
CMD ["python", "app/interface.py"]