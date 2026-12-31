FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd app && mkdir -p /keys && chown -R app /app /keys
USER app
# Mount /keys as a volume. If it is lost, new keys are made and old receipts stop verifying.
ENV PROOFAGENT_KEYS=/keys SECURE_COOKIE=1
# Demo shortcut: `setup` keeps existing keys and approves whatever build was just deployed.
# In production, CI signs the release and the agent never holds that key.
CMD ["sh", "-c", "python -m proofagent.cli setup && exec python -m proofagent.cli serve --host 0.0.0.0 --port ${PORT:-8000}"]
