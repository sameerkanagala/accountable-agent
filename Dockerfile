FROM python:3.15-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd app && mkdir -p /keys && chown -R app /app /keys
USER app
ENV PROOFAGENT_KEYS=/keys SECURE_COOKIE=1
# The same image runs either service:
#   agent        (default)  set KEEPER_URL and KEEPER_TOKEN. Holds no keys and needs no volume.
#   key service  python -m proofagent.cli keeper   set KEEPER_TOKEN and mount a volume at /keys.
# Without KEEPER_URL the agent starts its own key service beside it: simple, but both share one container.
CMD ["python", "-m", "proofagent.cli", "serve", "--host", "0.0.0.0"]
