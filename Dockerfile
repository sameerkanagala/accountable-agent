FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN useradd app && mkdir -p /keys && chown -R app /app /keys
USER app
# Mount /keys as a secret or volume. If it is lost, new keys are made and old receipts stop verifying.
ENV PROOFAGENT_KEYS=/keys SECURE_COOKIE=1
EXPOSE 8000
CMD ["python", "-m", "proofagent.cli", "serve", "--host", "0.0.0.0"]
