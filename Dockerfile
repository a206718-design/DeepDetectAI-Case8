FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY src/ ./src/
COPY demo/ ./demo/
COPY sast/ ./sast/
COPY run_demo.py ./

RUN useradd --create-home --shell /usr/sbin/nologin appuser && chown -R appuser:appuser /app
USER appuser

CMD ["python", "run_demo.py"]
