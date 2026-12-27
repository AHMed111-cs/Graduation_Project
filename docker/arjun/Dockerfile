# naqb/arjun:2.2.7 — hidden HTTP parameter discovery.
FROM python:3.12-slim
RUN pip install --no-cache-dir arjun==2.2.7
RUN useradd -u 10001 -m scan
USER scan
ENTRYPOINT ["arjun"]
