# naqb/sqlmap:1.8.11 — SQL injection detection/exploitation. INTRUSIVE: lab network only,
# and the worker refuses to run it without a Team-Lead disruptive approval.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
 && git clone --depth 1 --branch 1.8.11 https://github.com/sqlmapproject/sqlmap.git /opt/sqlmap \
 && apt-get purge -y git && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
RUN useradd -u 10001 -m scan
USER scan
ENTRYPOINT ["python", "/opt/sqlmap/sqlmap.py"]
