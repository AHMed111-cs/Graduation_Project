# naqb/ssh-audit:3.3.0 — SSH configuration and CVE audit.
FROM python:3.12-slim
RUN pip install --no-cache-dir ssh-audit==3.3.0
RUN useradd -u 10001 -m scan
USER scan
ENTRYPOINT ["ssh-audit"]
