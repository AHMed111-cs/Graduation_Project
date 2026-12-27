# naqb/snmp-check:0.1.0 — SNMP community-string brute force (onesixtyone) + snmp tools.
FROM alpine:3.20
RUN apk add --no-cache onesixtyone net-snmp-tools \
 && adduser -D -u 10001 scan
USER scan
ENTRYPOINT ["onesixtyone"]
