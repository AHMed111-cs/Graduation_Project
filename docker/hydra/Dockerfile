# naqb/hydra:9.5 — online login brute force. INTRUSIVE: lab network only, Team-Lead approval required.
FROM alpine:3.20
RUN apk add --no-cache hydra \
 && adduser -D -u 10001 scan
USER scan
ENTRYPOINT ["hydra"]
