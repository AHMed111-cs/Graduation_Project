# naqb/ffuf:2.1.0 — content/parameter fuzzer. Build on a network with registry + proxy access.
FROM golang:1.23-alpine AS build
RUN go install github.com/ffuf/ffuf/v2@v2.1.0
FROM alpine:3.20
RUN adduser -D -u 10001 scan
COPY --from=build /go/bin/ffuf /usr/local/bin/ffuf
USER scan
ENTRYPOINT ["ffuf"]
