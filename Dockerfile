# syntax=docker/dockerfile:1
# One image, two binaries: relayd and the echo test peer. Nothing secret
# or environment-specific is baked in: the config file and every
# certificate are mounted at run time. Works with Docker and Podman.
#
# Production: pin both base images by digest (FROM image@sha256:...)
# and build with --build-arg VERSION=<git describe>.
FROM golang:1.27.3-alpine AS build
ARG VERSION=dev
WORKDIR /src
COPY go.mod ./
COPY internal/ ./internal/
COPY sdk/ ./sdk/
COPY cmd/ ./cmd/
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/relayd ./cmd/apps/relayd \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/echo ./cmd/apps/echo

FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /out/relayd /usr/local/bin/relayd
COPY --from=build /out/echo /usr/local/bin/echo
# 9000: data plane (relayd), 9001: echo target, 9090: admin (metrics, health).
EXPOSE 8443 9000 9001 9002 9090
USER nobody
# No ENTRYPOINT: compose `command:` must replace the whole command, so
# the echo service can run the echo binary from the same image.
CMD ["/usr/local/bin/relayd", "-config", "/etc/relayd/config.yaml"]
