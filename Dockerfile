# syntax=docker/dockerfile:1
#
# Pontive Tollgate: one static binary on distroless static, run as nonroot.
# Built for linux/amd64 and linux/arm64 by cross-compiling on the build
# machine, so no emulation is needed:
#
#   docker buildx build --platform linux/amd64,linux/arm64 -t tollgate .
#
# The base images are pinned by digest; dependabot keeps them current.

FROM --platform=$BUILDPLATFORM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS build
WORKDIR /src
ENV GOWORK=off GOFLAGS=-mod=readonly CGO_ENABLED=0
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS TARGETARCH
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
      -o /out/tollgate ./cmd/tollgate

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="Pontive Tollgate" \
      org.opencontainers.image.description="Pontive's external authorization service for Envoy, Istio and agentgateway" \
      org.opencontainers.image.source="https://github.com/pontivehq/pontive-tollgate" \
      org.opencontainers.image.url="https://github.com/pontivehq/pontive-tollgate" \
      org.opencontainers.image.documentation="https://github.com/pontivehq/pontive-tollgate#readme" \
      org.opencontainers.image.vendor="Pontive" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /out/tollgate /tollgate
USER nonroot:nonroot
# The map is mounted here; PONTIVE_SECRET_KEY comes from the environment.
ENV TOLLGATE_MAP=/etc/tollgate/tollgate.yaml
# 9001: the gateway's gRPC port. 9090: /metrics, /healthz and /readyz.
EXPOSE 9001 9090
ENTRYPOINT ["/tollgate"]
