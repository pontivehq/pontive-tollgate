# Changelog

## [0.1.1](https://github.com/pontivehq/tollgate/compare/v0.1.0...v0.1.1) (2026-12-17)


### Features

* decide mapped entries with Pontive, charge paid calls, and answer MCP refusals as tool errors ([bdee5ac](https://github.com/pontivehq/tollgate/commit/bdee5acbba186affeff700c96d17853710723959))

## 0.1.0 (2026-12-17)


### Features

* an allow puts the x-pontive-* values it sets in the gateway's dynamic metadata ([7f8bf89](https://github.com/pontivehq/tollgate/commit/7f8bf8966e6b8b40fa0da1d513156edbccf0e243))
* example manifests, a Compose file with Envoy, and Envoy in CI against a stand-in Pontive ([77eefa1](https://github.com/pontivehq/tollgate/commit/77eefa1a6246218209d010491ec38c9c98d1815a))
* Prometheus metrics, OTLP traces, health checks and a drain on SIGTERM ([61cf3e5](https://github.com/pontivehq/tollgate/commit/61cf3e5a52c7f28cb78594224674febcf90f8bb7))
* the image, published to ghcr.io/pontivehq/tollgate on each release, signed and attested ([a03b9f5](https://github.com/pontivehq/tollgate/commit/a03b9f5066dd144ed6de29a0910a04511749b822))
* the map, tollgate.yaml, and the ext_authz gRPC server that answers by it ([7345d26](https://github.com/pontivehq/tollgate/commit/7345d260162bbef53808461aa1076a61429c5dd0))
