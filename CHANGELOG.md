# Changelog

## [0.1.5](https://github.com/pontivehq/tollgate/compare/v0.1.4...v0.1.5) (2026-12-19)


### Bug Fixes

* **deps:** pontive-go v0.23.13, whose transactions package asks POST /v1/transactions/authorize ([143d91e](https://github.com/pontivehq/tollgate/commit/143d91e3c0221a79671fa0ef02519b8a300dbbca))
* **deps:** pontive-go v0.23.14, whose ToolTransactionID has its name back ([023a116](https://github.com/pontivehq/tollgate/commit/023a116d8e577e2f58c224e697c7d33f32537947))

## [0.1.4](https://github.com/pontivehq/tollgate/compare/v0.1.3...v0.1.4) (2026-12-18)


### Bug Fixes

* **deps:** pontive-go v0.23.9, the calls a caller can fix answered as CallerErrors in the same words ([3b334fa](https://github.com/pontivehq/tollgate/commit/3b334fa6900ba48e3487837138fd85868807a959))

## [0.1.3](https://github.com/pontivehq/tollgate/compare/v0.1.2...v0.1.3) (2026-12-17)


### Features

* TLS and optional mTLS on the gRPC port, the certificate reloaded when its files change ([27104b6](https://github.com/pontivehq/tollgate/commit/27104b65b8d4bf31183d7e0ff3fac21570a318d2))

## [0.1.2](https://github.com/pontivehq/tollgate/compare/v0.1.1...v0.1.2) (2026-12-17)


### Bug Fixes

* answer within -decision-timeout when the gateway sends no deadline, and retry consume_busy only while it allows ([ee2f243](https://github.com/pontivehq/tollgate/commit/ee2f2437c0eac8c57c876a1cc369f5e42d2c8d26))
* **deps:** pontive-go v0.23.7, whose session transaction id is hashed so agentgateway's long session ids fit ([e238ee8](https://github.com/pontivehq/tollgate/commit/e238ee8036bea60408dc3d01a44684d2a4b0c835))
* no refusal carries an error's text, an invalid transaction id said in the caller's terms ([7d8dac3](https://github.com/pontivehq/tollgate/commit/7d8dac3b16d7a6d084ff440202b01e7bb9e1b9b3))
* read the check's reason, an unreachable check, pending late writes and the route call from pontive-go v0.23.6 ([17a79f1](https://github.com/pontivehq/tollgate/commit/17a79f14faf06f6ed5b0eba55bb77b16af75500c))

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
