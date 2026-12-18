![Pontive Tollgate: external authorization for Envoy, Istio and agentgateway](https://raw.githubusercontent.com/pontivehq/tollgate/main/.github/assets/banner.png)

# Pontive Tollgate

**Pontive's external authorization service for Envoy, Istio and agentgateway.**

Tollgate is an external authorization (`ext_authz`, ext-authz) gRPC server you run beside your gateway. For every call to your API or MCP server it:

- verifies the Pontive access token locally, audience included;
- reads the route, or the MCP tool and its arguments from the JSON-RPC body;
- for the routes and tools you map, asks Pontive whether this caller may do this, with approvals, and for paid calls whether it may be paid for, charging it in the same decision;
- answers the gateway in the same words as the Pontive SDKs, and tells your backend who called.

Charging is opt-in per route: an entry with a billing feature is checked and charged, any other only checked.

<!-- x-release-please-start-version -->

**Status:** released; the latest release is 0.1.4. To set it up beside Envoy, Istio or agentgateway, follow the guide [Authorize calls at your gateway](https://www.pontive.com/docs/guides/authorize-calls-at-your-gateway).

<!-- x-release-please-end -->

## How it works

The gateway calls `envoy.service.auth.v3.Authorization/Check` for each request, over gRPC. Tollgate answers it in this order:

1. **Public paths pass** with no token: the protected resource metadata (`/.well-known/oauth-protected-resource…`) and CORS preflights.
2. **The token is verified locally**, with [pontive-go](https://github.com/pontivehq/pontive-go): the issuer from the map's list, `aud` equal to the API's identifier, `typ` `at+jwt`, `exp`, `nbf` and the signature against the issuer's cached keys. A missing or failing token is `401` with a `WWW-Authenticate` challenge naming the resource metadata; a failing one's `error_description` names the cause in fixed words, such as `the token has expired`, never the text of the error behind it.
3. **The call is read.** On the MCP path, the JSON-RPC body: a `tools/call`'s tool name and arguments, with `Mcp-Method` and `Mcp-Name` held to the body (`400` when they disagree). A 2025-03-26 batch holding a mapped call is refused; methods other than `tools/call` pass on the token alone. Elsewhere, the first route whose method and path template match.
4. **Scopes first.** A route's `scopes`, every one, or for a tool any scope of the API that lists it. Missing is `403 insufficient_scope`, naming the scopes, which a client steps up from; a tool no scope lists is `403`.
5. **No entry:** allowed with `unmapped: verify`, the default; refused with `unmapped: deny`.
6. **The approval gate.** A tool the token reaches only through one of its `approval_scopes` is checked with Pontive as the SDKs' gate checks it, bound to the digest of its arguments.
7. **An entry with a permission** is asked of Pontive on every call, never cached: a check by token on AuthZEN, naming the API's identifier as `audience` so Pontive refuses a token minted for another API too. A permission with no `resource` is decided on the token's organization, or on the instance for a token with none.
8. **An entry with a feature** is paid: one decision checks the permission and charges the feature in the same request, `consume` mode, with the call's transaction id, its `audience`, and its `call_digest`: the digest of the tool's name and arguments, or of the route's method, path template, path parameters and query, as the SDKs send it. The request bodies are the SDKs', byte for byte.

A permission that needs a person's approval asks for it, with the entry's `summary`, and for a tool the digest of its arguments; the call is refused until the person approves, then the same call is let through.

### What your backend sees

On an allow, Tollgate removes every `x-pontive-*` header the client sent and sets its own, so your backend can trust them behind the gateway:

| Header | Value |
|---|---|
| `x-pontive-sub` | The token's subject. |
| `x-pontive-actor`, `x-pontive-agent-instance` | The agent behind the call, a delegated token's actor or an agent's own token, and its running copy; absent when no agent made the call. |
| `x-pontive-org-id` | The token's organization. |
| `x-pontive-client-id` | The client the token was issued to. |
| `x-pontive-transaction-id` | A paid call's transaction id. |
| `x-pontive-decision` | `allowed` when Pontive decided the call, `replayed` for a paid call whose transaction id answered an earlier decision, `verified` for a call let through on its token and scopes alone. |

The token is forwarded unchanged. The same values go into the gateway's dynamic metadata, named without the prefix: Envoy's access log reads them as `%DYNAMIC_METADATA(envoy.filters.http.ext_authz:sub)%`, and its rate limits can count per caller with them.

### Refusals

A refusal carries the status, headers and body the SDKs answer with: `403 insufficient_permission` for a permission not held, `403 approval_required` with the approval's id, URL and `Retry-After`, `402` with the limit for a limit reached, `429` with `Retry-After` when billing stays busy past the gateway's timeout, `422 idempotency_key_reused` or `idempotency_key_exhausted`, `400 transaction_id_required`, `400 invalid_request` for a call that cannot be decided as sent, saying why in words of its own and never an error's text, which may quote what the caller sent, and `503 authorization_unavailable` or `entitlement_unavailable` when Pontive does not answer. Nothing is let through that Pontive did not decide.

On the MCP path, as the SDKs' MCP adapters answer, every refusal but a `401` and a `403 insufficient_scope`, which the client acts on, is a `200` JSON-RPC result with `isError: true` and the SDKs' text, so the model reads why its tool was not run: `The tool "pay_invoice" was not run: the agent does not hold the permission.` The gateway passes it to the client as it does any denial. An issuer's key set that cannot be read is still an HTTP `503`: the token was not verified, and no tool call was read.

### Transaction ids and replays

A paid call needs a transaction id, the same on every retry of it, so a retry is not charged twice. On a route it is the `Idempotency-Key` header; on MCP the map's `transaction_id`, else the tool's `idempotency_key` argument, else, where the client has a session, `{h}:{id}`: `h` the first 32 hex characters of the SHA-256 of the `Mcp-Session-Id`, which may be longer than a transaction id may be, and `id` the JSON-RPC request's id. Without one the call is refused `400 transaction_id_required`, on MCP a tool error asking for the argument; one that is not 1 to 128 printable ASCII characters is refused `400 invalid_request`, on MCP a tool error. A retry with the same transaction id is answered with the first decision, `replayed`, and charged nothing; it must be the same call, by its `call_digest`, or it is refused `idempotency_key_reused`, and a transaction id is replayed at most three times within a day, then refused `idempotency_key_exhausted`. An entry with `transaction_id: attempt` takes a new id for every call instead.

Arguments that name a member twice are refused before any expression reads them: the tool might read the other one.

### When billing does not answer

When identity answers and billing does not, a paid call is let through only if its feature's `on_unavailable` is `allow`, as Pontive answered it the last time this Tollgate decided that feature for the same paying organization; otherwise, and for a feature it has not decided for that payer yet, it is refused `503 entitlement_unavailable`. The usage of each call let through is a late write: Tollgate holds it in memory and records it with billing's record-only consume, under the call's transaction id, once billing answers. `tollgate_late_writes_pending` counts them; on `SIGTERM` Tollgate writes those left before it stops, and logs each one it has to give up with its transaction id. When identity does not answer, nothing is let through.

### Paths

Tollgate and your backend must agree on which route a path is. Tollgate matches a path decoded, ignoring the query, empty segments and the case of literal segments, so `/V1//invoices/inv_1/pay/` is `/v1/invoices/{id}/pay`. It refuses `400` a path with a `.` or `..` segment, an encoded `/` or `\`, or a bad percent-encoding. A `GET` route also matches `HEAD`. Turn on your gateway's path normalization, such as Envoy's `normalize_path` and `merge_slashes`, so the backend sees the same path.

## The map: `tollgate.yaml`

One map guards one registered API:

```yaml
version: 1
resource: https://mcp.acme.com/mcp            # the API's identifier: tokens must carry it in aud
issuers: [https://acme.auth.us.pontive.app]
api_id: api_7Hc2                               # its scopes and their tools, read from Pontive
unmapped: verify                               # verify | deny

mcp:
  path: /mcp
  tools:
    pay_invoice:
      permission: invoice_pay
      resource: { type: invoice, id: mcp.tool.arguments.invoice_id }
      feature: ai_credits
      quantity: "12"
      summary: '"Pay invoice " + mcp.tool.arguments.invoice_id'
    search_docs:                                 # no feature: asked live, never charged
      permission: doc_search
      resource: { type: project, id: mcp.tool.arguments.project_id }
    list_files:                                  # its scope alone, even with unmapped: deny

routes:
  - match: { method: POST, path: "/v1/invoices/{id}/pay" }
    scopes: [invoices:pay]
    permission: invoice_pay
    resource: { type: invoice, id: route.id }
    feature: ai_credits
    quantity: "12"
    transaction_id: request.headers["idempotency-key"]
  - match: { method: GET, path: /v1/invoices }
    scopes: [invoices:read]
```

**The API.** `resource` is the API's identifier, exactly as registered; `issuers` are your instance's issuers, its auth domain and any custom domain.

**Scopes and their tools.** With `api_id`, Tollgate reads the API's scopes and the MCP tools each admits from Pontive, with the secret key, and refreshes them every five minutes. Without it, list them in the file, in the management API's shape, and Tollgate makes no call to Pontive at start:

```yaml
scopes:
  - key: files:read
    tools: [{ name: read_file }, { name: list_files }]
```

**Entries.** Each route or tool entry may name:

| Key | What it is |
|---|---|
| `scopes` | A route's scopes, every one required. A tool's scopes are the API's that list it. |
| `permission` | A permission asked of Pontive on every call. |
| `resource` | `{ type, id }`: what the permission is decided on; `id` is an expression. |
| `feature` | A metered feature the call consumes: the call is paid. Needs `permission` and `resource`. |
| `quantity` | How much of the feature, an expression; 1 when absent. |
| `summary` | What a person approving the call is shown, an expression. |
| `transaction_id` | The paid call's id, the same on every retry, an expression. By default the `Idempotency-Key` header on a route; on MCP the `idempotency_key` argument, else the session and JSON-RPC id where the client has a session. `attempt` takes a new id per call instead, so a retry may be charged twice. |

A call priced after it runs cannot be charged at the gateway, which sees only the request, so `lines` is refused: keep such calls in your backend with the SDK's `requireAndHold`.

**Expressions** are [CEL](https://cel.dev), compiled and type-checked when the map loads, with agentgateway's names:

| Name | Value |
|---|---|
| `request.method`, `request.path` | The method, and the path without the query |
| `request.headers["name"]` | A header, by lower-case name |
| `route.<param>` | A route's path parameter: `route.id` for `/v1/invoices/{id}/pay` |
| `mcp.tool.name`, `mcp.tool.arguments` | An MCP tool's name and its arguments: `mcp.tool.arguments.invoice_id` |
| `jwt.<claim>` | A claim of the verified token: `jwt.sub` |

Every mistake is refused at load with the file and the line:

```
tollgate.yaml:16: routes[0].resource.id: ERROR: <input>:1:1: undeclared reference to 'route'
 | route.invoice
 | ^
the route's path template's parameters are route.id
```

## Running it

The image is `ghcr.io/pontivehq/tollgate`, for `linux/amd64` and `linux/arm64`: one static binary on distroless, running as a non-root user. Each release is tagged `vX.Y.Z`, and `vX.Y` moves to the latest patch; the release notes name the digest. Pin the digest.

<!-- x-release-please-start-version -->
```sh
docker run --rm -e PONTIVE_SECRET_KEY -p 9001:9001 -p 9090:9090 \
  -v "$PWD/tollgate.yaml:/etc/tollgate/tollgate.yaml:ro" \
  ghcr.io/pontivehq/tollgate:v0.1.4
```
<!-- x-release-please-end -->

From source:

```sh
go run ./cmd/tollgate -check -map tollgate.yaml   # check the map, then exit
PONTIVE_SECRET_KEY=pontive_sk_… go run ./cmd/tollgate -map tollgate.yaml
```

| Flag | Environment | Default |
|---|---|---|
| `-map` | `TOLLGATE_MAP` | `tollgate.yaml`; `/etc/tollgate/tollgate.yaml` in the image |
| `-listen` | `TOLLGATE_LISTEN` | `:9001`, the gateway's gRPC port |
| `-metrics-listen` | `TOLLGATE_METRICS_LISTEN` | `:9090`: `/metrics`, `/healthz` and `/readyz` |
| `-management-url` | `PONTIVE_MANAGEMENT_URL` | the region the secret key names |
| `-max-body-bytes` | `TOLLGATE_MAX_BODY_BYTES` | 1 MiB |
| `-decision-timeout` | `TOLLGATE_DECISION_TIMEOUT` | `3s`: the deadline of a Check the gateway sends none with, such as agentgateway's |
| `-tls-cert` | `TOLLGATE_TLS_CERT` | none: plain gRPC. A PEM certificate chain, the leaf first; the gRPC port serves TLS. Set with `-tls-key` |
| `-tls-key` | `TOLLGATE_TLS_KEY` | none. The certificate's PEM private key |
| `-tls-client-ca` | `TOLLGATE_TLS_CLIENT_CA` | none. A PEM bundle of CAs: mTLS, a client certificate that chains to one of them required. Needs `-tls-cert` and `-tls-key` |
| `-check` | | check the map, and the TLS files when set, then exit |
| `-version` | | print the version, then exit |

The secret key, a `decision` key of your instance, comes from `PONTIVE_SECRET_KEY` only, never a flag or the map. It is required with `api_id` and for entries that ask Pontive.

The gateway sends Tollgate the body of MCP requests, and fails closed. For Envoy:

```yaml
- name: envoy.filters.http.ext_authz
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    transport_api_version: V3
    grpc_service:
      envoy_grpc: { cluster_name: pontive_tollgate }
      timeout: 3s
    failure_mode_allow: false
    with_request_body: { max_request_bytes: 1048576, allow_partial_message: false }
```

For Istio, an extension provider in the mesh config and an `AuthorizationPolicy` with `action: CUSTOM`, on a workload's sidecar or, in ambient mode, its waypoint:

```yaml
meshConfig:
  extensionProviders:
  - name: pontive
    envoyExtAuthzGrpc:
      service: tollgate.pontive.svc.cluster.local
      port: 9001
      timeout: 3s
      failOpen: false
      statusOnError: "403"
      includeRequestBodyInCheck: { maxRequestBytes: 1048576 }
---
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: { name: files-mcp-pontive, namespace: files }
spec:
  selector: { matchLabels: { app: files-mcp } }     # or targetRefs to a waypoint in ambient mode
  action: CUSTOM
  provider: { name: pontive }
  rules: [{}]
```

Envoy and Istio send their timeout with each Check, and Tollgate answers within it: every call to Pontive, and every retry of a decision billing answered busy, ends 100 ms before it, so the gateway gets Tollgate's answer, such as `429` with `Retry-After`, rather than its own failure. agentgateway sends none: give its `extAuthz` policy a 3 s `requestTimeout`, and set `-decision-timeout` to the same.

Tollgate's gRPC port is for the gateway alone: every Check it answers can spend a paid decision. Keep other callers out of it: with a NetworkPolicy, and where the network between them is not yours alone, with mTLS.

### TLS and mTLS

The gRPC port is plain gRPC by default. That is right in a service mesh, whose own mTLS encrypts the hop and proves who calls, and with Tollgate in the gateway's pod or on its host. Elsewhere, give it a certificate:

- **TLS:** `-tls-cert` and `-tls-key`, set together. The port serves TLS 1.2 or later, with ALPN `h2`, which gRPC needs, and Go's cipher suites less those HTTP/2 forbids.
- **mTLS:** `-tls-client-ca` as well, a PEM bundle of CAs. A client must present a certificate that chains to one of them, with the `client auth` usage if it lists usages, or the handshake fails and no Check is read. Every certificate those CAs issue gets in, so keep a CA for the gateway alone. Tollgate does not log a refused handshake, which anyone reaching the port could cause; the gateway's own logs and TLS statistics show it.

Half the flags is an error at start: a certificate without its key, or a client CA without both. `-check` reads the files too, says when the certificate expires, and fails on one that has expired.

**Renewals need no restart.** Every 5 seconds Tollgate reads the three files again. When they changed and load, the next handshake gets the new key pair and CA bundle; connections already open keep theirs. A change that does not load, such as a key that does not match its certificate or a file half written, is logged as a warning and counted in `tollgate_tls_reloads_total{result="failed"}`, and the last good files are served until one does. This follows cert-manager's renewals and a Kubernetes Secret volume, which swaps its files through a symlink. Mount the Secret as a directory: a `subPath` mount is never updated.

`/metrics`, `/healthz` and `/readyz` stay plain HTTP on the metrics port, whatever the gRPC port serves, so probes and Prometheus need no certificate. Keep that port inside your network, as the NetworkPolicy does.

**Envoy:** a `transport_socket` on Tollgate's cluster, beside its `http2_protocol_options`. It verifies Tollgate's certificate against your CA, for the name the gateway dials, and offers ALPN `h2`; for mTLS it presents the gateway's client certificate. Leave `tls_certificates` out for TLS alone:

```yaml
- name: pontive_tollgate
  # type, connect_timeout, http2_protocol_options and load_assignment as before
  transport_socket:
    name: envoy.transport_sockets.tls
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
      sni: tollgate.pontive.svc.cluster.local
      common_tls_context:
        alpn_protocols: [h2]
        validation_context:
          trusted_ca: { filename: /etc/envoy/tollgate/ca.crt }
          match_typed_subject_alt_names:
            - san_type: DNS
              matcher: { exact: tollgate.pontive.svc.cluster.local }
        tls_certificates:                     # mTLS only
          - certificate_chain: { filename: /etc/envoy/tollgate/tls.crt }
            private_key: { filename: /etc/envoy/tollgate/tls.key }
```

[`deploy/compose/tls/envoy.yaml`](deploy/compose/tls/envoy.yaml) is the same for the Compose example, where the name is `tollgate`. Envoy reads files named in its static configuration once; to renew its own client certificate without a restart, deliver it over SDS.

**Istio:** in the mesh, leave Tollgate's TLS off. With Tollgate in the mesh, a sidecar or ambient, the mesh's mTLS covers the hop, and an `AuthorizationPolicy` on Tollgate's port can admit only your gateway's identities. Tollgate's own TLS is for a Tollgate outside the mesh: a `DestinationRule` for its host with `tls.mode: SIMPLE`, or `MUTUAL` with the gateway's client certificate, has the proxies originate it.

**agentgateway:** a `backendTLS` policy under the `extAuthz` policy's `policies`, beside its `requestTimeout`; leave `cert` and `key` out for TLS alone:

```yaml
extAuthz:
  host: tollgate.pontive.svc.cluster.local:9001
  # protocol, failureMode and includeRequestBody as before
  policies:
    http:
      requestTimeout: 3s
    backendTLS:
      root: /etc/agentgateway/tollgate/ca.crt
      cert: /etc/agentgateway/tollgate/tls.crt   # mTLS only
      key: /etc/agentgateway/tollgate/tls.key    # mTLS only
      alpn: [h2]
```

### Deploying

- **Kubernetes:** [`deploy/kubernetes`](deploy/kubernetes) is a Kustomization: two replicas spread across nodes with a PodDisruptionBudget, probes on `/readyz` and `/healthz`, a read-only non-root container, the map as a ConfigMap, a Service, and a NetworkPolicy that lets in only your gateway and your Prometheus, and lets out only DNS and HTTPS. Edit `tollgate.yaml` and the NetworkPolicy's selectors, create the Secret holding `PONTIVE_SECRET_KEY` yourself, then `kubectl apply -k deploy/kubernetes`. For TLS or mTLS on the gRPC port, turn on the [`tls`](deploy/kubernetes/tls) component in `kustomization.yaml`: a cert-manager Certificate from an issuer you name, its Secret mounted at `/etc/tollgate-tls`, and the three variables, the client CA being the issuer's `ca.crt`.
- **Docker Compose:** [`deploy/compose`](deploy/compose) runs Envoy, with the filter above, in front of a sample upstream that echoes what it receives. Edit `tollgate.yaml`, set `PONTIVE_SECRET_KEY`, and `docker compose -f deploy/compose/compose.yaml up`; Envoy listens on `localhost:8080`. For mTLS between Envoy and Tollgate, run [`deploy/compose/tls/certs.sh`](deploy/compose/tls/certs.sh), which makes a CA and the two certificates, and add `-f deploy/compose/tls/compose.yaml`.

CI runs that Compose file on every push, with Tollgate built from the commit and a stand-in Pontive whose decision route answers as the SDKs' shared vectors do, through the cases of the conformance plan a stand-in can prove, then again with mTLS between Envoy and Tollgate and a certificate renewed while it runs ([`test/envoy`](test/envoy)). The `istio` workflow runs them through Istio on kind as well, weekly, on each release and by hand: Istio's `CUSTOM` action with Tollgate as the mesh's extension provider, through a sidecar and through an ambient waypoint ([`test/istio`](test/istio)).

## Operating it

**Metrics,** in Prometheus's format on `/metrics` of the metrics port:

| Metric | What it counts |
|---|---|
| `tollgate_checks_total{outcome, reason, refused_by, entry}` | Checks answered. `outcome` is `public`, `verified`, `allowed`, `replayed`, `refused`, or `error` for a `5xx`, for Pontive not answering, which an MCP call gets as a tool error, or for a Check the gateway gave up on; `reason` is the refusal's code, such as `invalid_token` or `insufficient_scope`; `entry` names the map entry, empty for an unmapped call. |
| `tollgate_check_duration_seconds{outcome}` | How long a Check took. |
| `tollgate_checks_in_flight` | Checks being answered. |
| `tollgate_pontive_requests_total{call, result}` | Requests to Pontive: `call` is `keys`, `scopes`, `metadata`, `check`, `decision`, the late writes among them, or `other`; `result` the status class, or `error` when no answer came. |
| `tollgate_pontive_request_duration_seconds{call}` | How long Pontive took. |
| `tollgate_scopes_refreshes_total{result}`, `tollgate_scopes_last_refresh_timestamp_seconds` | Reads of the API's scopes, and when the last good one was. A failed refresh keeps the last good copy. |
| `tollgate_late_writes_pending` | Late writes held until billing answers. |
| `tollgate_tls_certificate_expiration_timestamp_seconds` | When the certificate the gRPC port serves expires; shown only with TLS. |
| `tollgate_tls_reloads_total{result}` | Changes to the TLS files: `ok`, served from the next handshake, or `failed`, the last good files kept. |
| `tollgate_build_info{version, go_version}` | The build. |

Go's runtime and process metrics come with them. Alert on `outcome="error"`, on `time() - tollgate_scopes_last_refresh_timestamp_seconds` growing past a few refreshes, and with TLS on `tollgate_tls_certificate_expiration_timestamp_seconds - time()` falling under a week, which a renewal that never reaches Tollgate shows.

**Health.** `/healthz` answers `200` while the process runs. `/readyz` answers `200` once the gRPC port serves the loaded map and, for an MCP endpoint with `api_id`, once the API's scopes have been read; until then tool calls are refused as Pontive unavailable, `authorization_unavailable`, and Tollgate retries the read with a backoff.

**Logs** are JSON lines on stdout: one per refusal and per failure, with the method, the path without its query, the status, why, the entry, and the caller's `sub` and actor. Never the token, and never a tool's arguments.

**Traces** are sent over OTLP when the standard environment names an endpoint, `OTEL_EXPORTER_OTLP_ENDPOINT` or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`; otherwise Tollgate opens no connection for them. `OTEL_EXPORTER_OTLP_PROTOCOL` is `http/protobuf`, the default, or `grpc`; the exporter reads the rest of the `OTEL_*` variables, headers and TLS included, and `OTEL_SERVICE_NAME` defaults to `tollgate`. Each Check is a span joined to the gateway's `traceparent`, and each request to Pontive a child span that carries the trace on.

**Stopping.** On `SIGTERM` Tollgate stops being ready, stops taking Checks, answers the ones in flight, then writes the late writes they left behind, within the drain's deadline. A second signal stops it at once. The Kubernetes example sleeps 5 seconds in `preStop` first, so the gateway stops sending Checks before Tollgate stops taking them.

## Verifying the image

Each release's image is signed keylessly with [cosign](https://github.com/sigstore/cosign) by the workflow that published it, and carries a SLSA provenance attestation and an SPDX SBOM attestation, both in GitHub's attestation store and in the registry. The `cosign verify` below needs cosign v3 or later: the image is signed with cosign v3.1.6, and cosign v2.6.1 reports `no signatures found` for it. With the digest from the release notes:

```sh
IMAGE=ghcr.io/pontivehq/tollgate@sha256:…

cosign verify "$IMAGE" \
  --certificate-identity https://github.com/pontivehq/tollgate/.github/workflows/image.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify "oci://$IMAGE" --repo pontivehq/tollgate \
  --signer-workflow pontivehq/tollgate/.github/workflows/image.yml

gh attestation verify "oci://$IMAGE" --repo pontivehq/tollgate \
  --predicate-type https://spdx.dev/Document/v2.3
```

The first checks the signature; the second, the provenance: which workflow, repository and commit built the image; the third, the SBOM.

## Releases

Releases are cut by [release-please](https://github.com/googleapis/release-please) from the commits on `main`, and every release is a patch: `v0.1.0`, `v0.1.1`, …. The map's format carries `version: 1`; a change that would break a map is a new version the binary reads beside the old.

## License

MIT
