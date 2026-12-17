# Pontive Tollgate

**Pontive's external authorization service for Envoy, Istio and agentgateway.**

Tollgate is an `ext_authz` gRPC server you run beside your gateway. For every call to your API or MCP server it:

- verifies the Pontive access token locally, audience included;
- reads the route, or the MCP tool and its arguments from the JSON-RPC body;
- for the routes and tools you map, asks Pontive whether this caller may do this, with approvals, and for paid calls whether it may be paid for, charging it in the same decision;
- answers the gateway in the same words as the Pontive SDKs, and tells your backend who called.

Charging is opt-in per route: an entry with a billing feature is checked and charged, any other only checked.

## Status: under construction

Not released yet. This build verifies tokens, reads MCP calls, holds tools and routes to their scopes, and lets unmapped calls through or refuses them. An entry that names a `permission` or a `feature` is not decided yet: Tollgate refuses its calls with `503` and logs why, and never lets them through. Deciding them with Pontive, metrics, health checks and the image come next.

## How it works

The gateway calls `envoy.service.auth.v3.Authorization/Check` for each request, over gRPC. Tollgate answers it in this order:

1. **Public paths pass** with no token: the protected resource metadata (`/.well-known/oauth-protected-resource…`) and CORS preflights.
2. **The token is verified locally**, with [pontive-go](https://github.com/pontivehq/pontive-go): the issuer from the map's list, `aud` equal to the API's identifier, `typ` `at+jwt`, `exp`, `nbf` and the signature against the issuer's cached keys. A missing or failing token is `401` with a `WWW-Authenticate` challenge naming the resource metadata.
3. **The call is read.** On the MCP path, the JSON-RPC body: a `tools/call`'s tool name and arguments, with `Mcp-Method` and `Mcp-Name` held to the body (`400` when they disagree). A 2025-03-26 batch holding a mapped call is refused; methods other than `tools/call` pass on the token alone. Elsewhere, the first route whose method and path template match.
4. **Scopes first.** A route's `scopes`, every one, or for a tool any scope of the API that lists it. Missing is `403 insufficient_scope`, naming the scopes, which a client steps up from; a tool no scope lists is `403`.
5. **No entry:** allowed with `unmapped: verify`, the default; refused with `unmapped: deny`.
6. **An entry with a permission or a feature** is decided by Pontive: a live permission check, and for a paid call a decision that charges it (coming next).

On an allow, Tollgate removes every `x-pontive-*` header the client sent and sets its own, `x-pontive-sub` and `x-pontive-client-id`, so your backend can trust them behind the gateway. The token is forwarded unchanged. A refusal carries the status, headers and body the SDKs answer with.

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

```sh
go run ./cmd/tollgate -check -map tollgate.yaml   # check the map, then exit
PONTIVE_SECRET_KEY=pontive_sk_… go run ./cmd/tollgate -map tollgate.yaml -listen :9001
```

| Flag | Environment | Default |
|---|---|---|
| `-map` | `TOLLGATE_MAP` | `tollgate.yaml` |
| `-listen` | `TOLLGATE_LISTEN` | `:9001` |
| `-management-url` | `PONTIVE_MANAGEMENT_URL` | the region the secret key names |
| `-max-body-bytes` | `TOLLGATE_MAX_BODY_BYTES` | 1 MiB |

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

Tollgate's gRPC port is for the gateway alone: keep other callers out of it.

## License

MIT
