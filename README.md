# Pontive Tollgate

**Pontive's external authorization service for Envoy, Istio and agentgateway.**

Tollgate is an `ext_authz` gRPC server you run beside your gateway. For every call to your API or MCP server it:

- verifies the Pontive access token locally, audience included;
- reads the route, or the MCP tool and its arguments from the JSON-RPC body;
- for the routes and tools you map, asks Pontive whether this caller may do this, with approvals, and for paid calls whether it may be paid for, charging it in the same decision;
- answers the gateway in the same words as the Pontive SDKs, and tells your backend who called.

Charging is opt-in per route: an entry with a billing feature is checked and charged, any other only checked.

Status: under construction, per pontive-spec 58. Not released yet.

## License

MIT
