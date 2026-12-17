#!/usr/bin/env bash
# The gateway tests against Envoy in Docker Compose (pontive-spec 58 §10):
# deploy/compose's Envoy and upstream, Tollgate built from this checkout,
# and the stand-in Pontive. Four rounds: the map's unmapped: verify, then
# deny, then Tollgate stopped, which the gateway must fail closed on, then
# unmapped: verify again with deploy/compose/tls, mTLS between Envoy and
# Tollgate, and a certificate renewed while Tollgate runs. After the first,
# Envoy's access log must hold Tollgate's dynamic metadata.
#
#   test/envoy/run.sh
set -euo pipefail
cd "$(dirname "$0")/../.."

export PONTIVE_SECRET_KEY=pontive_sk_us_e2e
export E2E_GATEWAY=http://127.0.0.1:8080
export E2E_STANDIN=http://127.0.0.1:18080
export E2E_TOLLGATE_METRICS=http://127.0.0.1:9090
export GOWORK=off

compose() { docker compose -p tollgate-e2e -f deploy/compose/compose.yaml -f test/envoy/compose.yaml "$@"; }
export -f compose
tls_compose() {
  docker compose -p tollgate-e2e -f deploy/compose/compose.yaml -f deploy/compose/tls/compose.yaml -f test/envoy/compose.yaml "$@"
}

# ready waits until Tollgate is ready and Envoy reaches it.
ready() {
  for _ in $(seq 1 60); do
    if curl -fsS -o /dev/null "$E2E_TOLLGATE_METRICS/readyz" 2>/dev/null &&
      curl -fsS -o /dev/null "$E2E_GATEWAY/.well-known/oauth-protected-resource/mcp" 2>/dev/null; then
      return 0
    fi
    sleep 1
  done
  echo "the stack did not get ready" >&2
  return 1
}

finish() {
  status=$?
  if [ "$status" -ne 0 ]; then compose logs --no-color --tail 200 >&2 || true; fi
  compose down --volumes --remove-orphans >/dev/null 2>&1 || true
  exit "$status"
}
trap finish EXIT

go test -tags e2e -c -o /dev/null ./test/e2e

echo "::group::unmapped: verify"
E2E_UNMAPPED=verify compose up --detach --build --quiet-pull
ready
E2E_UNMAPPED=verify go test -tags e2e -count=1 -v ./test/e2e
test/e2e/accesslog.sh compose logs --no-color envoy
echo "::endgroup::"

echo "::group::unmapped: deny"
E2E_UNMAPPED=deny compose up --detach tollgate
ready
E2E_UNMAPPED=deny go test -tags e2e -count=1 -v ./test/e2e
echo "::endgroup::"

echo "::group::Tollgate stopped"
compose stop tollgate
E2E_TOLLGATE_STOPPED=1 go test -tags e2e -count=1 -v -run TestTollgateStopped ./test/e2e
echo "::endgroup::"

echo "::group::mTLS between Envoy and Tollgate"
deploy/compose/tls/certs.sh
E2E_UNMAPPED=verify tls_compose up --detach --quiet-pull tollgate envoy
ready
grep -q '"tls":"mtls"' <<<"$(tls_compose logs --no-color tollgate)"
E2E_UNMAPPED=verify go test -tags e2e -count=1 -v ./test/e2e
# A renewal: new certificates from the same CA, loaded with no restart.
deploy/compose/tls/certs.sh
reloaded=""
for _ in $(seq 1 30); do
  if grep -q 'the TLS files changed and were loaded' <<<"$(tls_compose logs --no-color tollgate)"; then
    reloaded=1
    break
  fi
  sleep 1
done
if [ -z "$reloaded" ]; then
  echo "Tollgate did not load the renewed certificate" >&2
  exit 1
fi
E2E_UNMAPPED=verify go test -tags e2e -count=1 -v -run 'TestTokens|TestScopes' ./test/e2e
echo "::endgroup::"
