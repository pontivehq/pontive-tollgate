#!/usr/bin/env bash
# accesslog.sh checks the second half of pontive-spec 58 section 10 case 5,
# after the e2e tests ran through a gateway: its access log holds the
# values Tollgate set, from Tollgate's dynamic metadata, and never those the
# client sent. The tests' caller is user_alice through app_123, and
# TestHeaderStripping sends x-pontive-sub: user_mallory.
#
# Its arguments are the command that prints the access log. A gateway
# flushes its log a moment after the request, so it is read until the
# values show, for up to 30 seconds.
#
#   test/e2e/accesslog.sh kubectl -n sidecar logs deploy/whoami -c istio-proxy
set -euo pipefail
log=""
for _ in $(seq 1 30); do
  log=$("$@" 2>&1 || true)
  if grep -qE '"sub": ?"user_alice"' <<<"$log" && grep -qE '"client_id": ?"app_123"' <<<"$log"; then
    if grep -q user_mallory <<<"$log"; then
      echo "the access log holds the x-pontive-sub the client sent:" >&2
      grep user_mallory <<<"$log" >&2
      exit 1
    fi
    echo "the access log holds Tollgate's x-pontive-* values, and not the client's"
    exit 0
  fi
  sleep 1
done
echo "the access log holds no x-pontive-* values from Tollgate's dynamic metadata:" >&2
tail -20 <<<"$log" >&2
exit 1
