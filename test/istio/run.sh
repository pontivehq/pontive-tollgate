#!/usr/bin/env bash
# The gateway tests through Istio on kind (pontive-spec 58 section 10): the
# cases need no decision from Pontive, run from a pod in the cluster, first
# through a sidecar, then through an ambient waypoint, then with Tollgate
# stopped, which each must fail closed on. After each of the first two, the
# proxy's access log must hold Tollgate's dynamic metadata.
#
# Needs docker, kind, kubectl and istioctl on PATH, and:
#
#   KIND_NODE_IMAGE   the node image, pinned by digest
#   GATEWAY_API_CRDS  the Gateway API's standard-install.yaml, checked
#
#   test/istio/run.sh
set -euo pipefail
cd "$(dirname "$0")/../.."

: "${KIND_NODE_IMAGE:?set KIND_NODE_IMAGE}" "${GATEWAY_API_CRDS:?set GATEWAY_API_CRDS}"
cluster=${KIND_CLUSTER:-tollgate}
standin=http://standin.pontive.svc.cluster.local:8080
metrics=http://tollgate.pontive.svc.cluster.local:9090

group() { echo "::group::$*"; }
endgroup() { echo "::endgroup::"; }

dump() {
  echo "::group::the cluster, for the failure"
  kubectl get pods -A -o wide || true
  kubectl get events -A --sort-by=.lastTimestamp | tail -60 || true
  kubectl -n pontive logs deploy/tollgate --tail 200 || true
  kubectl -n pontive logs deploy/standin --tail 100 || true
  kubectl -n istio-system logs deploy/istiod --tail 200 || true
  kubectl -n ambient logs deploy/waypoint --tail 200 || true
  kubectl -n sidecar logs deploy/whoami -c istio-proxy --tail 200 || true
  istioctl proxy-status || true
  echo "::endgroup::"
}

finish() {
  status=$?
  if [ "$status" -ne 0 ]; then dump; fi
  if [ -z "${KEEP_CLUSTER:-}" ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1 || true; fi
  exit "$status"
}
trap finish EXIT

group "kind and the images"
kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" --wait 120s
docker build --build-arg VERSION=e2e -t tollgate:e2e .
docker build -f test/standin/Dockerfile -t tollgate-standin:e2e .
kind load docker-image --name "$cluster" tollgate:e2e tollgate-standin:e2e
endgroup

group "Istio, ambient profile, Tollgate as its ext_authz provider"
kubectl apply --server-side -f "$GATEWAY_API_CRDS"
istioctl install -y -f test/istio/istio.yaml
kubectl -n istio-system rollout status deploy/istiod --timeout=180s
kubectl -n istio-system rollout status ds/ztunnel --timeout=180s
endgroup

group "Tollgate, the stand-in and the workloads"
kubectl apply -f test/istio/namespaces.yaml
kubectl -n pontive create secret generic tollgate --from-literal=PONTIVE_SECRET_KEY=pontive_sk_us_e2e
kubectl apply -k test/istio
kubectl -n pontive rollout status deploy/standin --timeout=180s
kubectl -n pontive rollout status deploy/tollgate --timeout=180s
kubectl -n sidecar rollout status deploy/whoami --timeout=180s
kubectl -n ambient rollout status deploy/whoami --timeout=180s
kubectl -n ambient wait --for=condition=Programmed gateway/waypoint --timeout=180s
kubectl -n ambient rollout status deploy/waypoint --timeout=180s
endgroup

# suite runs the tests in a pod of namespace $1 against the gateway $2;
# more arguments are kubectl run's.
suite() {
  local ns=$1 gateway=$2 name
  shift 2
  name="e2e-$(date +%s)"
  kubectl -n "$ns" run "$name" --image=tollgate-standin:e2e --image-pull-policy=Never --restart=Never \
    --env="E2E_GATEWAY=$gateway" --env="E2E_STANDIN=$standin" --env="E2E_TOLLGATE_METRICS=$metrics" "$@" \
    --command -- /e2e.test -test.v -test.count=1 ${RUN:+-test.run "$RUN"}
  local phase=""
  for _ in $(seq 1 300); do
    phase=$(kubectl -n "$ns" get pod "$name" -o jsonpath='{.status.phase}')
    case "$phase" in Succeeded | Failed) break ;; esac
    sleep 2
  done
  kubectl -n "$ns" logs "$name" || true
  echo "the tests in $ns: $phase"
  [ "$phase" = Succeeded ]
}

group "through a sidecar"
suite e2e http://whoami.sidecar.svc.cluster.local:8080
test/e2e/accesslog.sh kubectl -n sidecar logs deploy/whoami -c istio-proxy
endgroup

# A fresh Tollgate, whose key set has not been refetched: the key set test
# forces one refetch, and pontive-go allows one each 30 seconds.
kubectl -n pontive rollout restart deploy/tollgate
kubectl -n pontive rollout status deploy/tollgate --timeout=180s

group "through an ambient waypoint"
suite ambient http://whoami.ambient.svc.cluster.local:8080
test/e2e/accesslog.sh kubectl -n ambient logs deploy/waypoint
endgroup

group "Tollgate stopped: both fail closed"
kubectl -n pontive scale deploy/tollgate --replicas=0
kubectl -n pontive wait --for=delete pod -l app.kubernetes.io/name=tollgate --timeout=120s
RUN=TestTollgateStopped suite e2e http://whoami.sidecar.svc.cluster.local:8080 --env=E2E_TOLLGATE_STOPPED=1
RUN=TestTollgateStopped suite ambient http://whoami.ambient.svc.cluster.local:8080 --env=E2E_TOLLGATE_STOPPED=1
endgroup
