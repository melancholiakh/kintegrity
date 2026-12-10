#!/usr/bin/env bash
set -euo pipefail

# Deploy kintegrity onto an isolated Linux Kubernetes cluster (k3s / kind / kubeadm)
# Generates self-signed mTLS certificates for verifier & agents and applies manifests.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
NS="kintegrity-system"
IMAGE_TAG="${IMAGE_TAG:-v1.2.0}"
TMP_CERT_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_CERT_DIR"' EXIT

echo "[1/5] Generating internal CA and mTLS certificates..."
openssl genrsa -out "$TMP_CERT_DIR/ca.key" 4096 2>/dev/null
openssl req -x509 -new -nodes -key "$TMP_CERT_DIR/ca.key" -sha256 -days 365 \
  -subj "/CN=kintegrity-ca" -out "$TMP_CERT_DIR/ca.crt"

cat > "$TMP_CERT_DIR/verifier.ext" <<'EOF'
subjectAltName=DNS:kintegrity-verifier,DNS:kintegrity-verifier.kintegrity-system,DNS:kintegrity-verifier.kintegrity-system.svc,DNS:kintegrity-verifier.kintegrity-system.svc.cluster.local,IP:127.0.0.1
extendedKeyUsage=serverAuth
EOF

openssl genrsa -out "$TMP_CERT_DIR/verifier.key" 2048 2>/dev/null
openssl req -new -key "$TMP_CERT_DIR/verifier.key" -subj "/CN=kintegrity-verifier" -out "$TMP_CERT_DIR/verifier.csr"
openssl x509 -req -in "$TMP_CERT_DIR/verifier.csr" -CA "$TMP_CERT_DIR/ca.crt" -CAkey "$TMP_CERT_DIR/ca.key" \
  -CAcreateserial -out "$TMP_CERT_DIR/verifier.crt" -days 365 -sha256 -extfile "$TMP_CERT_DIR/verifier.ext" 2>/dev/null

cat > "$TMP_CERT_DIR/agent.ext" <<'EOF'
extendedKeyUsage=clientAuth
EOF

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  echo "[2/5] Building CO-RE eBPF object and container images..."
  make -C "$ROOT_DIR" IMAGE_TAG="$IMAGE_TAG" docker
fi

if command -v kind >/dev/null 2>&1 && kind get clusters | grep -qx "kintegrity"; then
  echo "[3/5] Loading images into kind cluster 'kintegrity'..."
  kind load docker-image "ghcr.io/melancholiakh/kintegrity-agent:${IMAGE_TAG}" --name kintegrity
  kind load docker-image "ghcr.io/melancholiakh/kintegrity-verifier:${IMAGE_TAG}" --name kintegrity
fi

echo "[4/5] Applying Kubernetes Namespace, RBAC, and Verifier mTLS Secret..."
kubectl apply -f "$ROOT_DIR/deploy/kubernetes/01-namespace-rbac.yaml"
kubectl -n "$NS" create secret generic kintegrity-verifier-mtls \
  --from-file=ca.crt="$TMP_CERT_DIR/ca.crt" \
  --from-file=tls.crt="$TMP_CERT_DIR/verifier.crt" \
  --from-file=tls.key="$TMP_CERT_DIR/verifier.key" \
  --dry-run=client -o yaml | kubectl apply -f -

echo "[4b/5] Provisioning isolated per-node mTLS certs (CN=<node>) and 256-bit HMAC Secrets..."
mkdir -p "$TMP_CERT_DIR/hmac" "$TMP_CERT_DIR/nodes"
NODES="$(kubectl get nodes --selector='!node-role.kubernetes.io/control-plane' -o jsonpath='{.items[*].metadata.name}' 2>/dev/null || echo 'worker-01 worker-02 worker-03 worker-04 worker-05')"
HMAC_ARGS=()
for n in $NODES; do
  openssl genrsa -out "$TMP_CERT_DIR/nodes/${n}.key" 2048 2>/dev/null
  openssl req -new -key "$TMP_CERT_DIR/nodes/${n}.key" -subj "/CN=${n}" -out "$TMP_CERT_DIR/nodes/${n}.csr"
  openssl x509 -req -in "$TMP_CERT_DIR/nodes/${n}.csr" -CA "$TMP_CERT_DIR/ca.crt" -CAkey "$TMP_CERT_DIR/ca.key" \
    -CAcreateserial -out "$TMP_CERT_DIR/nodes/${n}.crt" -days 365 -sha256 -extfile "$TMP_CERT_DIR/agent.ext" 2>/dev/null
  kubectl -n "$NS" create secret generic "kintegrity-mtls-${n}" \
    --from-file=ca.crt="$TMP_CERT_DIR/ca.crt" \
    --from-file=tls.crt="$TMP_CERT_DIR/nodes/${n}.crt" \
    --from-file=tls.key="$TMP_CERT_DIR/nodes/${n}.key" \
    --dry-run=client -o yaml | kubectl apply -f -

  openssl rand -hex 32 > "$TMP_CERT_DIR/hmac/${n}.key"
  kubectl -n "$NS" create secret generic "kintegrity-hmac-${n}" \
    --from-file=hmac.key="$TMP_CERT_DIR/hmac/${n}.key" \
    --dry-run=client -o yaml | kubectl apply -f -
  HMAC_ARGS+=(--from-file="${n}.key=$TMP_CERT_DIR/hmac/${n}.key")
done
# Verifier on control-plane receives the full key map to authenticate all worker nodes.
kubectl -n "$NS" create secret generic kintegrity-hmac-keys \
  "${HMAC_ARGS[@]}" \
  --dry-run=client -o yaml | kubectl apply -f -

echo "[5/5] Deploying verifier, per-node isolated agents, and NetworkPolicy..."
kubectl apply -f "$ROOT_DIR/deploy/kubernetes/03-verifier-deployment.yaml"
for n in $NODES; do
  python3 - "$ROOT_DIR/deploy/kubernetes/templates/02-agent-daemonset.tmpl.yaml" "$n" <<'PY' | kubectl -n "$NS" apply -f -
import sys
with open(sys.argv[1], encoding="utf-8") as f:
    txt = f.read()
node = sys.argv[2]
sys.stdout.write(txt.replace("${NODE_NAME}", node))
PY
done
kubectl apply -f "$ROOT_DIR/deploy/kubernetes/04-networkpolicy.yaml"
kubectl -n "$NS" rollout status deployment/kintegrity-verifier --timeout=120s
echo "Deployment ready. Check metrics via: kubectl -n $NS port-forward svc/kintegrity-verifier 9090:9090"
