#!/usr/bin/env bash
set -euo pipefail

# Reproducible orchestration script for SPEC 2 live VirtualBox + k3s experiments.
# Supports running all stages or a specific stage:
#   ./run_live_experiments.sh [all|ablation|diamorphine10|watchdog10|tracee_kovid|fp_maintenance|r7_rolling_update]

STAGE="${1:-all}"
SOAK_SECONDS="${SOAK_SECONDS:-18000}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOFTWARE_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
RAW_DIR="$SCRIPT_DIR/raw_live"
mkdir -p "$RAW_DIR"

CP_IP="${CP_IP:-192.168.56.10}"
W1_IP="${W1_IP:-192.168.56.11}"
W2_IP="${W2_IP:-192.168.56.12}"
W3_IP="${W3_IP:-192.168.56.13}"
W4_IP="${W4_IP:-192.168.56.14}"
W5_IP="${W5_IP:-192.168.56.15}"
SSH_USER="${SSH_USER:-vboxuser}"
SSH_KEY="${SSH_KEY:-$HOME/.ssh/id_ed25519_kintegrity}"
SSH_OPTS=(-i "$SSH_KEY" -o StrictHostKeyChecking=no -o ConnectTimeout=5 -o BatchMode=yes)

if command -v python3 >/dev/null 2>&1 && python3 -c "import sys" >/dev/null 2>&1; then
  PY_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PY_BIN="python"
else
  echo "ERROR: python3/python not found" >&2
  exit 1
fi

if command -v VBoxManage >/dev/null 2>&1; then
  VBOX="VBoxManage"
elif [ -x "/c/Program Files/Oracle/VirtualBox/VBoxManage.exe" ]; then
  VBOX="/c/Program Files/Oracle/VirtualBox/VBoxManage.exe"
elif [ -x "/mnt/c/Program Files/Oracle/VirtualBox/VBoxManage.exe" ]; then
  VBOX="/mnt/c/Program Files/Oracle/VirtualBox/VBoxManage.exe"
else
  echo "ERROR: VBoxManage not found" >&2
  exit 1
fi

ssh_cp() { ssh "${SSH_OPTS[@]}" "${SSH_USER}@${CP_IP}" "$@"; }
ssh_w2() { ssh "${SSH_OPTS[@]}" "${SSH_USER}@${W2_IP}" "$@"; }
ssh_w3() { ssh "${SSH_OPTS[@]}" "${SSH_USER}@${W3_IP}" "$@"; }
ssh_w4() { ssh "${SSH_OPTS[@]}" "${SSH_USER}@${W4_IP}" "$@"; }

wait_ssh() {
  local ip="$1"
  for _ in $(seq 1 40); do
    if ssh "${SSH_OPTS[@]}" "${SSH_USER}@${ip}" "true" 2>/dev/null; then
      return 0
    fi
    sleep 2
  done
  echo "ERROR: SSH timeout waiting for $ip" >&2
  return 1
}

ensure_w3_isolated() {
  "$VBOX" controlvm worker-03 setlinkstate2 off >/dev/null 2>&1 || true
}

ensure_cp_time_server() {
  ssh_cp 'if ! pgrep -f "[/]tmp/ts_srv.py" >/dev/null 2>&1; then cat > /tmp/ts_srv.py <<"PY"
import http.server, time
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write(f"{time.time():.6f}".encode())
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("192.168.56.10", 19999), H).serve_forever()
PY
setsid -f python3 /tmp/ts_srv.py </dev/null >/dev/null 2>&1; sleep 0.5; fi'
}

sync_vm_clock_to_cp() {
  local target_ip="$1"
  ensure_cp_time_server
  ssh "${SSH_OPTS[@]}" "${SSH_USER}@${target_ip}" "python3 -c 'import subprocess,urllib.request; t=urllib.request.urlopen(\"http://${CP_IP}:19999\").read().decode(); subprocess.check_call([\"sudo\",\"date\",\"-u\",\"-s\",f\"@{t}\"], stdout=subprocess.DEVNULL)'"
}

stage_w3_artifacts() {
  scp "${SSH_OPTS[@]}" "${SSH_USER}@${CP_IP}:/tmp/artifacts/kintegrity-v1.1.1.tar" "${SSH_USER}@${W3_IP}:/tmp/kintegrity-v1.1.1.tar" >/dev/null
  if ssh_cp "test -f /tmp/artifacts/diamorphine.ko"; then
    scp "${SSH_OPTS[@]}" "${SSH_USER}@${CP_IP}:/tmp/artifacts/diamorphine.ko" "${SSH_USER}@${W3_IP}:/tmp/diamorphine.ko" >/dev/null
  fi
  scp "${SSH_OPTS[@]}" "${SSH_USER}@${CP_IP}:/tmp/artifacts/kovid.ko" "${SSH_USER}@${W3_IP}:/tmp/kovid.ko" >/dev/null
  ssh_w3 "sudo k3s ctr -n k8s.io images import /tmp/kintegrity-v1.1.1.tar >/dev/null"
}

rollback_worker03() {
  echo "[rollback] Restoring worker-03 to snapshot k8s-ready (NAT isolated)..."
  "$VBOX" controlvm worker-03 poweroff >/dev/null 2>&1 || true
  for _ in $(seq 1 15); do
    if "$VBOX" showvminfo worker-03 --machinereadable | grep -q 'VMState="poweroff"'; then
      break
    fi
    sleep 1
  done
  "$VBOX" snapshot worker-03 restore k8s-ready >/dev/null
  "$VBOX" startvm worker-03 --type headless >/dev/null
  ensure_w3_isolated
  wait_ssh "$W3_IP"
  sync_vm_clock_to_cp "$W3_IP"
  stage_w3_artifacts
  ssh_cp "sudo kubectl -n kintegrity-system patch ds kintegrity-agent-worker-03 --type=json -p '[{\"op\":\"replace\",\"path\":\"/spec/template/spec/nodeSelector/kubernetes.io~1hostname\",\"value\":\"worker-03\"}]' >/dev/null 2>&1 || true"
  ssh_cp "sudo kubectl -n kintegrity-system delete pod -l app=kintegrity-agent-worker-03 --force --grace-period=0 >/dev/null 2>&1 || true"
  for _ in $(seq 1 30); do
    if ssh_cp "sudo kubectl get node worker-03 -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].status}'" | grep -qx "True"; then
      break
    fi
    sleep 2
  done
}

set_verifier_args() {
  local args_json="$1"
  ssh_cp "sudo kubectl -n kintegrity-system patch deploy kintegrity-verifier --type=json -p '[{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/args\",\"value\":${args_json}}]' >/dev/null && sudo kubectl -n kintegrity-system rollout status deploy/kintegrity-verifier --timeout=90s >/dev/null"
}

set_agent_args() {
  local node="$1"
  local args_json="$2"
  ssh_cp "sudo kubectl -n kintegrity-system patch ds kintegrity-agent-${node} --type=json -p '[{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/args\",\"value\":${args_json}}]' >/dev/null && sudo kubectl -n kintegrity-system rollout status ds/kintegrity-agent-${node} --timeout=90s >/dev/null"
}

pause_agent_w3() {
  ssh_cp "sudo kubectl -n kintegrity-system patch ds kintegrity-agent-worker-03 --type=json -p '[{\"op\":\"replace\",\"path\":\"/spec/template/spec/nodeSelector/kubernetes.io~1hostname\",\"value\":\"none-paused\"}]' >/dev/null"
  for _ in $(seq 1 20); do
    if [ "$(ssh_cp "sudo kubectl -n kintegrity-system get pods -l app=kintegrity-agent-worker-03 --no-headers 2>/dev/null | wc -l")" -eq 0 ]; then
      return 0
    fi
    sleep 1
  done
}

resume_agent_w3() {
  ssh_cp "sudo kubectl -n kintegrity-system patch ds kintegrity-agent-worker-03 --type=json -p '[{\"op\":\"replace\",\"path\":\"/spec/template/spec/nodeSelector/kubernetes.io~1hostname\",\"value\":\"worker-03\"}]' >/dev/null && sudo kubectl -n kintegrity-system rollout status ds/kintegrity-agent-worker-03 --timeout=90s >/dev/null"
}

fetch_status_json() {
  ssh_cp "sudo kubectl -n kintegrity-system port-forward deploy/kintegrity-verifier 19091:9091 >/dev/null 2>&1 & PF=\$!; sleep 1.5; curl -s http://127.0.0.1:19091/api/v1/status; kill \$PF 2>/dev/null || true"
}

fetch_metrics_txt() {
  ssh_cp "sudo kubectl -n kintegrity-system port-forward deploy/kintegrity-verifier 19090:9090 >/dev/null 2>&1 & PF=\$!; sleep 1.5; curl -s http://127.0.0.1:19090/metrics; kill \$PF 2>/dev/null || true"
}

wait_clean_cluster() {
  for _ in $(seq 1 24); do
    local st
    st="$(fetch_status_json)"
    if "$PY_BIN" - "$st" <<'PY'
import json, sys
raw = sys.argv[1].strip()
if not raw:
    sys.exit(1)
data = json.loads(raw)
for _, nodes in data.items():
    if len(nodes) == 5 and all(
        n["Status"] == 0 and n["MedianDeviation"] < 0.01 and (n["QuorumRatio"] >= 0.75 or "local-only mode" in n.get("Reason", ""))
        for n in nodes
    ):
        sys.exit(0)
sys.exit(1)
PY
    then
      return 0
    fi
    sleep 3
  done
  echo "ERROR: cluster did not converge to 5 clean nodes" >&2
  return 1
}

wait_w3_reported() {
  for _ in $(seq 1 20); do
    local st
    st="$(fetch_status_json)"
    if "$PY_BIN" - "$st" <<'PY'
import json, sys
raw = sys.argv[1].strip()
if not raw:
    sys.exit(1)
data = json.loads(raw)
for _, nodes in data.items():
    for n in nodes:
        if n["NodeName"] == "worker-03" and n.get("IntegrityValid"):
            sys.exit(0)
sys.exit(1)
PY
    then
      return 0
    fi
    sleep 2
  done
  return 1
}

parse_w3_status_csv_fields() {
  local st="$1"
  "$PY_BIN" - "$st" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
for _, nodes in data.items():
    for n in nodes:
        if n["NodeName"] == "worker-03":
            anom = ";".join(n.get("AnomalousComponents") or [])
            print(f'{n["Status"]},{n["MedianDeviation"]:.6f},{n["QuorumRatio"]:.2f},"{anom}"')
            sys.exit(0)
print("missing,-1,-1,\"\"")
PY
}

run_ablation() {
  echo "=== [1/5] Ablation Study (Modes A, B, A2, C) ==="
  local out="$RAW_DIR/ablation_diamorphine.csv"
  echo "mode,preloaded,disable_async_trigger,eval_mode,node,status,delta_i,quorum_q,anomalous_components,latency_s,notes" > "$out"

  for n in worker-01 worker-02 worker-04 worker-05; do
    set_agent_args "$n" '["--period=5s","--verifier=kintegrity-verifier.kintegrity-system.svc.cluster.local:8443","--allow-signed-autoload=true"]'
  done

  # --- Mode A: local-only, pre-loaded LKM ---
  rollback_worker03
  pause_agent_w3
  set_verifier_args '["--grpc-addr=:8443","--metrics-addr=:9090","--period=5s","--warmup=15s","--suppress=2s","--hmac-keys-dir=/etc/kintegrity/hmac","--whitelist=overlay","--eval-mode=local-only"]'
  ssh_w3 "sudo insmod /tmp/diamorphine.ko"
  set_agent_args "worker-03" '["--period=5s","--verifier=kintegrity-verifier.kintegrity-system.svc.cluster.local:8443","--allow-signed-autoload=true"]'
  resume_agent_w3
  wait_w3_reported
  sleep 6
  local stA fieldsA
  stA="$(fetch_status_json)"
  fieldsA="$(parse_w3_status_csv_fields "$stA")"
  echo "A_local_only_preloaded,true,false,local-only,worker-03,${fieldsA},NA,local-only blind to preloaded hidden LKM and x64_sys_call inline patch (FN)" >> "$out"

  # --- Mode B: quorum-only, pre-loaded LKM + --disable-async-trigger ---
  rollback_worker03
  pause_agent_w3
  set_verifier_args '["--grpc-addr=:8443","--metrics-addr=:9090","--period=5s","--warmup=15s","--suppress=2s","--hmac-keys-dir=/etc/kintegrity/hmac","--whitelist=overlay","--eval-mode=quorum-only"]'
  ssh_w3 "sudo insmod /tmp/diamorphine.ko"
  set_agent_args "worker-03" '["--period=5s","--verifier=kintegrity-verifier.kintegrity-system.svc.cluster.local:8443","--allow-signed-autoload=true","--disable-async-trigger=true"]'
  resume_agent_w3
  wait_w3_reported
  sleep 6
  local agent_start_line t0B stB fieldsB alertB latB
  agent_start_line="$(ssh_cp "sudo kubectl -n kintegrity-system logs ds/kintegrity-agent-worker-03 | grep 'kintegrity-agent started' | tail -n1 || true")"
  t0B="$("$PY_BIN" - "$agent_start_line" <<'PY'
import datetime as dt, re, sys
m = re.search(r'(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})', sys.argv[1])
if m:
    d = dt.datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S").replace(tzinfo=dt.timezone.utc)
    print(d.strftime("%Y-%m-%dT%H:%M:%S.000Z"))
else:
    print("")
PY
)"
  stB="$(fetch_status_json)"
  fieldsB="$(parse_w3_status_csv_fields "$stB")"
  alertB="$(ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | grep '\"node\":\"worker-03\"' | grep '\"COMPROMISED\"' | head -n1 || true")"
  latB="$("$PY_BIN" - "$t0B" "$alertB" <<'PY'
import datetime as dt, json, sys
def parse_ts(s):
    s = s.strip().rstrip("Z")
    if "." in s:
        a, b = s.split(".", 1)
        s = f"{a}.{b[:6]}"
    return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc)
if not sys.argv[2].strip():
    print("NA")
else:
    a = json.loads(sys.argv[2])
    print(f'{(parse_ts(a["timestamp"]) - parse_ts(sys.argv[1])).total_seconds():.3f}')
PY
)"
  echo "B_quorum_only_preloaded,true,true,quorum-only,worker-03,${fieldsB},${latB},inter-node quorum detects x64_sys_call HText mismatch without async trigger" >> "$out"

  # --- Mode A2: local-only, live injection ---
  rollback_worker03
  set_agent_args "worker-03" '["--period=5s","--verifier=kintegrity-verifier.kintegrity-system.svc.cluster.local:8443","--allow-signed-autoload=true"]'
  set_verifier_args '["--grpc-addr=:8443","--metrics-addr=:9090","--period=5s","--warmup=15s","--suppress=2s","--hmac-keys-dir=/etc/kintegrity/hmac","--whitelist=overlay","--eval-mode=local-only"]'
  wait_clean_cluster
  local sinceA2 t0A2 alertA2 latA2 stA2 fieldsA2
  sinceA2="$(ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | wc -l")"
  t0A2="$(ssh_w3 'date -u +%Y-%m-%dT%H:%M:%S.%3NZ; sudo insmod /tmp/diamorphine.ko' | head -n1)"
  alertA2=""
  for _ in $(seq 1 10); do
    alertA2="$(ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | tail -n +$((sinceA2+1)) | grep '\"node\":\"worker-03\"' | grep '\"COMPROMISED\"' | head -n1 || true")"
    if [ -n "$alertA2" ]; then break; fi
    sleep 1
  done
  stA2="$(fetch_status_json)"
  fieldsA2="$(parse_w3_status_csv_fields "$stA2")"
  latA2="$("$PY_BIN" - "$t0A2" "$alertA2" <<'PY'
import datetime as dt, json, sys
def parse_ts(s):
    s = s.strip().rstrip("Z")
    if "." in s:
        a, b = s.split(".", 1)
        s = f"{a}.{b[:6]}"
    return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc)
a = json.loads(sys.argv[2])
print(f'{(parse_ts(a["timestamp"]) - parse_ts(sys.argv[1])).total_seconds():.3f}')
PY
)"
  echo "A2_local_only_live,false,false,local-only,worker-03,${fieldsA2},${latA2},local-only catches live module_load DKOM only (ThetaDelta=0.15) but not x64_sys_call" >> "$out"

  # --- Mode C: full, live injection ---
  rollback_worker03
  set_verifier_args '["--grpc-addr=:8443","--metrics-addr=:9090","--period=5s","--warmup=15s","--suppress=2s","--hmac-keys-dir=/etc/kintegrity/hmac","--whitelist=overlay","--eval-mode=full"]'
  wait_clean_cluster
  local sinceC t0C alertC latC stC fieldsC
  sinceC="$(ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | wc -l")"
  t0C="$(ssh_w3 'date -u +%Y-%m-%dT%H:%M:%S.%3NZ; sudo insmod /tmp/diamorphine.ko' | head -n1)"
  alertC=""
  for _ in $(seq 1 10); do
    alertC="$(ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | tail -n +$((sinceC+1)) | grep '\"node\":\"worker-03\"' | grep '\"COMPROMISED\"' | head -n1 || true")"
    if [ -n "$alertC" ]; then break; fi
    sleep 1
  done
  stC="$(fetch_status_json)"
  fieldsC="$(parse_w3_status_csv_fields "$stC")"
  latC="$("$PY_BIN" - "$t0C" "$alertC" <<'PY'
import datetime as dt, json, sys
def parse_ts(s):
    s = s.strip().rstrip("Z")
    if "." in s:
        a, b = s.split(".", 1)
        s = f"{a}.{b[:6]}"
    return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc)
a = json.loads(sys.argv[2])
print(f'{(parse_ts(a["timestamp"]) - parse_ts(sys.argv[1])).total_seconds():.3f}')
PY
)"
  echo "C_full_live,false,false,full,worker-03,${fieldsC},${latC},full mode catches both HText (x64_sys_call) and DTables (DKOM) sub-second" >> "$out"
}

run_diamorphine_10trials() {
  echo "=== [2/5] Diamorphine 10-Trial Repeatability ==="
  local out="$RAW_DIR/diamorphine_10trials.csv"
  echo "trial,inject_utc,alert_utc,latency_s,delta_i,quorum_q" > "$out"

  for n in worker-01 worker-02 worker-04 worker-05; do
    set_agent_args "$n" '["--period=5s","--verifier=kintegrity-verifier.kintegrity-system.svc.cluster.local:8443","--allow-signed-autoload=true"]'
  done
  set_verifier_args '["--grpc-addr=:8443","--metrics-addr=:9090","--period=5s","--warmup=15s","--suppress=2s","--hmac-keys-dir=/etc/kintegrity/hmac","--whitelist=overlay","--eval-mode=full"]'
  for trial in $(seq 1 10); do
    rollback_worker03
    if [ "$trial" -eq 1 ]; then
      set_agent_args "worker-03" '["--period=5s","--verifier=kintegrity-verifier.kintegrity-system.svc.cluster.local:8443","--allow-signed-autoload=true"]'
    fi
    wait_clean_cluster
    local since_lines inj_utc alert_json
    since_lines="$(ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | wc -l")"
    inj_utc="$(ssh_w3 'date -u +%Y-%m-%dT%H:%M:%S.%3NZ; sudo insmod /tmp/diamorphine.ko' | head -n1)"
    alert_json=""
    for _ in $(seq 1 10); do
      alert_json="$(ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | tail -n +$((since_lines+1)) | grep '\"node\":\"worker-03\"' | grep '\"COMPROMISED\"' | head -n1 || true")"
      if [ -n "$alert_json" ]; then break; fi
      sleep 1
    done
    "$PY_BIN" - "$trial" "$inj_utc" "$alert_json" >> "$out" <<'PY'
import datetime as dt, json, sys
def parse_ts(s):
    s = s.strip().rstrip("Z")
    if "." in s:
        a, b = s.split(".", 1)
        s = f"{a}.{b[:6]}"
    return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc)
trial, inj_s, raw = sys.argv[1], sys.argv[2], sys.argv[3]
obj = json.loads(raw)
lat = (parse_ts(obj["timestamp"]) - parse_ts(inj_s)).total_seconds()
print(f'{trial},{inj_s},{obj["timestamp"]},{lat:.3f},{obj["delta_i"]:.4f},{obj["quorum_q"]:.2f}')
PY
    echo "  trial $trial/10 recorded"
  done
}

run_watchdog_10trials() {
  echo "=== [3/5] Watchdog SIGSTOP/SIGCONT 10-Trial Repeatability (worker-02) ==="
  local out="$RAW_DIR/watchdog_10trials.csv"
  echo "trial,sigstop_utc,alert_utc,latency_s,reason,recovered_utc,post_sigcont_status" > "$out"

  rollback_worker03
  sync_vm_clock_to_cp "$W2_IP"
  set_verifier_args '["--grpc-addr=:8443","--metrics-addr=:9090","--period=5s","--warmup=15s","--suppress=1s","--hmac-keys-dir=/etc/kintegrity/hmac","--whitelist=overlay","--eval-mode=full"]'
  wait_clean_cluster

  for trial in $(seq 1 10); do
    local pid stop_utc alert_json rec_utc st post_status
    pid="$(ssh_w2 "pgrep -x kintegrity-agen | head -n1 || pgrep -f kintegrity-agent | head -n1")"
    local since_lines
    since_lines="$(ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | wc -l")"
    stop_utc="$(ssh_w2 "date -u +%Y-%m-%dT%H:%M:%S.%3NZ; sudo kill -STOP $pid" | head -n1)"

    alert_json=""
    for _ in $(seq 1 20); do
      alert_json="$(ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | tail -n +$((since_lines+1)) | grep '\"node\":\"worker-02\"' | grep '\"COMPROMISED\"' | head -n1 || true")"
      if [ -n "$alert_json" ]; then
        break
      fi
      sleep 1
    done

    ssh_w2 "sudo kill -CONT $pid"
    post_status="-1"
    for _ in $(seq 1 20); do
      st="$(fetch_status_json)"
      post_status="$("$PY_BIN" - "$st" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
for _, nodes in data.items():
    for n in nodes:
        if n["NodeName"] == "worker-02":
            print(n["Status"])
            sys.exit(0)
print("-1")
PY
)"
      if [ "$post_status" = "0" ]; then
        rec_utc="$(ssh_cp 'date -u +%Y-%m-%dT%H:%M:%S.%3NZ')"
        break
      fi
      sleep 1
    done

    "$PY_BIN" - "$trial" "$stop_utc" "$alert_json" "${rec_utc:-NA}" "$post_status" >> "$out" <<'PY'
import datetime as dt, json, sys
def parse_ts(s):
    s = s.strip().rstrip("Z")
    if "." in s:
        a, b = s.split(".", 1)
        s = f"{a}.{b[:6]}"
    return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc)
trial, stop_s, raw, rec_s, post_st = sys.argv[1:6]
obj = json.loads(raw)
lat = (parse_ts(obj["timestamp"]) - parse_ts(stop_s)).total_seconds()
reason = obj.get("reason", "").replace('"', "'")
print(f'{trial},{stop_s},{obj["timestamp"]},{lat:.3f},"{reason}",{rec_s},{post_st}')
PY
    echo "  watchdog trial $trial/10 recorded"
    sleep 2
  done
}

run_tracee_and_kovid() {
  echo "=== [4/5] Aqua Tracee & KoviD Live Comparison (worker-03) ==="
  local tracee_out="$RAW_DIR/tracee_worker03.txt"
  local kovid_out="$RAW_DIR/kovid_worker03.txt"

  rollback_worker03
  wait_clean_cluster

  scp "${SSH_OPTS[@]}" "${SSH_USER}@${CP_IP}:/tmp/artifacts/tracee-x86_64.v0.24.1.tar.gz" "${SSH_USER}@${W3_IP}:/tmp/" >/dev/null
  ssh_w3 "sudo rm -rf /opt/tracee /tmp/tracee /tmp/tracee-extract && mkdir -p /tmp/tracee-extract && tar -xzf /tmp/tracee-x86_64.v0.24.1.tar.gz -C /tmp/tracee-extract && sudo mv /tmp/tracee-extract/dist /opt/tracee && sudo mkdir -p /tmp/tracee/out && sudo chmod 777 /tmp/tracee /tmp/tracee/out"

  # 1 & 2. Tracee diamorphine.ko checks (only if diamorphine.ko is staged in /tmp/artifacts)
  local tracee_cmd="sudo timeout -s INT 50s stdbuf -oL /opt/tracee/tracee-static --output json --events hidden_kernel_module,hooked_syscall,ftrace_hook,module_load,do_init_module"
  if ssh_cp "test -f /tmp/artifacts/diamorphine.ko"; then
    {
      echo "### TRACEE LIVE INJECTION (diamorphine.ko on Linux $(ssh_w3 'uname -r'), with ftrace_hook) ###"
      echo "TRACEE_CMD=${tracee_cmd}"
      echo "START_UTC=$(ssh_w3 'date -u +%Y-%m-%dT%H:%M:%S.%3NZ')"
    } > "$tracee_out"

    ssh_w3 "${tracee_cmd} > /tmp/tracee_live.log 2>&1 & TP=\$!; for _ in \$(seq 1 25); do if grep -q '\"eventName\"' /tmp/tracee_live.log 2>/dev/null; then break; fi; sleep 1; done; sleep 2; echo INJECT_UTC=\$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ); sudo insmod /tmp/diamorphine.ko; wait \$TP || true; cat /tmp/tracee_live.log" >> "$tracee_out"

    # 2. Tracee pre-loaded diamorphine.ko
    {
      echo ""
      echo "### TRACEE PRE-LOADED (diamorphine.ko already hidden before Tracee start, with ftrace_hook) ###"
      echo "START_UTC=$(ssh_w3 'date -u +%Y-%m-%dT%H:%M:%S.%3NZ')"
    } >> "$tracee_out"
    ssh_w3 "sudo timeout -s INT 25s stdbuf -oL /opt/tracee/tracee-static --output json --events hidden_kernel_module,hooked_syscall,ftrace_hook,module_load,do_init_module 2>&1 || true" >> "$tracee_out"

    # 3. KoviD live insmod + kintegrity + Tracee check
    rollback_worker03
    set_verifier_args '["--grpc-addr=:8443","--metrics-addr=:9090","--period=5s","--warmup=15s","--suppress=2s","--hmac-keys-dir=/etc/kintegrity/hmac","--whitelist=overlay","--eval-mode=full"]'
    wait_clean_cluster

    scp "${SSH_OPTS[@]}" "${SSH_USER}@${CP_IP}:/tmp/artifacts/tracee-x86_64.v0.24.1.tar.gz" "${SSH_USER}@${W3_IP}:/tmp/" >/dev/null
    ssh_w3 "sudo rm -rf /opt/tracee /tmp/tracee /tmp/tracee-extract && mkdir -p /tmp/tracee-extract && tar -xzf /tmp/tracee-x86_64.v0.24.1.tar.gz -C /tmp/tracee-extract && sudo mv /tmp/tracee-extract/dist /opt/tracee && sudo mkdir -p /tmp/tracee/out && sudo chmod 777 /tmp/tracee /tmp/tracee/out"
  else
    set_verifier_args '["--grpc-addr=:8443","--metrics-addr=:9090","--period=5s","--warmup=15s","--suppress=2s","--hmac-keys-dir=/etc/kintegrity/hmac","--whitelist=overlay","--eval-mode=full"]'
  fi

  local since_lines
  since_lines="$(ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | wc -l")"
  {
    echo "### KOVID LIVE TEST ON worker-03 (Linux $(ssh_w3 'uname -r')) ###"
    echo "TRACEE_CMD=${tracee_cmd}"
    ssh_w3 "${tracee_cmd} > /tmp/tracee_kovid.log 2>&1 & TP=\$!; for _ in \$(seq 1 25); do if grep -q '\"eventName\"' /tmp/tracee_kovid.log 2>/dev/null; then break; fi; sleep 1; done; sleep 2; echo INJECT_UTC=\$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ); set +e; sudo insmod /tmp/kovid.ko; echo INSMOD_RC=\$?; set -e; echo LSMOD_KOVID=\$(lsmod | grep -c kovid || true); echo TAINTED=\$(cat /proc/sys/kernel/tainted); wait \$TP || true"
    sleep 8
    echo "=== KINTEGRITY VERIFIER ALERTS ==="
    ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | tail -n +$((since_lines+1)) | grep '\"node\":\"worker-03\"'"
    echo "=== KINTEGRITY STATUS ==="
    fetch_status_json
    echo ""
    echo "=== KINTEGRITY METRICS ==="
    fetch_metrics_txt | grep '^kintegrity_node_' || true
    echo "=== TRACEE OUTPUT ON KOVID ==="
    ssh_w3 "cat /tmp/tracee_kovid.log"
    echo "=== KERNEL DMESG ON worker-03 ==="
    ssh_w3 "sudo dmesg | tail -n 50"
  } > "$kovid_out"
  {
    echo "### TRACEE KOVID LIVE RERUN (Linux $(ssh_w3 'uname -r'), with ftrace_hook) ###"
    echo "TRACEE_CMD=${tracee_cmd}"
    ssh_w3 "cat /tmp/tracee_kovid.log"
  } > "$RAW_DIR/tracee_kovid_worker03.txt"
}

run_kovid_10trials() {
  echo "=== [4b/5] KoviD 10-Trial Repeatability ==="
  local out="$RAW_DIR/kovid_10trials.csv"
  echo "trial,inject_utc,alert_utc,latency_s,delta_i,quorum_q,insmod_rc,persistent_status,persistent_delta_i" > "$out"

  for n in worker-01 worker-02 worker-04 worker-05; do
    set_agent_args "$n" '["--period=5s","--verifier=kintegrity-verifier.kintegrity-system.svc.cluster.local:8443","--allow-signed-autoload=true"]'
  done
  set_verifier_args '["--grpc-addr=:8443","--metrics-addr=:9090","--period=5s","--warmup=15s","--suppress=2s","--hmac-keys-dir=/etc/kintegrity/hmac","--whitelist=overlay","--eval-mode=full"]'
  for trial in $(seq 1 10); do
    rollback_worker03
    if [ "$trial" -eq 1 ]; then
      set_agent_args "worker-03" '["--period=5s","--verifier=kintegrity-verifier.kintegrity-system.svc.cluster.local:8443","--allow-signed-autoload=true"]'
    fi
    wait_clean_cluster
    local since_lines inj_out inj_utc insmod_rc alert_json st_json
    since_lines="$(ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | wc -l")"
    inj_out="$(ssh_w3 'date -u +%Y-%m-%dT%H:%M:%S.%3NZ; set +e; sudo insmod /tmp/kovid.ko; echo "INSMOD_RC=$?"')"
    inj_utc="$(echo "$inj_out" | head -n1)"
    insmod_rc="$(echo "$inj_out" | awk -F= '/^INSMOD_RC=/{print $2}')"
    alert_json=""
    for _ in $(seq 1 10); do
      alert_json="$(ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | tail -n +$((since_lines+1)) | grep '\"node\":\"worker-03\"' | grep '\"COMPROMISED\"' | head -n1 || true")"
      if [ -n "$alert_json" ]; then break; fi
      sleep 1
    done
    sleep 12
    st_json="$(fetch_status_json)"
    "$PY_BIN" - "$trial" "$inj_utc" "$alert_json" "$insmod_rc" "$st_json" >> "$out" <<'PY'
import datetime as dt, json, sys
def parse_ts(s):
    s = s.strip().rstrip("Z")
    if "." in s:
        a, b = s.split(".", 1)
        s = f"{a}.{b[:6]}"
    return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc)
trial, inj_s, raw_alert, insmod_rc, raw_st = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
obj = json.loads(raw_alert)
lat = (parse_ts(obj["timestamp"]) - parse_ts(inj_s)).total_seconds()
p_status, p_delta = -1, -1.0
for _, nodes in json.loads(raw_st).items():
    for n in nodes:
        if n["NodeName"] == "worker-03":
            p_status = int(n["Status"])
            p_delta = float(n["MedianDeviation"])
            break
print(f'{trial},{inj_s},{obj["timestamp"]},{lat:.3f},{obj["delta_i"]:.4f},{obj["quorum_q"]:.2f},{insmod_rc},{p_status},{p_delta:.4f}')
PY
    echo "  kovid trial $trial/10 recorded"
  done
}

run_fp_and_maintenance() {
  echo "=== [5/5] Live R6 (modprobe nf_tables/nft_quota), R7 (maintenance API), & Soak ==="
  local out="$RAW_DIR/live_fp_nf_tables_maintenance.txt"
  rollback_worker03
  set_verifier_args '["--grpc-addr=:8443","--metrics-addr=:9090","--period=5s","--warmup=15s","--suppress=2s","--hmac-keys-dir=/etc/kintegrity/hmac","--whitelist=overlay","--eval-mode=full"]'

  {
    echo "### 1. R6 REPRODUCTION: modprobe nf_tables + nft_quota on worker-04 with --allow-signed-autoload=false (all 5 workers) ###"
    ssh_w4 "sudo rmmod nft_quota 2>/dev/null || true"
    for n in worker-01 worker-02 worker-03 worker-04 worker-05; do
      set_agent_args "$n" '["--period=5s","--verifier=kintegrity-verifier.kintegrity-system.svc.cluster.local:8443","--allow-signed-autoload=false"]'
    done
    ssh_cp "sudo kubectl -n kintegrity-system rollout restart deploy/kintegrity-verifier >/dev/null && sudo kubectl -n kintegrity-system rollout status deploy/kintegrity-verifier --timeout=90s >/dev/null"
    wait_clean_cluster
    echo "MODPROBE_UTC=$(ssh_w4 'date -u +%Y-%m-%dT%H:%M:%S.%3NZ; sudo modprobe nf_tables && sudo modprobe nft_quota' | head -n1)"
    echo "WORKER04_LSMOD=$(ssh_w4 'lsmod | grep -E "nf_tables|nft_quota" | tr "\n" ";"')"
    sleep 8
    echo "--- STATUS WITH --allow-signed-autoload=false ---"
    fetch_status_json
    echo ""
    echo "--- METRICS WITH --allow-signed-autoload=false ---"
    fetch_metrics_txt | grep 'node="worker-04"' || true

    echo ""
    echo "### 2. R7 MAINTENANCE API + R6 FIX (--allow-signed-autoload=true across all 5 workers while nf_tables+nft_quota remain loaded) ###"
    ssh_cp 'sudo kubectl -n kintegrity-system port-forward deploy/kintegrity-verifier 19091:9091 >/dev/null 2>&1 & PF=$!; sleep 1.5; echo -n "ENABLE_RESP="; curl -s -w " HTTP=%{http_code}\n" -X POST -H "Content-Type: application/json" -d '\''{"duration_s":120}'\'' http://127.0.0.1:19091/api/v1/maintenance; kill $PF 2>/dev/null || true'
    for n in worker-01 worker-02 worker-03 worker-04 worker-05; do
      set_agent_args "$n" '["--period=5s","--verifier=kintegrity-verifier.kintegrity-system.svc.cluster.local:8443","--allow-signed-autoload=true"]'
    done
    wait_clean_cluster
    echo "--- STATUS DURING MAINTENANCE WINDOW (--allow-signed-autoload=true, nft_quota loaded on worker-04) ---"
    fetch_status_json
    echo ""
    ssh_cp 'sudo kubectl -n kintegrity-system port-forward deploy/kintegrity-verifier 19091:9091 >/dev/null 2>&1 & PF=$!; sleep 1.5; echo -n "DISABLE_RESP="; curl -s -w " HTTP=%{http_code}\n" -X POST -H "Content-Type: application/json" -d '\''{"duration_s":0}'\'' http://127.0.0.1:19091/api/v1/maintenance; kill $PF 2>/dev/null || true'
    sleep 8
    echo "--- STATUS AFTER MAINTENANCE DISABLED ---"
    fetch_status_json
    echo ""
    echo "--- METRICS WITH --allow-signed-autoload=true ---"
    fetch_metrics_txt | grep 'node="worker-04"' || true
    echo "--- VERIFIER LOGS (LAST 10) ---"
    ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier --tail=10"

    echo ""
    echo "### 3. CLEAN 5-WORKER SOAK WITH POD CHURN + NFT/IPTABLES ACTIVITY ###"
    wait_clean_cluster
    for wip in "$W1_IP" "$W2_IP" "$W3_IP" "$W4_IP" "$W5_IP"; do
      sync_vm_clock_to_cp "$wip"
    done
    local soak_start soak_end start_epoch now_epoch alerts_before alerts_after ticks_before ticks_after
    soak_start="$(ssh_cp 'date -u +%Y-%m-%dT%H:%M:%S.%3NZ')"
    start_epoch="$(date +%s)"
    alerts_before="$(fetch_metrics_txt | awk -F' ' '/^kintegrity_alerts_total/{s+=$2} END{print s+0}')"
    ticks_before="$(fetch_metrics_txt | awk -F' ' '/^kintegrity_verify_cycle_duration_seconds_count/{print $2+0}')"
    echo "SOAK_START_UTC=$soak_start TARGET_SECONDS=$SOAK_SECONDS ALERTS_BEFORE=$alerts_before TICKS_BEFORE=$ticks_before"

    local iter=0
    while true; do
      now_epoch="$(date +%s)"
      if [ $((now_epoch - start_epoch)) -ge "$SOAK_SECONDS" ]; then
        break
      fi
      iter=$((iter + 1))
      if [ $((iter % 10)) -eq 0 ]; then
        for wip in "$W1_IP" "$W2_IP" "$W3_IP" "$W4_IP" "$W5_IP"; do
          sync_vm_clock_to_cp "$wip"
        done
        echo "[soak] elapsed=$((now_epoch - start_epoch))s/${SOAK_SECONDS}s iter=${iter}" >&2
      fi
      ssh_cp "sudo kubectl run soak-churn-${iter} --image=docker.io/rancher/mirrored-pause:3.6 --restart=Always >/dev/null 2>&1 || true"
      sleep 10
      ssh_cp "sudo kubectl delete pod soak-churn-${iter} --ignore-not-found --wait=false >/dev/null 2>&1 || true"
      ssh_w4 "sudo nft list ruleset >/dev/null 2>&1 || true"
      sleep 20
    done

    soak_end="$(ssh_cp 'date -u +%Y-%m-%dT%H:%M:%S.%3NZ')"
    local actual_s=$(( $(date +%s) - start_epoch ))
    alerts_after="$(fetch_metrics_txt | awk -F' ' '/^kintegrity_alerts_total/{s+=$2} END{print s+0}')"
    ticks_after="$(fetch_metrics_txt | awk -F' ' '/^kintegrity_verify_cycle_duration_seconds_count/{print $2+0}')"
    echo "SOAK_END_UTC=$soak_end ACTUAL_SECONDS=$actual_s ALERTS_AFTER=$alerts_after NEW_ALERTS=$((alerts_after - alerts_before)) TICKS_DELTA=$((ticks_after - ticks_before))"
    echo "--- FINAL CLEAN METRICS ---"
    fetch_metrics_txt | grep '^kintegrity_' || true
  } > "$out"
}

run_r7_rolling_update() {
  local out="$RAW_DIR/live_r7_rolling_update.txt"
  ensure_cp_time_server
  {
    echo "### PHASE A: LIVE R7 IN-COHORT ROLLING UPDATE WITH target_baseline + promote_baseline ###"
    date -u +"START_UTC=%Y-%m-%dT%H:%M:%SZ"
    for w in worker-01 worker-02 worker-03 worker-04 worker-05; do
      ssh_cp "sudo kubectl -n kintegrity-system patch ds kintegrity-agent-$w --type=json -p='[{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/args\",\"value\":[\"--period=5s\",\"--verifier=kintegrity-verifier.kintegrity-system.svc.cluster.local:8443\",\"--allow-signed-autoload=false\"]}]' >/dev/null"
      ssh_cp "sudo kubectl -n kintegrity-system rollout status ds/kintegrity-agent-$w --timeout=90s >/dev/null"
    done
    sleep 10

    ssh_cp 'sudo kubectl -n kintegrity-system port-forward deploy/kintegrity-verifier 19091:9091 >/dev/null 2>&1 & PF=$!; sleep 1.5; curl -s "http://127.0.0.1:19091/api/v1/fingerprint?node=worker-01" > /tmp/fp_old.json; echo -n "BASELINE_OLD_RESP="; curl -s -w " HTTP=%{http_code}\n" -X POST -H "Content-Type: application/json" -d @/tmp/fp_old.json http://127.0.0.1:19091/api/v1/baseline; kill $PF 2>/dev/null || true'

    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${W1_IP}" "sudo modprobe dummy"
    sleep 8
    ssh_cp 'sudo kubectl -n kintegrity-system port-forward deploy/kintegrity-verifier 19091:9091 >/dev/null 2>&1 & PF=$!; sleep 1.5; curl -s "http://127.0.0.1:19091/api/v1/fingerprint?node=worker-01" > /tmp/fp_target.json; kill $PF 2>/dev/null || true'
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${W1_IP}" "sudo rmmod dummy"
    sleep 8

    echo "--- ALERTS_BEFORE ---"
    fetch_metrics_txt | grep '^kintegrity_alerts_total' || true
    ssh_cp 'python3 -c "import json; tb=json.load(open(\"/tmp/fp_target.json\")); json.dump({\"duration_s\":300,\"target_baseline\":tb}, open(\"/tmp/maint_open.json\",\"w\"))"; sudo kubectl -n kintegrity-system port-forward deploy/kintegrity-verifier 19091:9091 >/dev/null 2>&1 & PF=$!; sleep 1.5; echo -n "MAINT_OPEN_WITH_TARGET="; curl -s -w " HTTP=%{http_code}\n" -X POST -H "Content-Type: application/json" -d @/tmp/maint_open.json http://127.0.0.1:19091/api/v1/maintenance; kill $PF 2>/dev/null || true'

    for wip in "$W1_IP" "$W2_IP"; do
      ssh "${SSH_OPTS[@]}" "${SSH_USER}@${wip}" "sudo modprobe dummy"
      sleep 8
      echo "--- STATUS_AFTER_${wip} ---"
      fetch_status_json
      echo ""
    done

    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${W3_IP}" "sudo modprobe ipip"
    sleep 8
    echo "--- STATUS_ROGUE_WORKER03_IPIP ---"
    fetch_status_json
    echo ""
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${W3_IP}" "sudo modprobe -r ipip"

    for wip in "$W3_IP" "$W4_IP" "$W5_IP"; do
      ssh "${SSH_OPTS[@]}" "${SSH_USER}@${wip}" "sudo modprobe dummy"
    done
    sleep 10
    echo "--- STATUS_5_OF_5_TARGET_MATCH ---"
    fetch_status_json
    echo ""

    ssh_cp 'sudo kubectl -n kintegrity-system port-forward deploy/kintegrity-verifier 19091:9091 >/dev/null 2>&1 & PF=$!; sleep 1.5; echo -n "MAINT_CLOSE_PROMOTE="; curl -s -w " HTTP=%{http_code}\n" -X POST -H "Content-Type: application/json" -d "{\"duration_s\":0,\"promote_baseline\":true}" http://127.0.0.1:19091/api/v1/maintenance; kill $PF 2>/dev/null || true'
    sleep 10
    echo "--- STATUS_POST_PROMOTION ---"
    fetch_status_json
    echo ""
    echo "--- ALERTS_AFTER ---"
    fetch_metrics_txt | grep '^kintegrity_alerts_total' || true

    for wip in "$W1_IP" "$W2_IP" "$W3_IP" "$W4_IP" "$W5_IP"; do
      ssh "${SSH_OPTS[@]}" "${SSH_USER}@${wip}" "sudo rmmod dummy 2>/dev/null || true"
    done
    for w in worker-01 worker-02 worker-03 worker-04 worker-05; do
      ssh_cp "sudo kubectl -n kintegrity-system patch ds kintegrity-agent-$w --type=json -p='[{\"op\":\"replace\",\"path\":\"/spec/template/spec/containers/0/args\",\"value\":[\"--period=5s\",\"--verifier=kintegrity-verifier.kintegrity-system.svc.cluster.local:8443\",\"--allow-signed-autoload=true\"]}]' >/dev/null"
      ssh_cp "sudo kubectl -n kintegrity-system rollout status ds/kintegrity-agent-$w --timeout=90s >/dev/null"
    done
    date -u +"END_UTC=%Y-%m-%dT%H:%M:%SZ"

    echo ""
    echo "### PHASE B: LIVE KERNEL REBOOT ROLLING UPDATE (6.8.0-149-generic -> 6.8.0-151-generic) ###"
    echo "--- PHASE_B_ALERTS_BEFORE ---"
    fetch_metrics_txt | grep '^kintegrity_alerts_total' || true
    ssh_cp 'sudo kubectl -n kintegrity-system port-forward deploy/kintegrity-verifier 19091:9091 >/dev/null 2>&1 & PF=$!; sleep 1.5; echo -n "PHASE_B_MAINT_OPEN="; curl -s -w " HTTP=%{http_code}\n" -X POST -H "Content-Type: application/json" -d "{\"duration_s\":1800}" http://127.0.0.1:19091/api/v1/maintenance; kill $PF 2>/dev/null || true'

    for w in worker-01 worker-02 worker-03 worker-04 worker-05; do
      local wip
      case "$w" in
        worker-01) wip="$W1_IP" ;;
        worker-02) wip="$W2_IP" ;;
        worker-03) wip="$W3_IP" ;;
        worker-04) wip="$W4_IP" ;;
        worker-05) wip="$W5_IP" ;;
      esac
      ssh_cp "sudo kubectl cordon $w >/dev/null"
      "$VBOX" controlvm "$w" setlinkstate2 on >/dev/null 2>&1 || true
      sleep 2
      ssh "${SSH_OPTS[@]}" "${SSH_USER}@${wip}" "while sudo fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1; do sleep 2; done; sudo DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::Check-Date=false update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends linux-image-6.8.0-151-generic >/dev/null"
      "$VBOX" controlvm "$w" setlinkstate2 off >/dev/null 2>&1 || true
      ssh "${SSH_OPTS[@]}" "${SSH_USER}@${wip}" "sudo reboot" 2>/dev/null || true
      sleep 15
      wait_ssh "$wip"
      sync_vm_clock_to_cp "$wip"
      ssh_cp "sudo kubectl uncordon $w >/dev/null && sudo kubectl -n kintegrity-system rollout restart ds/kintegrity-agent-$w >/dev/null && sudo kubectl -n kintegrity-system rollout status ds/kintegrity-agent-$w --timeout=90s >/dev/null"
      sleep 12
      if [ "$w" = "worker-01" ]; then
        ssh_cp 'sudo kubectl -n kintegrity-system port-forward deploy/kintegrity-verifier 19091:9091 >/dev/null 2>&1 & PF=$!; sleep 1.5; for i in $(seq 1 24); do curl -s "http://127.0.0.1:19091/api/v1/fingerprint?node=worker-01" > /tmp/fp_6_8_0_151.json; if python3 -c "import json,sys; d=json.load(open(\"/tmp/fp_6_8_0_151.json\")); cid=d.get(\"cohort_id\",\"\"); sys.exit(0 if cid and cid != \"cohort-68eaadd44bdc\" else 1)" 2>/dev/null; then break; fi; sleep 3; done; echo -n "BASELINE_COHORT_NEW_RESP="; curl -s -w " HTTP=%{http_code}\n" -X POST -H "Content-Type: application/json" -d @/tmp/fp_6_8_0_151.json http://127.0.0.1:19091/api/v1/baseline; kill $PF 2>/dev/null || true'
      fi
    done

    for _ in $(seq 1 12); do
      if fetch_status_json | "$PY_BIN" -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if any(len(v)==5 and all(n['Status']==0 and n['IntegrityValid'] for n in v) for v in d.values()) else 1)" 2>/dev/null; then
        break
      fi
      sleep 5
    done

    ssh_cp 'sudo kubectl -n kintegrity-system port-forward deploy/kintegrity-verifier 19091:9091 >/dev/null 2>&1 & PF=$!; sleep 1.5; echo -n "PHASE_B_MAINT_CLOSE_5OF5="; curl -s -w " HTTP=%{http_code}\n" -X POST -H "Content-Type: application/json" -d "{\"duration_s\":0}" http://127.0.0.1:19091/api/v1/maintenance; kill $PF 2>/dev/null || true'
    sleep 10
    echo "--- PHASE_B_ALERTS_AFTER ---"
    fetch_metrics_txt | grep '^kintegrity_alerts_total' || true
    echo "--- PHASE_B_FINAL_5_OF_5_VERIFIED ---"
    fetch_status_json
    echo ""
  } > "$out"
}

run_ablation_5trials() {
  echo "=== [1b/5] Quorum-Only Ablation 5-Trial Repeatability ==="
  local out="$RAW_DIR/ablation_quorum_only_5trials.csv"
  echo "trial,mode,preloaded,disable_async_trigger,eval_mode,node,status,delta_i,quorum_q,anomalous_components,latency_s" > "$out"
  for n in worker-01 worker-02 worker-04 worker-05; do
    set_agent_args "$n" '["--period=5s","--verifier=kintegrity-verifier.kintegrity-system.svc.cluster.local:8443","--allow-signed-autoload=true"]'
  done
  set_verifier_args '["--grpc-addr=:8443","--metrics-addr=:9090","--period=5s","--warmup=15s","--suppress=2s","--hmac-keys-dir=/etc/kintegrity/hmac","--whitelist=overlay","--eval-mode=quorum-only"]'
  for trial in $(seq 1 5); do
    rollback_worker03
    pause_agent_w3
    local since_line
    since_line="$(ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | wc -l")"
    ssh_w3 "sudo insmod /tmp/diamorphine.ko"
    set_agent_args "worker-03" '["--period=5s","--verifier=kintegrity-verifier.kintegrity-system.svc.cluster.local:8443","--allow-signed-autoload=true","--disable-async-trigger=true"]'
    resume_agent_w3
    wait_w3_reported
    sleep 6
    local agent_start_line t0B stB fieldsB alertB latB
    agent_start_line="$(ssh_cp "sudo kubectl -n kintegrity-system logs ds/kintegrity-agent-worker-03 | grep 'kintegrity-agent started' | tail -n1 || true")"
    t0B="$("$PY_BIN" - "$agent_start_line" <<'PY'
import datetime as dt, re, sys
m = re.search(r'(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})', sys.argv[1])
print(dt.datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S").replace(tzinfo=dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z") if m else "")
PY
)"
    stB="$(fetch_status_json)"
    fieldsB="$(parse_w3_status_csv_fields "$stB")"
    alertB="$(ssh_cp "sudo kubectl -n kintegrity-system logs deploy/kintegrity-verifier | tail -n +$((since_line+1)) | grep '\"node\":\"worker-03\"' | grep 'digest_mismatch\[HText\]' | head -n1 || true")"
    latB="$("$PY_BIN" - "$t0B" "$alertB" <<'PY'
import datetime as dt, json, sys
def parse_ts(s):
    s = s.strip().rstrip("Z")
    if "." in s:
        a, b = s.split(".", 1); s = f"{a}.{b[:6]}"
    return dt.datetime.fromisoformat(s).replace(tzinfo=dt.timezone.utc)
print("NA" if (not sys.argv[2].strip() or not sys.argv[1].strip()) else f'{(parse_ts(json.loads(sys.argv[2])["timestamp"]) - parse_ts(sys.argv[1])).total_seconds():.3f}')
PY
)"
    echo "${trial},B_quorum_only_preloaded,true,true,quorum-only,worker-03,${fieldsB},${latB}" >> "$out"
  done
}

run_chrony_soak_30m() {
  echo "=== [5b/5] 30-Min Chrony NTP Workload Soak ==="
  local out="$RAW_DIR/live_fp_chrony_workload_30m.txt"
  local soak_s="${CHRONY_SOAK_SECONDS:-1800}"
  set_verifier_args '["--grpc-addr=:8443","--metrics-addr=:9090","--period=5s","--warmup=15s","--suppress=2s","--hmac-keys-dir=/etc/kintegrity/hmac","--whitelist=overlay","--eval-mode=full"]'
  wait_clean_cluster
  ssh_cp "sudo kubectl delete service soak-nginx --ignore-not-found >/dev/null 2>&1 || true"
  ssh_cp "sudo kubectl create deployment soak-nginx --image=docker.io/library/nginx:alpine --replicas=2 >/dev/null 2>&1 || true"
  ssh_cp "sudo kubectl expose deployment soak-nginx --type=NodePort --port=80 --target-port=80 >/dev/null 2>&1 || true"
  ssh_cp "sudo kubectl rollout status deployment/soak-nginx --timeout=90s >/dev/null 2>&1 || true"
  local start_epoch soak_start metrics_before alerts_before ticks_before iter=0 http_reqs=0 http_ok=0
  start_epoch="$(ssh_cp 'date +%s')"
  soak_start="$(ssh_cp 'date -u +%Y-%m-%dT%H:%M:%S.%3NZ')"
  metrics_before="$(fetch_metrics_txt)"
  alerts_before="$(echo "$metrics_before" | awk '/^kintegrity_alerts_total\{/{s+=$NF} END{print s+0}')"
  ticks_before="$(echo "$metrics_before" | awk '/^kintegrity_verify_cycle_duration_seconds_count/{print $NF+0}' | head -n1)"
  {
    echo "### CHRONY NTP + REALISTIC WORKLOAD SOAK (${soak_s}s) ###"
    echo "=== SOAK NGINX PODS ==="
    ssh_cp "sudo kubectl get pods -l app=soak-nginx -o wide"
    echo "=== CHRONY SOURCES BEFORE ==="
    for wip in "$W1_IP" "$W2_IP" "$W3_IP" "$W4_IP" "$W5_IP"; do
      echo "--- $wip ---"
      ssh "${SSH_OPTS[@]}" "${SSH_USER}@${wip}" "chronyc sources; chronyc tracking" || true
    done
    echo "SOAK_START_UTC=$soak_start TARGET_SECONDS=$soak_s ALERTS_BEFORE=$alerts_before TICKS_BEFORE=${ticks_before:-0}"
  } > "$out"
  while [ "$(($(ssh_cp 'date +%s') - start_epoch))" -lt "$soak_s" ]; do
    iter=$((iter + 1))
    ssh_cp "sudo kubectl run soak-load-${iter} --image=docker.io/rancher/mirrored-pause:3.6 --restart=Always >/dev/null 2>&1 || true"
    local node_port ok_batch
    node_port="$(ssh_cp "sudo kubectl get svc soak-nginx -o jsonpath='{.spec.ports[0].nodePort}' 2>/dev/null || true")"
    if [ -n "$node_port" ]; then
      ok_batch="$(ssh_cp "for i in \$(seq 1 20); do curl -s --max-time 2 -o /dev/null -w '%{http_code}\n' http://${W1_IP}:${node_port}/; done | grep -c '^200$' || true")"
      http_reqs=$((http_reqs + 20))
      http_ok=$((http_ok + ${ok_batch:-0}))
    fi
    ssh_w3 "sudo nft list ruleset >/dev/null 2>&1 || true"
    sleep 25
    ssh_cp "sudo kubectl delete pod soak-load-${iter} --ignore-not-found --wait=false >/dev/null 2>&1 || true"
    sleep 5
  done
  local soak_end actual_s metrics_after alerts_after ticks_after dropped_after
  soak_end="$(ssh_cp 'date -u +%Y-%m-%dT%H:%M:%S.%3NZ')"
  actual_s="$(($(ssh_cp 'date +%s') - start_epoch))"
  metrics_after="$(fetch_metrics_txt)"
  alerts_after="$(echo "$metrics_after" | awk '/^kintegrity_alerts_total\{/{s+=$NF} END{print s+0}')"
  ticks_after="$(echo "$metrics_after" | awk '/^kintegrity_verify_cycle_duration_seconds_count/{print $NF+0}' | head -n1)"
  dropped_after="$(echo "$metrics_after" | awk '/^kintegrity_k8s_events_dropped_total/{print $NF+0}' | head -n1)"
  {
    echo "SOAK_END_UTC=$soak_end ACTUAL_SECONDS=$actual_s ALERTS_AFTER=$alerts_after NEW_ALERTS=$((alerts_after - alerts_before)) TICKS_DELTA=$(( ${ticks_after:-0} - ${ticks_before:-0} )) EVENTS_DROPPED=${dropped_after:-0} POD_CHURN_ITERS=${iter} HTTP_REQUESTS=${http_reqs} HTTP_200_OK=${http_ok}"
    echo "=== CHRONY SOURCES AFTER ==="
    for wip in "$W1_IP" "$W2_IP" "$W3_IP" "$W4_IP" "$W5_IP"; do
      echo "--- $wip ---"
      ssh "${SSH_OPTS[@]}" "${SSH_USER}@${wip}" "chronyc tracking" || true
    done
    echo "=== FINAL CLUSTER STATUS ==="
    fetch_status_json
  } >> "$out"
  ssh_cp "sudo kubectl delete service soak-nginx --ignore-not-found >/dev/null 2>&1 || true"
  ssh_cp "sudo kubectl delete deployment soak-nginx --ignore-not-found >/dev/null 2>&1 || true"
}

run_verify_v120_mod_tree() {
  echo "=== [v1.2.0] Runtime mod_tree (T=11) & Preloaded DKOM Verification ==="
  local out="$RAW_DIR/live_v120_mod_tree_verify.txt"
  ensure_w3_isolated
  rollback_worker03

  # Build current linux/amd64 kintegrity-agent if available locally, then stage to worker-03
  if command -v go >/dev/null 2>&1 && [ -f "$SOFTWARE_DIR/cmd/agent/main.go" ]; then
    (cd "$SOFTWARE_DIR" && GOOS=linux GOARCH=amd64 go build -o /tmp/kintegrity-agent-v120 ./cmd/agent)
    scp "${SSH_OPTS[@]}" /tmp/kintegrity-agent-v120 "${SSH_USER}@${W3_IP}:/tmp/kintegrity-agent" >/dev/null
    ssh_w3 "chmod +x /tmp/kintegrity-agent"
    rm -f /tmp/kintegrity-agent-v120
  fi

  local bpf_obj_remote="/tmp/kintegrity.bpf.o"
  if [ -f "$SOFTWARE_DIR/bpf/kintegrity.bpf.o" ]; then
    scp "${SSH_OPTS[@]}" "$SOFTWARE_DIR/bpf/kintegrity.bpf.o" "${SSH_USER}@${W3_IP}:/tmp/kintegrity.bpf.o" >/dev/null
  else
    ssh_w3 "sudo rm -rf /tmp/kintegrity-bpf-build && mkdir -p /tmp/kintegrity-bpf-build/bpf && sudo bpftool btf dump file /sys/kernel/btf/vmlinux format c > /tmp/kintegrity-bpf-build/bpf/vmlinux.h"
    scp "${SSH_OPTS[@]}" "$SOFTWARE_DIR/bpf/kintegrity.bpf.c" "${SSH_USER}@${W3_IP}:/tmp/kintegrity-bpf-build/bpf/kintegrity.bpf.c" >/dev/null
    scp "${SSH_OPTS[@]}" "$SOFTWARE_DIR/Makefile" "${SSH_USER}@${W3_IP}:/tmp/kintegrity-bpf-build/Makefile" >/dev/null
    ssh_w3 "make -C /tmp/kintegrity-bpf-build bpf >/dev/null"
    bpf_obj_remote="/tmp/kintegrity-bpf-build/bpf/kintegrity.bpf.o"
  fi

  {
    echo "### 1. BTF mod_tree TYPE CHECK ON worker-03 ###"
    ssh_w3 "uname -r; sudo bpftool btf dump file /sys/kernel/btf/vmlinux | grep -E \"STRUCT 'mod_tree_(root|node)'\" || true"

    echo ""
    echo "### 2. CLEAN SNAPSHOT CHECK (T=11 vs T=2) ###"
    local clean_snap t11_cnt t2_cnt clean_anom_cnt
    clean_snap="$(ssh_w3 "sudo /tmp/kintegrity-agent --dump-snapshot --bpf-obj=${bpf_obj_remote} 2>&1 || true")"
    t11_cnt="$(echo "$clean_snap" | grep -c '^T=11 ' || true)"
    t2_cnt="$(echo "$clean_snap" | grep -c '^T=2 ' || true)"
    clean_anom_cnt="$(echo "$clean_snap" | grep -c '^ANOMALY=' || true)"
    echo "CLEAN_T11_COUNT=$t11_cnt CLEAN_T2_COUNT=$t2_cnt CLEAN_ANOMALIES_COUNT=$clean_anom_cnt"
    if [ "$t11_cnt" -eq 0 ]; then
      echo "DIAGNOSTIC: T=11 (EVT_MODULE_AREA) count is 0 — check BTF type mod_tree_root or AnchorModTree initialization"
    fi
    echo "$clean_snap" | grep -E '^(NODE=|T=(2|11) |ANOMALY=)' | head -n 25 || true

    echo ""
    echo "### 3. PRELOADED DKOM CHECK (insmod diamorphine.ko before agent) ###"
    ssh_w3 "sudo insmod /tmp/diamorphine.ko"
    local dkom_snap dkom_t11 dkom_t2 dkom_anom
    dkom_snap="$(ssh_w3 "sudo /tmp/kintegrity-agent --dump-snapshot --bpf-obj=${bpf_obj_remote} 2>&1 || true")"
    dkom_t11="$(echo "$dkom_snap" | grep '^T=11 ' | grep 'diamorphine' || true)"
    dkom_t2="$(echo "$dkom_snap" | grep '^T=2 ' | grep 'diamorphine' || true)"
    dkom_anom="$(echo "$dkom_snap" | grep '^ANOMALY=' | grep -i 'preloaded DKOM' | head -n 1 || true)"
    echo "PRELOADED_T11_DIAMORPHINE=${dkom_t11:-NONE}"
    echo "PRELOADED_T2_DIAMORPHINE=${dkom_t2:-NONE}"
    echo "PRELOADED_DKOM_ANOMALY=${dkom_anom:-NONE}"
    echo "$dkom_snap" | grep -iE '^(NODE=|ANOMALY=|T=11 ).*(diamorphine|preloaded|NODE=)' | head -n 20 || true
  } > "$out"

  rollback_worker03
  echo "Saved: $out"
}

case "$STAGE" in
  ablation)           run_ablation ;;
  ablation5)          run_ablation_5trials ;;
  diamorphine10)      run_diamorphine_10trials ;;
  watchdog10)         run_watchdog_10trials ;;
  tracee_kovid)       run_tracee_and_kovid ;;
  kovid10)            run_kovid_10trials ;;
  fp_maintenance)     run_fp_and_maintenance ;;
  chrony_soak_30m)    run_chrony_soak_30m ;;
  r7_rolling_update)  run_r7_rolling_update ;;
  verify_v120_mod_tree) run_verify_v120_mod_tree ;;
  all)
    run_ablation
    run_ablation_5trials
    run_diamorphine_10trials
    run_watchdog10trials
    run_tracee_and_kovid
    run_kovid10trials
    run_fp_and_maintenance
    run_chrony_soak_30m
    run_r7_rolling_update
    run_verify_v120_mod_tree
    ;;
  *)
    echo "Usage: $0 [all|ablation|ablation5|diamorphine10|watchdog10|tracee_kovid|kovid10|fp_maintenance|chrony_soak_30m|r7_rolling_update|verify_v120_mod_tree]" >&2
    exit 1
    ;;
esac
