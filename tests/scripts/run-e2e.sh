#!/usr/bin/env bash
set -euo pipefail

# Hardened dual-profile end-to-end fleet verification driver.
# 1. Generates an ephemeral 0600 Ed25519 SSH keypair inside a 0700 temp directory.
# 2. Runs unit/-race, benchmarks, and all 7 fuzz targets.
# 3. Builds minimal-cap, bastion, and zero-cap Docker targets.
# 4. Extracts SSH host public keys out-of-band via `docker compose exec -T` (zero ssh-keyscan).
# 5. Runs isolated scale tests (1, 2, 3, 5, 8) + ProxyJump, tamper rejection, and zero-cap lockout.
# 6. Tears down unconditionally via EXIT trap and verifies empty `docker compose ps -q`.
# 7. Compiles real telemetry into docs/fleet-verification.svg via cmd/fleet-report.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

COMPOSE_PROJECT="fleet-e2e"
COMPOSE_FILE="${REPO_ROOT}/tests/docker-compose.yml"
VERSION_STR="$(tr -d '[:space:]' < "${REPO_ROOT}/VERSION")"

RUNTIME_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fleet-e2e.XXXXXX")"
chmod 0700 "${RUNTIME_DIR}"
SCALES_DIR="${RUNTIME_DIR}/scales"
mkdir -p "${SCALES_DIR}"

export FLEET_E2E_PUBKEY="${RUNTIME_DIR}/id_ed25519.pub"
KEY_FILE="${RUNTIME_DIR}/id_ed25519"
KNOWN_HOSTS_FILE="${RUNTIME_DIR}/known_hosts"
FEATURES_JSON="${RUNTIME_DIR}/features.json"
FLEET_BIN="${RUNTIME_DIR}/fleet"
REPORT_BIN="${RUNTIME_DIR}/fleet-report"

if docker compose version >/dev/null 2>&1; then
  COMPOSE_CMD=(docker compose)
elif command -v docker-compose >/dev/null 2>&1; then
  COMPOSE_CMD=(docker-compose)
else
  echo "error: docker compose is required to run E2E verification" >&2
  exit 1
fi

cleanup() {
  echo "[e2e] Tearing down and destroying all ${COMPOSE_PROJECT} containers..."
  "${COMPOSE_CMD[@]}" -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" down -v --remove-orphans >/dev/null 2>&1 || true
  if [ -n "$("${COMPOSE_CMD[@]}" -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" ps -q 2>/dev/null || true)" ]; then
    echo "warning: leftover compose containers detected during cleanup" >&2
  fi
  rm -rf "${RUNTIME_DIR}"
}
trap cleanup EXIT INT TERM

echo "[e2e] Generating ephemeral Ed25519 keypair inside ${RUNTIME_DIR} (0700)..."
ssh-keygen -q -t ed25519 -N "" -C "fleet-e2e-ephemeral" -f "${KEY_FILE}"
chmod 0600 "${KEY_FILE}"

echo "[e2e] Building fleet and fleet-report binaries (-trimpath)..."
go build -trimpath -o "${FLEET_BIN}" ./cmd/fleet
go build -trimpath -o "${REPORT_BIN}" ./cmd/fleet-report

echo "[e2e] Running unit & -race suite (recording real counts)..."
UNIT_JSON="${RUNTIME_DIR}/unit.json"
RACE_CLEAN=false
if go test -json -race -count=1 ./cmd/... ./internal/... > "${UNIT_JSON}"; then
  RACE_CLEAN=true
else
  echo "error: unit/race test suite failed" >&2
  exit 1
fi

echo "[e2e] Running benchmarks and fuzz smoke verification (7 targets)..."
BENCH_OUT="${RUNTIME_DIR}/bench.txt"
go test -run '^$' -bench '.' -benchmem -benchtime=100ms ./internal/... > "${BENCH_OUT}"
go test -run '^$' -fuzz '^FuzzParseYAML$' -fuzztime=3s ./internal/strictyaml >/dev/null
go test -run '^$' -fuzz '^FuzzProfileYAML$' -fuzztime=3s ./internal/inventory >/dev/null
go test -run '^$' -fuzz '^FuzzParseEndpoint$' -fuzztime=3s ./internal/inventory >/dev/null
go test -run '^$' -fuzz '^FuzzCommandPolicy$' -fuzztime=3s ./internal/security >/dev/null
go test -run '^$' -fuzz '^FuzzCSVSource$' -fuzztime=3s ./internal/infra/inventory >/dev/null
go test -run '^$' -fuzz '^FuzzAnsibleInventory$' -fuzztime=3s ./internal/infra/discovery >/dev/null
go test -run '^$' -fuzz '^FuzzRenderVerificationSVG$' -fuzztime=3s ./internal/reporting >/dev/null

echo "[e2e] Building minimal-cap, bastion, and zero-cap container images..."
"${COMPOSE_CMD[@]}" -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" build fleet-node-1 fleet-bastion fleet-zerocap

# Extract host public key out-of-band directly from the running container filesystem
# via `docker compose exec -T` (zero ssh-keyscan!) and wait for TCP readiness.
extract_host_pubkey_oob() {
  local service="$1"
  local host_pattern="$2"
  local pubkey_path="$3"
  local local_port="$4"
  local attempt=0
  local raw=""

  while [ "${attempt}" -lt 60 ]; do
    raw="$("${COMPOSE_CMD[@]}" -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" exec -T "${service}" cat "${pubkey_path}" 2>/dev/null || true)"
    if [ -n "${raw}" ] && nc -z 127.0.0.1 "${local_port}" >/dev/null 2>&1; then
      local key_type key_b64
      key_type="$(printf '%s\n' "${raw}" | awk '{print $1}')"
      key_b64="$(printf '%s\n' "${raw}" | awk '{print $2}')"
      if [ -n "${key_type}" ] && [ -n "${key_b64}" ]; then
        printf '%s %s %s\n' "${host_pattern}" "${key_type}" "${key_b64}" >> "${KNOWN_HOSTS_FILE}"
        return 0
      fi
    fi
    attempt=$((attempt + 1))
    sleep 0.25
  done

  echo "error: timed out extracting host key out-of-band from ${service}:${pubkey_path} (127.0.0.1:${local_port})" >&2
  return 1
}

for scale in 1 2 3 5 8; do
  echo "[e2e] === Testing Profile A scale: ${scale} container(s) ==="
  "${COMPOSE_CMD[@]}" -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" down -v --remove-orphans >/dev/null 2>&1 || true

  services=()
  hosts=()
  for i in $(seq 1 "${scale}"); do
    services+=("fleet-node-${i}")
    port=$((2200 + i))
    hosts+=("127.0.0.1:${port}")
  done

  "${COMPOSE_CMD[@]}" -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" up -d "${services[@]}"

  : > "${KNOWN_HOSTS_FILE}"
  chmod 0600 "${KNOWN_HOSTS_FILE}"
  for i in $(seq 1 "${scale}"); do
    port=$((2200 + i))
    extract_host_pubkey_oob "fleet-node-${i}" "[127.0.0.1]:${port}" "/etc/ssh/host_keys/ssh_host_ed25519_key.pub" "${port}"
  done

  hosts_csv="$(IFS=,; echo "${hosts[*]}")"
  FLEET_E2E=1 \
  FLEET_E2E_BIN="${FLEET_BIN}" \
  FLEET_E2E_HOSTS="${hosts_csv}" \
  FLEET_E2E_KEY="${KEY_FILE}" \
  FLEET_E2E_KNOWN_HOSTS="${KNOWN_HOSTS_FILE}" \
  FLEET_E2E_USER="fleetop" \
  FLEET_E2E_SCALE="${scale}" \
  FLEET_E2E_SCALE_OUT="${SCALES_DIR}/scale_${scale}.json" \
  FLEET_E2E_FEATURES_OUT="${FEATURES_JSON}" \
    go test -v -count=1 -run '^TestFleetE2E_LiveContainers$' ./tests/e2e

  "${COMPOSE_CMD[@]}" -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" down -v --remove-orphans >/dev/null 2>&1 || true
done

echo "[e2e] === Testing Dual-Profile Security, Tamper Rejection, ProxyJump, & Zero-Cap Lockout ==="
"${COMPOSE_CMD[@]}" -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" up -d fleet-node-1 fleet-bastion fleet-zerocap

: > "${KNOWN_HOSTS_FILE}"
chmod 0600 "${KNOWN_HOSTS_FILE}"
extract_host_pubkey_oob "fleet-node-1" "[127.0.0.1]:2201" "/etc/ssh/host_keys/ssh_host_ed25519_key.pub" 2201
extract_host_pubkey_oob "fleet-node-1" "[fleet-node-1]:2222" "/etc/ssh/host_keys/ssh_host_ed25519_key.pub" 2201
extract_host_pubkey_oob "fleet-bastion" "[127.0.0.1]:2209" "/etc/ssh/host_keys/ssh_host_ed25519_key.pub" 2209
extract_host_pubkey_oob "fleet-zerocap" "[127.0.0.1]:2210" "/tmp/fleet-zerocap/ssh_host_ed25519_key.pub" 2210

FLEET_E2E=1 \
FLEET_E2E_BIN="${FLEET_BIN}" \
FLEET_E2E_KEY="${KEY_FILE}" \
FLEET_E2E_KNOWN_HOSTS="${KNOWN_HOSTS_FILE}" \
FLEET_E2E_USER="fleetop" \
FLEET_E2E_NODE1="127.0.0.1:2201" \
FLEET_E2E_BASTION="127.0.0.1:2209" \
FLEET_E2E_JUMP_TARGET="fleet-node-1:2222" \
FLEET_E2E_ZEROCAP="127.0.0.1:2210" \
FLEET_E2E_FEATURES_OUT="${FEATURES_JSON}" \
  go test -v -count=1 -run '^TestFleetE2E_SecurityAndProfiles$' ./tests/e2e

echo "[e2e] Destroying all E2E containers and verifying clean teardown..."
"${COMPOSE_CMD[@]}" -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" down -v --remove-orphans
COMPOSE_LEFTOVER="$("${COMPOSE_CMD[@]}" -p "${COMPOSE_PROJECT}" -f "${COMPOSE_FILE}" ps -q)"
DOCKER_LEFTOVER="$(docker ps -a --filter "label=com.docker.compose.project=${COMPOSE_PROJECT}" -q)"
TEARDOWN_OK=true
if [ -n "${COMPOSE_LEFTOVER}" ] || [ -n "${DOCKER_LEFTOVER}" ]; then
  echo "error: leftover containers remain after teardown: compose=${COMPOSE_LEFTOVER} docker=${DOCKER_LEFTOVER}" >&2
  TEARDOWN_OK=false
  exit 1
fi

echo "[e2e] Compiling real verification metrics and rendering docs/fleet-verification.svg..."
REPORT_JSON="${RUNTIME_DIR}/verification-report.json"
GO_VER="$(go env GOVERSION)"
PLATFORM="$(go env GOOS)/$(go env GOARCH)"
GENERATED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

"${REPORT_BIN}" \
  --compile-unit-json "${UNIT_JSON}" \
  --compile-bench-log "${BENCH_OUT}" \
  --compile-scales-dir "${SCALES_DIR}" \
  --compile-features-json "${FEATURES_JSON}" \
  --version "${VERSION_STR}" \
  --go-version "${GO_VER}" \
  --platform "${PLATFORM}" \
  --generated-at "${GENERATED_AT}" \
  --race-clean="${RACE_CLEAN}" \
  --fuzz-targets 7 \
  --teardown-clean="${TEARDOWN_OK}" \
  --write-json "${REPORT_JSON}" \
  --output "${REPO_ROOT}/docs/fleet-verification.svg"

echo "[e2e] Complete! Verification SVG rendered to docs/fleet-verification.svg."
