#!/usr/bin/env bash
# Zero Horizon 1-click installer (fresh VPS or KVM ready).
#   bash install.sh
#   bash install.sh --no-systemd
# Automatically installs missing OS build dependencies (git, curl, C toolchain,
# pkg-config, ca-certificates, python3) and Rust via rustup, builds and
# installs mini-horizon-runtime, zh-module-worker, mini-horizon-host,
# mini-horizon-app-install, mini-horizon-mcp, mini-horizon-local-pair, real Arcum Terminal V4, and the zero-horizon CLI,
# creates persistent state, and (unless --no-systemd) enables and starts
# zero-horizon.service. Startup mode defaults to "auto": Host OS mode until
# an authenticated owner-side CP167 proxy and measured Zero OS boot path are
# qualified. Raw CP167 socket reachability never activates Zero-native mode;
# forced --mode zero-os currently fails closed with no Host OS fallback.
# AI work, NOT RELEASE, not independently reviewed by a human specialist.
set -euo pipefail

# Exclusive diagnostic mode. Never fall through into install or service management.
if [[ ${1:-} == --phase8-lab-preflight ]]; then
  shift
  exec /usr/bin/python3 -IB "$(dirname -- "${BASH_SOURCE[0]}")/scripts/lab/verify-phase8-lab.py" --preflight "$@"
fi

PREFIX=/usr/local
DATA_DIR=/var/lib/zero-horizon
RUN_DIR=/run/zero-horizon
MODE=auto
CP167_SOCKET=/run/zero-core/supervisor.sock
USE_SYSTEMD=1
SKIP_DEPS=0
REPO_DIR=""
BRANCH=work/project-status-sync
REPO_URL="${ZERO_HORIZON_REPO_URL:-https://github.com/TEST11R/zero-horizon.git}"
SERVICE_DIR="${ZERO_HORIZON_SYSTEMD_DIR:-/etc/systemd/system}"
MCP_ENABLED="${ZERO_HORIZON_MCP_ENABLED:-true}"
CONFIG_DIR="${ZERO_HORIZON_CONFIG_DIR:-/etc/zero-horizon}"
PANEL_PORT="${ZH_PANEL_PORT:-39443}"
WITH_PANEL=1
TERMINAL_HOST_VARIANT=default
STAGE_TERMINAL_HOST=""
TERMINAL_BUILD_TARGET=""
NATIVE_SSDB=""
NATIVE_SSDB_SHA256=""
NATIVE_SSDB_EVIDENCE=""
NATIVE_SSDB_EVIDENCE_SHA256=""
NATIVE_LEGACY_STAGE=""
NATIVE_LEGACY_STAGE_SHA256=""

usage() {
  cat <<'EOF'
usage: install.sh [--prefix DIR] [--data-dir DIR] [--run-dir DIR]
                  [--mode auto|zero-os|host-os] [--cp167-socket PATH]
                  [--no-systemd] [--skip-deps] [--repo-dir DIR] [--branch BRANCH]
                  [--panel-port PORT] [--no-panel]
ERA read-only guard: bash install.sh --phase8-lab-preflight [--help]

Build-only staging (no install, enrollment, signing or service start):
  install.sh --repo-dir CLEAN_SOURCE --terminal-host-variant default|amf|platform-owned-amf|platform-owned-native-grid|platform-owned-native-witnessed-grid|platform-owned-native-witnessed-startup-grid|platform-owned-native-witnessed-legacy-grid|platform-owned-native-witnessed-critical-fence-grid
             --stage-terminal-host NEW_DIR --terminal-build-target TARGET_DIR
Native GRID staging additionally requires --native-ssdb PATH --native-ssdb-sha256 SHA
             --native-ssdb-evidence PATH --native-ssdb-evidence-sha256 SHA
Legacy witnessed staging also requires --native-legacy-stage PATH --native-legacy-stage-sha256 SHA
AMF variants are only available through explicit build-only staging.
platform-owned-amf stages the existing AMF runtime, Terminal application client and owner panel without activation.
Native GRID variants stage CPU-only native durable runtime, canonical Terminal host/worker, engine and verifier; no activation.
The HTTPS web panel listens on port 39443 by default (existing Zero panel port).
Its admin token is stored in DATA_DIR/panel-admin.token (never printed).
EOF
}

need_value() { [ $# -ge 2 ] && [ -n "$2" ] || { echo "install.sh: $1 requires a value" >&2; exit 2; }; }

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) need_value "$@"; PREFIX=$2; shift 2 ;;
    --prefix=*) PREFIX=${1#*=}; shift ;;
    --data-dir) need_value "$@"; DATA_DIR=$2; shift 2 ;;
    --data-dir=*) DATA_DIR=${1#*=}; shift ;;
    --run-dir) need_value "$@"; RUN_DIR=$2; shift 2 ;;
    --run-dir=*) RUN_DIR=${1#*=}; shift ;;
    --mode) need_value "$@"; MODE=$2; shift 2 ;;
    --mode=*) MODE=${1#*=}; shift ;;
    --cp167-socket) need_value "$@"; CP167_SOCKET=$2; shift 2 ;;
    --cp167-socket=*) CP167_SOCKET=${1#*=}; shift ;;
    --no-systemd) USE_SYSTEMD=0; shift ;;
    --skip-deps) SKIP_DEPS=1; shift ;;
    --repo-dir) need_value "$@"; REPO_DIR=$2; shift 2 ;;
    --repo-dir=*) REPO_DIR=${1#*=}; shift ;;
    --branch) need_value "$@"; BRANCH=$2; shift 2 ;;
    --branch=*) BRANCH=${1#*=}; shift ;;
    --panel-port) need_value "$@"; PANEL_PORT=$2; shift 2 ;;
    --panel-port=*) PANEL_PORT=${1#*=}; shift ;;
    --no-panel) WITH_PANEL=0; shift ;;
    --terminal-host-variant) need_value "$@"; TERMINAL_HOST_VARIANT=$2; shift 2 ;;
    --terminal-host-variant=*) TERMINAL_HOST_VARIANT=${1#*=}; shift ;;
    --stage-terminal-host) need_value "$@"; STAGE_TERMINAL_HOST=$2; shift 2 ;;
    --stage-terminal-host=*) STAGE_TERMINAL_HOST=${1#*=}; shift ;;
    --terminal-build-target) need_value "$@"; TERMINAL_BUILD_TARGET=$2; shift 2 ;;
    --terminal-build-target=*) TERMINAL_BUILD_TARGET=${1#*=}; shift ;;
    --native-ssdb) need_value "$@"; NATIVE_SSDB=$2; shift 2 ;;
    --native-ssdb=*) NATIVE_SSDB=${1#*=}; shift ;;
    --native-ssdb-sha256) need_value "$@"; NATIVE_SSDB_SHA256=$2; shift 2 ;;
    --native-ssdb-sha256=*) NATIVE_SSDB_SHA256=${1#*=}; shift ;;
    --native-ssdb-evidence) need_value "$@"; NATIVE_SSDB_EVIDENCE=$2; shift 2 ;;
    --native-ssdb-evidence=*) NATIVE_SSDB_EVIDENCE=${1#*=}; shift ;;
    --native-ssdb-evidence-sha256) need_value "$@"; NATIVE_SSDB_EVIDENCE_SHA256=$2; shift 2 ;;
    --native-ssdb-evidence-sha256=*) NATIVE_SSDB_EVIDENCE_SHA256=${1#*=}; shift ;;
    --native-legacy-stage) need_value "$@"; NATIVE_LEGACY_STAGE=$2; shift 2 ;;
    --native-legacy-stage=*) NATIVE_LEGACY_STAGE=${1#*=}; shift ;;
    --native-legacy-stage-sha256) need_value "$@"; NATIVE_LEGACY_STAGE_SHA256=$2; shift 2 ;;
    --native-legacy-stage-sha256=*) NATIVE_LEGACY_STAGE_SHA256=${1#*=}; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "install.sh: unknown option $1" >&2; usage >&2; exit 2 ;;
  esac
done

# Explicit build-only variant selection precedes all dependency installation,
# privilege elevation, configuration, enrollment or systemd work.
case "$TERMINAL_HOST_VARIANT" in
  default|amf|platform-owned-amf|platform-owned-native-grid|platform-owned-native-witnessed-grid|platform-owned-native-witnessed-startup-grid|platform-owned-native-witnessed-legacy-grid|platform-owned-native-witnessed-critical-fence-grid) ;;
  *) echo "install.sh: invalid --terminal-host-variant (expected default, amf, platform-owned-amf, or an explicit native GRID variant)" >&2; exit 2 ;;
esac
if [ -n "$STAGE_TERMINAL_HOST" ]; then
  [ -n "$REPO_DIR" ] && [ -n "$TERMINAL_BUILD_TARGET" ] || {
    echo "install.sh: staging requires --repo-dir and --terminal-build-target" >&2; exit 2;
  }
  # ERA only. Refuse before entering either build-only staging helper.
  if [[ -e /var/lib/zero-ssdb || -e /data/zeromium-build/candidates ||
        -e /var/backups/zero-horizon-phase8-pre-20261229-054717 ]]; then
    /usr/bin/python3 -IB "$(dirname -- "${BASH_SOURCE[0]}")/scripts/lab/guard-unit-paths.py" \
      "$TERMINAL_BUILD_TARGET" "$STAGE_TERMINAL_HOST"
  fi
  stage_helper="$REPO_DIR/integrations/amf-upstream/host/scripts/stage-terminal-host.py"
  if [ "$TERMINAL_HOST_VARIANT" = platform-owned-native-grid ] || [ "$TERMINAL_HOST_VARIANT" = platform-owned-native-witnessed-grid ] || [ "$TERMINAL_HOST_VARIANT" = platform-owned-native-witnessed-startup-grid ] || [ "$TERMINAL_HOST_VARIANT" = platform-owned-native-witnessed-legacy-grid ] || [ "$TERMINAL_HOST_VARIANT" = platform-owned-native-witnessed-critical-fence-grid ]; then
    stage_helper="$REPO_DIR/integrations/amf-upstream/host/scripts/stage-native-grid.py"
  fi
  [ -f "$stage_helper" ] || { echo "install.sh: verified host staging helper not found" >&2; exit 2; }
  if [ "$TERMINAL_HOST_VARIANT" = platform-owned-native-grid ] || [ "$TERMINAL_HOST_VARIANT" = platform-owned-native-witnessed-grid ] || [ "$TERMINAL_HOST_VARIANT" = platform-owned-native-witnessed-startup-grid ] || [ "$TERMINAL_HOST_VARIANT" = platform-owned-native-witnessed-legacy-grid ] || [ "$TERMINAL_HOST_VARIANT" = platform-owned-native-witnessed-critical-fence-grid ]; then
    [ -n "$NATIVE_SSDB" ] && [ -n "$NATIVE_SSDB_SHA256" ] && [ -n "$NATIVE_SSDB_EVIDENCE" ] && [ -n "$NATIVE_SSDB_EVIDENCE_SHA256" ] || {
      echo "install.sh: native staging requires exact engine and independent build-evidence pins" >&2; exit 2;
    }
    if [ "$TERMINAL_HOST_VARIANT" = platform-owned-native-witnessed-legacy-grid ] || [ "$TERMINAL_HOST_VARIANT" = platform-owned-native-witnessed-critical-fence-grid ]; then
      [ -n "$NATIVE_LEGACY_STAGE" ] && [ -n "$NATIVE_LEGACY_STAGE_SHA256" ] || {
        echo "install.sh: legacy staging requires exact adoption CLI and hash" >&2; exit 2;
      }
      exec python3 "$stage_helper" --source "$REPO_DIR" --mode "$TERMINAL_HOST_VARIANT" \
        --target "$TERMINAL_BUILD_TARGET" --stage "$STAGE_TERMINAL_HOST" \
        --native-ssdb "$NATIVE_SSDB" --native-ssdb-sha256 "$NATIVE_SSDB_SHA256" \
        --native-ssdb-evidence "$NATIVE_SSDB_EVIDENCE" --native-ssdb-evidence-sha256 "$NATIVE_SSDB_EVIDENCE_SHA256" \
        --native-legacy-stage "$NATIVE_LEGACY_STAGE" --native-legacy-stage-sha256 "$NATIVE_LEGACY_STAGE_SHA256"
    fi
    [ -z "$NATIVE_LEGACY_STAGE$NATIVE_LEGACY_STAGE_SHA256" ] || {
      echo "install.sh: legacy CLI requires legacy build-only staging" >&2; exit 2;
    }
    exec python3 "$stage_helper" --source "$REPO_DIR" --mode "$TERMINAL_HOST_VARIANT" \
      --target "$TERMINAL_BUILD_TARGET" --stage "$STAGE_TERMINAL_HOST" \
      --native-ssdb "$NATIVE_SSDB" --native-ssdb-sha256 "$NATIVE_SSDB_SHA256" \
      --native-ssdb-evidence "$NATIVE_SSDB_EVIDENCE" --native-ssdb-evidence-sha256 "$NATIVE_SSDB_EVIDENCE_SHA256"
  fi
  [ -z "$NATIVE_SSDB$NATIVE_SSDB_SHA256$NATIVE_SSDB_EVIDENCE$NATIVE_SSDB_EVIDENCE_SHA256$NATIVE_LEGACY_STAGE$NATIVE_LEGACY_STAGE_SHA256" ] || {
    echo "install.sh: native engine options require native build-only staging" >&2; exit 2;
  }
  exec python3 "$stage_helper" --source "$REPO_DIR" --mode "$TERMINAL_HOST_VARIANT"       --target "$TERMINAL_BUILD_TARGET" --stage "$STAGE_TERMINAL_HOST"
fi
if [ "$TERMINAL_HOST_VARIANT" != default ] || [ -n "$TERMINAL_BUILD_TARGET$NATIVE_SSDB$NATIVE_SSDB_SHA256$NATIVE_SSDB_EVIDENCE$NATIVE_SSDB_EVIDENCE_SHA256$NATIVE_LEGACY_STAGE$NATIVE_LEGACY_STAGE_SHA256" ]; then
  echo "install.sh: AMF variant and variant target options require explicit build-only staging; normal install remains the standard host" >&2
  exit 2
fi

# An ordinary reinstall would bypass the outstanding ERA recovery gates.
# Build-only staging above cannot replace an installed executable.
if [[ -e /var/backups/zero-horizon-phase8-pre-20261229-054717 ||
      -e /data/zeromium-build/candidates/phase8-cpu-only-91e7818 ]]; then
  echo 'ERA lab install blocked pending recovery and activation approval. Use --phase8-lab-preflight.' >&2
  exit 1
fi

case "$PANEL_PORT" in
  ''|*[!0-9]*) echo "install.sh: invalid --panel-port '$PANEL_PORT' (expected a TCP port number)" >&2; exit 2 ;;
esac
if [ "$PANEL_PORT" -lt 1 ] || [ "$PANEL_PORT" -gt 65535 ]; then
  echo "install.sh: invalid --panel-port '$PANEL_PORT' (expected 1-65535)" >&2; exit 2
fi

case "$MODE" in
  auto|zero-os|host-os) ;;
  *) echo "install.sh: invalid --mode '$MODE' (expected auto, zero-os or host-os)" >&2; exit 2 ;;
esac

log() { printf '==> %s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

as_root() {
  if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi
}

install_os_deps() {
  [ "$SKIP_DEPS" -eq 0 ] || return 0
  local missing=()
  for tool in git curl cc make pkg-config python3 openssl; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
  done
  if [ "${#missing[@]}" -eq 0 ]; then
    return 0
  fi
  log "Installing missing OS dependencies (${missing[*]})"
  if command -v apt-get >/dev/null 2>&1; then
    as_root env DEBIAN_FRONTEND=noninteractive apt-get update -qq
    as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      build-essential curl git pkg-config ca-certificates python3 openssl
  elif command -v dnf >/dev/null 2>&1; then
    as_root dnf install -y gcc gcc-c++ make curl git pkgconf-pkg-config ca-certificates python3 openssl
  elif command -v yum >/dev/null 2>&1; then
    as_root yum install -y gcc gcc-c++ make curl git pkgconfig ca-certificates python3 openssl
  elif command -v apk >/dev/null 2>&1; then
    as_root apk add --no-cache build-base curl git pkgconfig ca-certificates python3 openssl bash
  elif command -v pacman >/dev/null 2>&1; then
    as_root pacman -Sy --noconfirm --needed base-devel curl git pkgconf ca-certificates python openssl
  else
    die "missing dependencies (${missing[*]}) and no supported package manager (apt-get, dnf, yum, apk, pacman) found"
  fi
}

# Use sudo only when the target directory is not writable by this user.
install_dir() { # mode dir
  local mode=$1 dir=$2
  if mkdir -p "$dir" 2>/dev/null && [ -w "$dir" ]; then
    chmod "$mode" "$dir"
  else
    as_root mkdir -p "$dir"
    as_root chmod "$mode" "$dir"
    as_root chown "$(id -u):$(id -g)" "$dir"
  fi
}

install_file() { # mode src dst
  local dstdir
  dstdir=$(dirname "$3")
  if [ -w "$dstdir" ]; then
    install -m "$1" "$2" "$3"
  else
    as_root install -m "$1" "$2" "$3"
  fi
}

CLONE_DIR=""
cleanup() {
  if [ -n "$CLONE_DIR" ] && [ -d "$CLONE_DIR" ]; then rm -rf "$CLONE_DIR"; fi
}
trap cleanup EXIT

# 0. System build and runtime dependencies (for bare VPS / KVM installs).
install_os_deps

# 1. Locate the source tree.
if [ -z "$REPO_DIR" ]; then
  src="${BASH_SOURCE[0]:-}"
  if [ -n "$src" ] && [ -f "$src" ]; then
    here=$(CDPATH= cd -- "$(dirname -- "$src")" && pwd -P)
    if [ -f "$here/components/mini-horizon/Cargo.toml" ]; then REPO_DIR=$here; fi
  fi
fi
if [ -z "$REPO_DIR" ] && [ -f "./components/mini-horizon/Cargo.toml" ]; then
  REPO_DIR=$(pwd -P)
fi
if [ -z "$REPO_DIR" ]; then
  command -v git >/dev/null 2>&1 || die "git is required to clone $REPO_URL"
  CLONE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/zero-horizon-src.XXXXXX")
  log "No checkout found; cloning $REPO_URL (branch $BRANCH)"
  git clone --quiet --depth 1 --branch "$BRANCH" "$REPO_URL" "$CLONE_DIR/repo"
  REPO_DIR="$CLONE_DIR/repo"
fi
[ -f "$REPO_DIR/components/mini-horizon/Cargo.toml" ] || die "$REPO_DIR is not a zero-horizon checkout"
[ -f "$REPO_DIR/scripts/zero-horizon" ] || die "$REPO_DIR/scripts/zero-horizon is missing"
[ -f "$REPO_DIR/scripts/zero-horizon-panel" ] || die "$REPO_DIR/scripts/zero-horizon-panel is missing (required for pre-start recovery)"
log "Using source: $REPO_DIR"

# 2. Rust toolchain.
# Resolve CARGO_HOME and RUSTUP_HOME independently. A root process can inherit
# missing /root defaults while the installed rustup proxies/toolchains are in
# a service-account home. A nonexistent exported path must not mask that install.
cargo_home_has_rustup() {
  # A distro cargo binary alone is not a rustup home. Require the rustup
  # proxy in the same bin directory so the pinned toolchains stay coherent.
  [ -x "$1/bin/rustup" ]
}
rustup_home_has_state() {
  [ -d "$1/toolchains" ] || [ -f "$1/settings.toml" ]
}
detected_cargo_home=""
if [ -n "${CARGO_HOME:-}" ] && cargo_home_has_rustup "$CARGO_HOME"; then
  detected_cargo_home=$CARGO_HOME
else
  for candidate in "$HOME/.cargo"; do
    if cargo_home_has_rustup "$candidate"; then
      detected_cargo_home=$candidate
      break
    fi
  done
  if [ -z "$detected_cargo_home" ]; then
    for proxy in "$(command -v cargo 2>/dev/null || true)" "$(command -v rustup 2>/dev/null || true)"; do
      case "$proxy" in
        */bin/cargo) candidate=${proxy%/bin/cargo} ;;
        */bin/rustup) candidate=${proxy%/bin/rustup} ;;
        *) continue ;;
      esac
      if cargo_home_has_rustup "$candidate"; then
        detected_cargo_home=$candidate
        break
      fi
    done
  fi
  # Prefer a Rustup proxy discovered on PATH, including a nonstandard home.
  # The service-account installation is a fallback when root PATH is sparse.
  if [ -z "$detected_cargo_home" ] && cargo_home_has_rustup /opt/sentinelx-cloud-core/.cargo; then
    detected_cargo_home=/opt/sentinelx-cloud-core/.cargo
  fi
  CARGO_HOME=${detected_cargo_home:-"$HOME/.cargo"}
fi

if [ -n "${RUSTUP_HOME:-}" ] && rustup_home_has_state "$RUSTUP_HOME"; then
  : # Preserve a valid explicitly configured Rustup home.
else
  detected_rustup_home=""
  for candidate in "$(dirname "$CARGO_HOME")/.rustup" "$HOME/.rustup" /opt/sentinelx-cloud-core/.rustup; do
    if rustup_home_has_state "$candidate"; then
      detected_rustup_home=$candidate
      break
    fi
  done
  if [ -n "$detected_rustup_home" ]; then
    RUSTUP_HOME=$detected_rustup_home
  elif [ -n "${RUSTUP_HOME:-}" ]; then
    : # Keep an explicit empty target when no pre-existing toolchain exists.
  else
    RUSTUP_HOME="$(dirname "$CARGO_HOME")/.rustup"
  fi
fi
export CARGO_HOME RUSTUP_HOME
for d in "$CARGO_HOME/bin" "$HOME/.cargo/bin"; do
  if [ -d "$d" ]; then
    case ":$PATH:" in *":$d:"*) ;; *) PATH="$d:$PATH" ;; esac
  fi
done
export PATH
if ! command -v cargo >/dev/null 2>&1 || ! command -v rustup >/dev/null 2>&1; then
  log "Installing Rustup into CARGO_HOME=$CARGO_HOME RUSTUP_HOME=$RUSTUP_HOME"
  command -v curl >/dev/null 2>&1 || die "curl is required to install Rust"
  mkdir -p "$CARGO_HOME" "$RUSTUP_HOME"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --profile minimal --default-toolchain 1.85.0 --no-modify-path
  PATH="$CARGO_HOME/bin:$PATH"
  export PATH
fi
command -v cargo >/dev/null 2>&1 || die "cargo is still not available after rustup setup"
command -v rustup >/dev/null 2>&1 || die "rustup is still not available after rustup setup"
rustup toolchain install 1.85.0 --profile minimal >/dev/null
rustup toolchain install 1.89.0 --profile minimal >/dev/null
if command -v rustup >/dev/null 2>&1; then
  rustup run 1.85.0 cargo --version
  rustup run 1.89.0 cargo --version
else
  cargo --version
fi
# 3. Build.
MH="$REPO_DIR/components/mini-horizon"
T4="$REPO_DIR/apps/arcum-terminal-v4"
log "Building release binaries"
MH_CARGO=(cargo)
T4_CARGO=(cargo)
if command -v rustup >/dev/null 2>&1; then
  MH_CARGO=(rustup run 1.85.0 cargo)
  T4_CARGO=(rustup run 1.89.0 cargo)
fi
if [ -f "$MH/Cargo.lock" ]; then
  "${MH_CARGO[@]}" build --release --locked --manifest-path "$MH/Cargo.toml" --bins
else
  "${MH_CARGO[@]}" build --release --manifest-path "$MH/Cargo.toml" --bins
fi
TARGET_DIR="${CARGO_TARGET_DIR:-$MH/target}"
for b in mini-horizon-runtime zh-module-worker mini-horizon-host mini-horizon-app-install mini-horizon-mcp mini-horizon-local-pair; do
  [ -x "$TARGET_DIR/release/$b" ] || die "build did not produce $b"
done
[ -f "$T4/Cargo.toml" ] || die "real Arcum Terminal V4 source is missing at $T4"
log "Building real Arcum Terminal V4"
if [ -f "$T4/Cargo.lock" ]; then
  "${T4_CARGO[@]}" build --release --locked --manifest-path "$T4/Cargo.toml" --bins
else
  "${T4_CARGO[@]}" build --release --manifest-path "$T4/Cargo.toml" --bins
fi
T4_TARGET="${CARGO_TARGET_DIR:-$T4/target}"
for b in arcum-zh-host zh-t4-worker arcum-operations arcum-admin arcum-schema; do
  [ -x "$T4_TARGET/release/$b" ] || die "Terminal V4 build did not produce $b"
done

# 4. Install binaries and CLI.
install_dir 0755 "$PREFIX/bin"
for b in mini-horizon-runtime zh-module-worker mini-horizon-host mini-horizon-app-install mini-horizon-mcp mini-horizon-local-pair; do
  install_file 0755 "$TARGET_DIR/release/$b" "$PREFIX/bin/$b"
done
for b in arcum-zh-host zh-t4-worker arcum-operations arcum-admin arcum-schema; do
  install_file 0755 "$T4_TARGET/release/$b" "$PREFIX/bin/$b"
done
install_file 0755 "$REPO_DIR/scripts/zero-horizon-tls-proxy" "$PREFIX/bin/zero-horizon-tls-proxy"
install_file 0755 "$REPO_DIR/scripts/zero-horizon-terminal-v4" "$PREFIX/bin/zero-horizon-terminal-v4"

# 5. State directories and persistent seed.
install_dir 0700 "$DATA_DIR"
install_dir 0700 "$DATA_DIR/apps"
install_dir 0755 "$RUN_DIR"
SEED="$DATA_DIR/runtime.seed"
if [ ! -s "$SEED" ]; then
  tmp_seed=$(mktemp)
  head -c 32 /dev/urandom >"$tmp_seed"
  install_file 0600 "$tmp_seed" "$SEED"
  rm -f "$tmp_seed"
  log "Generated persistent runtime seed $SEED"
else
  chmod 0600 "$SEED" 2>/dev/null || as_root chmod 0600 "$SEED"
fi

# 6. Configuration used by the CLI and the service.
CONFIG="$CONFIG_DIR/zero-horizon.conf"
install_dir 0755 "$CONFIG_DIR"
tmp_conf=$(mktemp)
cat >"$tmp_conf" <<EOF
# Written by Zero Horizon install.sh
ZH_PREFIX=$PREFIX
ZH_DATA_DIR=$DATA_DIR
ZH_RUN_DIR=$RUN_DIR
ZH_MODE=$MODE
ZH_CP167_SOCKET=$CP167_SOCKET
ZH_MCP_ENABLED=$MCP_ENABLED
ZH_PANEL_PORT=$PANEL_PORT
EOF
install_file 0644 "$tmp_conf" "$CONFIG"
rm -f "$tmp_conf"

tmp_cli=$(mktemp)
sed -e "s|@@CONFIG@@|$CONFIG|g" -e "s|@@PREFIX@@|$PREFIX|g" -e "s|@@DATA_DIR@@|$DATA_DIR|g" \
    -e "s|@@RUN_DIR@@|$RUN_DIR|g" -e "s|@@MODE@@|$MODE|g" -e "s|@@CP167_SOCKET@@|$CP167_SOCKET|g" -e "s|@@MCP_ENABLED@@|$MCP_ENABLED|g" \
    "$REPO_DIR/scripts/zero-horizon" >"$tmp_cli"
install_file 0755 "$tmp_cli" "$PREFIX/bin/zero-horizon"
rm -f "$tmp_cli"
# Installed as a local recovery utility even with the HTTPS UI disabled. The
# runtime's ExecStartPre invokes only --recover-only; it never opens a listener.
install_file 0755 "$REPO_DIR/scripts/zero-horizon-panel" "$PREFIX/bin/zero-horizon-panel"

# 4b. App template engine assets (used by the web panel's 1-click "Create from template").
MH_SRC="$REPO_DIR/components/mini-horizon"
if [ -d "$MH_SRC/templates/client-app" ] && [ -f "$MH_SRC/tools/create_client_app.py" ]; then
  SHARE="$PREFIX/share/zero-horizon"
  install_dir 0755 "$SHARE"
  install_dir 0755 "$SHARE/templates"
  install_dir 0755 "$SHARE/tools"
  if [ -d "$SHARE/templates/client-app" ]; then
    rm -rf "$SHARE/templates/client-app" 2>/dev/null || as_root rm -rf "$SHARE/templates/client-app"
  fi
  if [ -w "$SHARE/templates" ]; then
    cp -R "$MH_SRC/templates/client-app" "$SHARE/templates/client-app"
  else
    as_root cp -R "$MH_SRC/templates/client-app" "$SHARE/templates/client-app"
  fi
  chmod -R a+rX "$SHARE/templates/client-app" 2>/dev/null || as_root chmod -R a+rX "$SHARE/templates/client-app"
  install_file 0644 "$MH_SRC/tools/create_client_app.py" "$SHARE/tools/create_client_app.py"
  log "Installed app template engine into $SHARE"
  if [ -d "$MH_SRC/apps" ]; then
    install_dir 0755 "$SHARE/apps"
    for app_src in "$MH_SRC/apps"/*; do
      [ -d "$app_src" ] || continue
      app_name=$(basename "$app_src")
      if [ -d "$SHARE/apps/$app_name" ]; then
        rm -rf "$SHARE/apps/$app_name" 2>/dev/null || as_root rm -rf "$SHARE/apps/$app_name"
      fi
      if [ -w "$SHARE/apps" ]; then
        cp -R "$app_src" "$SHARE/apps/$app_name"
      else
        as_root cp -R "$app_src" "$SHARE/apps/$app_name"
      fi
      chmod -R a+rX "$SHARE/apps/$app_name" 2>/dev/null || as_root chmod -R a+rX "$SHARE/apps/$app_name"
      log "Installed built-in Zero Horizon app '$app_name' into $SHARE/apps/$app_name"
    done
  fi
else
  log "WARNING: app template assets not found under $MH_SRC; panel template builder will be unavailable"
fi
log "Installed binaries and CLI into $PREFIX/bin"

# 6b. Web panel: admin token and self-signed TLS certificate (kept if present).
PANEL_TOKEN="$DATA_DIR/panel-admin.token"
PANEL_CERT="$DATA_DIR/panel-cert.pem"
PANEL_KEY="$DATA_DIR/panel-key.pem"
detect_host_ip() {
  local ip=""
  ip=$(hostname -I 2>/dev/null | awk '{print $1}') || ip=""
  if [ -z "$ip" ]; then
    ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") print $(i+1)}') || ip=""
  fi
  # Prefer the public address when the host is behind NAT (short timeout, optional).
  local pub=""
  if command -v curl >/dev/null 2>&1; then
    pub=$(curl -4 -fsS -m 3 https://api.ipify.org 2>/dev/null) || pub=""
  fi
  case "$pub" in
    [0-9]*.[0-9]*.[0-9]*.[0-9]*) ip=$pub ;;
  esac
  printf '%s' "$ip"
}
HOST_IP=$(detect_host_ip)
if [ "$WITH_PANEL" -eq 1 ]; then
  if [ ! -s "$PANEL_TOKEN" ]; then
    tmp_tok=$(mktemp)
    ( umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$tmp_tok"; printf '\n' >>"$tmp_tok" )
    install_file 0600 "$tmp_tok" "$PANEL_TOKEN"
    rm -f "$tmp_tok"
    log "Generated web panel admin token file $PANEL_TOKEN"
  else
    chmod 0600 "$PANEL_TOKEN" 2>/dev/null || as_root chmod 0600 "$PANEL_TOKEN"
  fi
  if [ ! -s "$PANEL_CERT" ] || [ ! -s "$PANEL_KEY" ]; then
    command -v openssl >/dev/null 2>&1 || die "openssl is required for the web panel TLS certificate"
    san="DNS:localhost,IP:127.0.0.1"
    case "$HOST_IP" in
      [0-9]*.[0-9]*.[0-9]*.[0-9]*) [ "$HOST_IP" = 127.0.0.1 ] || san="$san,IP:$HOST_IP" ;;
    esac
    tmp_cert=$(mktemp); tmp_key=$(mktemp)
    openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
      -subj "/CN=zero-horizon-panel" -addext "subjectAltName=$san" \
      -keyout "$tmp_key" -out "$tmp_cert" >/dev/null 2>&1 || die "failed to generate panel TLS certificate"
    install_file 0644 "$tmp_cert" "$PANEL_CERT"
    install_file 0600 "$tmp_key" "$PANEL_KEY"
    rm -f "$tmp_cert" "$tmp_key"
    log "Generated self-signed web panel TLS certificate $PANEL_CERT"
  fi
fi

# A Type=simple service restart is not runtime readiness. Correlate the
# post-bind status to the current managed process and exact install paths.
# Presence of a stale socket/status alone must never permit enrollment.
runtime_is_ready() {
  [ -s "$RUN_DIR/status.json" ] && [ -S "$RUN_DIR/mini-horizon.sock" ] || return 1
  systemctl is-active --quiet zero-horizon.service || return 1
  local pid
  pid=$(systemctl show --property=MainPID --value zero-horizon.service) || return 1
  case "$pid" in ''|0|*[!0-9]*) return 1 ;; esac
  python3 - "$RUN_DIR/status.json" "$pid" "$MODE" "$RUN_DIR/mini-horizon.sock" "$DATA_DIR" "$CP167_SOCKET" <<'PY_STATUS'
import json
import sys
try:
    with open(sys.argv[1], encoding="utf-8") as src:
        status = json.load(src)
    pid, requested, socket, data, cp167 = sys.argv[2:]
    expected = {
        "pid": int(pid),
        "requested_mode": requested,
        "socket": socket,
        "data_dir": data,
        "cp167_socket": cp167,
        "fully_zero_activated": False,
        "live_zero_os_kernel_qualified": False,
    }
    if not isinstance(status, dict) or any(
        type(status.get(key)) is not type(value) or status.get(key) != value
        for key, value in expected.items()
    ):
        sys.exit(1)
    host = (status.get("mode") == "host-os"
            and status.get("activation_state") == "host_managed_not_fully_activated"
            and (status.get("zero_os_detected") is False
                 or (requested == "host-os" and status.get("zero_os_detected") is True)))
    zero = (status.get("mode") == "zero-os"
            and status.get("activation_state") == "zero_native_owner_proxy_verified"
            and status.get("zero_os_detected") is True)
    sys.exit(0 if ((requested in ("auto", "host-os") and host)
                   or (requested in ("auto", "zero-os") and zero)) else 1)
except (OSError, ValueError, TypeError):
    sys.exit(1)
PY_STATUS
}

require_managed_runtime_ready() {
  for _ in $(seq 1 40); do
    runtime_is_ready && return 0
    sleep 0.5
  done
  if [ "$MODE" = zero-os ]; then
    printf '%s\n' "install.sh: --mode zero-os failed closed; no ready Zero-native runtime. Check journalctl -u zero-horizon.service. No Host OS fallback." >&2
    exit 3
  fi
  die "managed Zero Horizon runtime did not become ready; Terminal startup not completed. Check journalctl -u zero-horizon.service."
}

# 7. systemd service or foreground hint.
RUN_USER="$(id -un)"
RUN_GROUP="$(id -gn)"
if [ "$USE_SYSTEMD" -eq 1 ]; then
  command -v systemctl >/dev/null 2>&1 || die "systemctl not found; re-run with --no-systemd"
  if [ "$(id -u)" -eq 0 ]; then
    if ! id zero-horizon >/dev/null 2>&1; then
      useradd --system --home "$DATA_DIR" --shell /usr/sbin/nologin zero-horizon || true
    fi
    RUN_USER=zero-horizon
    RUN_GROUP=zero-horizon
    as_root chown -R zero-horizon:zero-horizon "$DATA_DIR" || true
  fi
  tmp_unit=$(mktemp)
  cat >"$tmp_unit" <<EOF
[Unit]
Description=Zero Horizon runtime (authenticated Zero Core owner proxy required for Zero-native mode; Host OS mode is not fully Zero-activated)
After=network.target

[Service]
Type=simple
User=$RUN_USER
Group=$RUN_GROUP
RuntimeDirectory=zero-horizon
RuntimeDirectoryMode=0755
Environment=ZERO_HORIZON_CONFIG=$CONFIG
ExecStartPre=$PREFIX/bin/zero-horizon-panel --recover-only --config $CONFIG
ExecStart=$PREFIX/bin/mini-horizon-runtime --mode $MODE --cp167-socket $CP167_SOCKET --data-dir $DATA_DIR --socket $RUN_DIR/mini-horizon.sock --status-file $RUN_DIR/status.json --seed-file $DATA_DIR/runtime.seed --worker $PREFIX/bin/zh-module-worker
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  install_dir 0755 "$SERVICE_DIR"
  install_file 0644 "$tmp_unit" "$SERVICE_DIR/zero-horizon.service"
  rm -f "$tmp_unit"
  rm -f "$RUN_DIR/status.json"
  as_root systemctl daemon-reload
  as_root systemctl enable zero-horizon.service >/dev/null 2>&1 || as_root systemctl enable zero-horizon.service
  as_root systemctl restart zero-horizon.service
  require_managed_runtime_ready
  if [ "$WITH_PANEL" -eq 1 ]; then
    tmp_panel=$(mktemp)
    cat >"$tmp_panel" <<EOF
[Unit]
Description=Zero Horizon web panel (HTTPS on port $PANEL_PORT)
After=network.target zero-horizon.service

[Service]
Type=simple
User=$RUN_USER
Group=$RUN_GROUP
Environment=ZERO_HORIZON_CONFIG=$CONFIG
Environment=ZH_PANEL_PORT=$PANEL_PORT
ExecStart=$PREFIX/bin/zero-horizon-panel --bind 0.0.0.0 --port $PANEL_PORT --config $CONFIG --cert $PANEL_CERT --key $PANEL_KEY --token-file $PANEL_TOKEN
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
    install_file 0644 "$tmp_panel" "$SERVICE_DIR/zero-horizon-panel.service"
    rm -f "$tmp_panel"
    as_root systemctl daemon-reload
    as_root systemctl enable zero-horizon-panel.service >/dev/null 2>&1 || as_root systemctl enable zero-horizon-panel.service
    as_root systemctl restart zero-horizon-panel.service
  fi
  install_dir 0700 "$DATA_DIR/workspaces"
  install_dir 0700 "$DATA_DIR/workspaces/default"
  install_dir 0700 "$DATA_DIR/terminal-v4"
  if [ "$(id -u)" -eq 0 ]; then
    as_root chown -R "$RUN_USER:$RUN_GROUP" "$DATA_DIR" || true
  fi
  [ -d "$PREFIX/share/zero-horizon/apps/terminal-v4" ] || die "built-in Terminal V4 app catalogue missing"
  runtime_is_ready || die "managed Zero Horizon runtime lost readiness before Terminal enrollment"
  log "Enrolling built-in Terminal V4 app client into Zero Horizon..."
  # The app seed must be readable by the service on the very first start.
  enroll_as=()
  if [ "$(id -u)" -eq 0 ]; then
    enroll_as=(runuser -u "$RUN_USER" --)
  fi
  if "${enroll_as[@]}" env ZERO_HORIZON_CONFIG="$CONFIG" "$PREFIX/bin/zero-horizon" app install "$PREFIX/share/zero-horizon/apps/terminal-v4" --ensure-enrolled >/dev/null 2>&1; then
    log "Verified enrollment of Terminal V4 (arcum.terminal.v4) into Zero Horizon"
  else
    die "Terminal V4 enrollment or identity verification failed. Inspect runtime state before retrying."
  fi
  runtime_is_ready || die "managed Zero Horizon runtime lost readiness before Terminal startup"
  tmp_t4=$(mktemp)
  cat >"$tmp_t4" <<EOF
[Unit]
Description=Real Arcum Terminal V4 (User 39444 / Admin 39445; Host OS mode is host_managed_not_fully_activated)
After=network.target zero-horizon.service zero-horizon-panel.service

[Service]
Type=simple
User=$RUN_USER
Group=$RUN_GROUP
Environment=ZERO_HORIZON_CONFIG=$CONFIG
Environment=ZH_PREFIX=$PREFIX
Environment=ZH_DATA_DIR=$DATA_DIR
Environment=ZH_RUN_DIR=$RUN_DIR
Environment=ZH_T4_HOST=${HOST_IP:-127.0.0.1}
Environment=ZH_PANEL_CERT=$PANEL_CERT
Environment=ZH_PANEL_KEY=$PANEL_KEY
ExecStart=$PREFIX/bin/zero-horizon-terminal-v4
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  install_file 0644 "$tmp_t4" "$SERVICE_DIR/zero-horizon-terminal-v4.service"
  rm -f "$tmp_t4"
  as_root systemctl daemon-reload
  as_root systemctl enable zero-horizon-terminal-v4.service >/dev/null 2>&1 || as_root systemctl enable zero-horizon-terminal-v4.service
  as_root systemctl restart zero-horizon-terminal-v4.service
  runtime_is_ready || die "managed Zero Horizon runtime lost readiness during Terminal startup"
else
  log "Skipping systemd (--no-systemd)."
  if ! { [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1 \
         && systemctl cat zero-horizon.service >/dev/null 2>&1; }; then
    log "Start it with: $PREFIX/bin/zero-horizon start"
  fi
fi

echo
if [ "$USE_SYSTEMD" -eq 0 ]; then
  echo "Zero Horizon staged (--no-systemd)."
fi
  echo "  binaries:  $PREFIX/bin/{mini-horizon-runtime,zh-module-worker,mini-horizon-host,mini-horizon-app-install,mini-horizon-mcp,mini-horizon-local-pair,arcum-zh-host,zh-t4-worker,zero-horizon}"
echo "  data dir:  $DATA_DIR"
echo "  run dir:   $RUN_DIR"
echo "  mode:      $MODE"
if [ "$WITH_PANEL" -eq 1 ]; then
  echo "  web panel:         https://${HOST_IP:-<server-ip>}:$PANEL_PORT/"
  echo "  terminal v4 user:  https://${HOST_IP:-<server-ip>}:39444/"
  echo "  terminal v4 admin: https://${HOST_IP:-<server-ip>}:39445/"
  echo "  terminal v4 tokens: $DATA_DIR/terminal-v4/user.token and admin.token"
  echo "  panel admin token file: $PANEL_TOKEN"
fi
if [ "$USE_SYSTEMD" -eq 1 ]; then
  runtime_is_ready || die "managed Zero Horizon runtime lost readiness before status reporting"
  ZERO_HORIZON_CONFIG="$CONFIG" "$PREFIX/bin/zero-horizon" status
  echo "Zero Horizon installed."
elif [ -s "$RUN_DIR/status.json" ]; then
  ZERO_HORIZON_CONFIG="$CONFIG" "$PREFIX/bin/zero-horizon" status || true
else
  echo "  activation: pending (runtime not started yet). Check with: $PREFIX/bin/zero-horizon status"
fi

