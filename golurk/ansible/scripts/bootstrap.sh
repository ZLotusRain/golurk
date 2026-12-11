#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_NAME="$(basename "$0")"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$SCRIPT_DIR"
SYNC_ROOT="${SYNC_ROOT:-$PROJECT_ROOT}"

TARGET=""
JUMP=""
TARGET_PORT="22"
JUMP_PORT="22"
SSH_KEY=""
SSH_USER_OPTIONS=()

APP_DIR="/opt/golurk/apps"
VENV_DIR="/opt/golurk/venv"
LOG_DIR="/opt/golurk/logs"
DATA_DIR="/opt/golurk/data"
TMP_DIR="/opt/golurk/tmp"
PYTHON_VERSION="3.13"
UV_LINK_PATH="/usr/local/bin/uv"
SERVER_TIMEZONE="UTC"
NODE_VERSION="22"
NPM_REGISTRY_URL="https://registry.npmjs.org"
NODE_DIST_MIRROR_URL="https://nodejs.org/dist"
INSTALL_NODE="1"
INSTALL_REQUIREMENTS="0"
REQUIREMENTS_FILE="$PROJECT_ROOT/requirements.txt"
PIP_INDEX_URL="https://pypi.org/simple"
PIP_TRUSTED_HOST=""
UV_GLOBAL_CONFIG_PATH="/etc/uv/uv.toml"
PIP_GLOBAL_CONFIG_PATH="/etc/pip.conf"
BOOTSTRAP_PROXY_URL="${BOOTSTRAP_PROXY_URL:-}"
BOOTSTRAP_MARKER_PATH="${BOOTSTRAP_MARKER_PATH:-/opt/golurk/.golurk_bootstrap_done}"
FORCE_BOOTSTRAP="0"
SYNC_PROJECT="0"
REMOTE_REQUIREMENTS=""
ALLOW_SUDO_PROMPT="0"
EXTRA_DIRS=()
EXTRA_DIRS_PAYLOAD=""

usage() {
  cat <<EOF
Usage:
  Run directly on the target server:
    $SCRIPT_NAME [options]

  Run from your machine through a bastion server:
    $SCRIPT_NAME --target user@target-host --jump user@bastion-host [options]

Options:
  --target HOST              Target server, for example app@10.0.2.31
  --jump HOST                Bastion server, for example ops@1.2.3.4
  --ssh-key PATH             SSH private key
  --target-port PORT         Target SSH port, default: 22
  --jump-port PORT           Bastion SSH port, default: 22
  --app-dir PATH             App directory, default: $APP_DIR
  --venv-dir PATH            Python virtualenv directory, default: $VENV_DIR
  --log-dir PATH             Log directory, default: $LOG_DIR
  --data-dir PATH            Data directory, default: $DATA_DIR
  --tmp-dir PATH             Temp directory, default: $TMP_DIR
  --extra-dir PATH           Extra directory to create. Can be used multiple times
  --python-version VERSION   Python version installed by uv, default: $PYTHON_VERSION
  --uv-link-path PATH        Optional uv symlink path, default: $UV_LINK_PATH
  --timezone TIMEZONE        Server timezone, default: $SERVER_TIMEZONE
  --requirements PATH        Local requirements file, default: $REQUIREMENTS_FILE
  --install-requirements     Upload and install Python requirements
  --node-version VERSION     Node version installed by nvm, default: $NODE_VERSION
  --npm-registry URL         npm registry mirror, default: $NPM_REGISTRY_URL
  --node-dist-mirror URL      Node.js dist mirror used by nvm, default: $NODE_DIST_MIRROR_URL
  --no-node                  Skip Node/nvm setup
  --uv-index-url URL         uv/Python package index mirror, default: $PIP_INDEX_URL
  --pip-index-url URL        Alias of --uv-index-url
  --pip-trusted-host HOST    Optional insecure package index host for uv
  --proxy-url URL            Proxy used during bootstrap, for example http://127.0.0.1:17890
  --bootstrap-marker PATH    Marker file used to skip repeated bootstrap, default: $BOOTSTRAP_MARKER_PATH
  --force-bootstrap          Run bootstrap even if marker exists
  --sync-project             Retired: use deployment_flow_cli.py with a reviewed release
  --sync-root PATH           Legacy option; project synchronization is retired
  -o SSH_OPTION              Extra ssh option, for example: -o StrictHostKeyChecking=no
  -h, --help                 Show this help

Examples:
  bash $SCRIPT_NAME

  bash $SCRIPT_NAME \\
    --target app@10.0.2.31 \\
    --jump ops@bastion.example.com \\
    --ssh-key ~/.ssh/id_rsa \\
    --no-node
EOF
}

log() {
  printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

shell_quote() {
  printf "'"
  printf '%s' "$1" | sed "s/'/'\\\\''/g"
  printf "'"
}

has_colon_port() {
  local value="$1"
  [[ "$value" =~ :[0-9]+$ ]]
}

run_bootstrap() {
  set -Eeuo pipefail

  log() {
    printf '[bootstrap %s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
  }

  run_sudo() {
    if [[ "$(id -u)" == "0" ]]; then
      "$@"
    elif command -v sudo >/dev/null 2>&1; then
      if [[ -n "${BOOTSTRAP_SUDO_PASSWORD:-}" ]]; then
        printf '%s\n' "$BOOTSTRAP_SUDO_PASSWORD" | sudo -S -p '' "$@"
      elif [[ "${ALLOW_SUDO_PROMPT:-0}" == "1" ]]; then
        sudo "$@"
      else
        sudo -n "$@"
      fi
    else
      return 1
    fi
  }

  apply_proxy_env() {
    local proxy="${BOOTSTRAP_PROXY_URL:-}"

    [[ -n "$proxy" ]] || return 0

    export http_proxy="${http_proxy:-$proxy}"
    export https_proxy="${https_proxy:-$proxy}"
    export HTTP_PROXY="${HTTP_PROXY:-$http_proxy}"
    export HTTPS_PROXY="${HTTPS_PROXY:-$https_proxy}"

    if [[ "$proxy" == socks* ]]; then
      export all_proxy="${all_proxy:-$proxy}"
      export ALL_PROXY="${ALL_PROXY:-$all_proxy}"
    fi

    log "Using bootstrap proxy: $proxy"
  }

  clear_proxy_env() {
    unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY
  }

  run_without_proxy() (
    clear_proxy_env
    "$@"
  )

  run_sudo_with_env() {
    local env_args=()
    local name

    for name in \
      http_proxy https_proxy HTTP_PROXY HTTPS_PROXY all_proxy ALL_PROXY \
      no_proxy NO_PROXY UV_DEFAULT_INDEX UV_INDEX_URL PIP_INDEX_URL NPM_CONFIG_REGISTRY NVM_NODEJS_ORG_MIRROR; do
      if [[ -n "${!name:-}" ]]; then
        env_args+=("$name=${!name}")
      fi
    done

    run_sudo env "${env_args[@]}" "$@"
  }

  should_skip_bootstrap() {
    [[ "$FORCE_BOOTSTRAP" != "1" && -f "$BOOTSTRAP_MARKER_PATH" ]]
  }

  write_bootstrap_marker() {
    local marker_dir
    marker_dir="$(dirname "$BOOTSTRAP_MARKER_PATH")"
    mkdir -p "$marker_dir"
    {
      printf 'bootstrapped_at=%s\n' "$(date -Is 2>/dev/null || date)"
      printf 'user=%s\n' "$(id -un)"
      printf 'uid=%s\n' "$(id -u)"
      printf 'host=%s\n' "$(hostname 2>/dev/null || true)"
      printf 'python_version=%s\n' "$PYTHON_VERSION"
      printf 'node_version=%s\n' "$NODE_VERSION"
      printf 'venv_dir=%s\n' "$VENV_DIR"
      printf 'app_dir=%s\n' "$APP_DIR"
    } > "$BOOTSTRAP_MARKER_PATH"
    chmod 600 "$BOOTSTRAP_MARKER_PATH"
    log "Wrote bootstrap marker: $BOOTSTRAP_MARKER_PATH"
  }

  try_install_system_packages() {
    if command -v apt-get >/dev/null 2>&1; then
      log "Trying to install base packages via apt-get"
      run_sudo_with_env apt-get update
      run_sudo_with_env DEBIAN_FRONTEND=noninteractive apt-get install -y curl ca-certificates unzip tzdata build-essential pkg-config libmagic1
    elif command -v dnf >/dev/null 2>&1; then
      log "Trying to install base packages via dnf"
      run_sudo_with_env dnf install -y curl ca-certificates unzip tzdata gcc gcc-c++ make file-libs
    elif command -v yum >/dev/null 2>&1; then
      log "Trying to install base packages via yum"
      run_sudo_with_env yum install -y curl ca-certificates unzip tzdata gcc gcc-c++ make file-libs
    else
      return 1
    fi
  }

  current_timezone() {
    local current=""

    if command -v timedatectl >/dev/null 2>&1; then
      current="$(timedatectl show -p Timezone --value 2>/dev/null || true)"
    fi

    if [[ -z "$current" && -f /etc/timezone ]]; then
      current="$(tr -d '[:space:]' < /etc/timezone 2>/dev/null || true)"
    fi

    if [[ -z "$current" && -e /etc/localtime ]]; then
      local localtime_link
      localtime_link="$(readlink /etc/localtime 2>/dev/null || true)"
      if [[ "$localtime_link" == /usr/share/zoneinfo/* ]]; then
        current="${localtime_link#/usr/share/zoneinfo/}"
      fi
    fi

    printf '%s\n' "$current"
  }

  ensure_timezone() {
    local timezone="$SERVER_TIMEZONE"
    local current

    [[ -n "$timezone" ]] || return 0

    current="$(current_timezone)"
    if [[ "$current" == "$timezone" ]]; then
      log "Server timezone already set to $timezone"
      return 0
    fi

    log "Ensuring server timezone: $timezone"

    if command -v timedatectl >/dev/null 2>&1; then
      if run_sudo timedatectl set-timezone "$timezone"; then
        log "Timezone set by timedatectl: $timezone"
        return 0
      fi
      log "timedatectl failed; trying /etc/localtime fallback"
    fi

    if [[ ! -f "/usr/share/zoneinfo/$timezone" ]]; then
      log "Zoneinfo file not found: /usr/share/zoneinfo/$timezone"
      return 1
    fi

    run_sudo ln -sfn "/usr/share/zoneinfo/$timezone" /etc/localtime
    if printf '%s\n' "$timezone" | run_sudo tee /etc/timezone >/dev/null; then
      :
    else
      log "Unable to update /etc/timezone; /etc/localtime has been updated"
    fi

    log "Timezone fallback applied: $(date '+%Z %z')"
  }

  find_uv() {
    local candidate
    for candidate in \
      "$UV_LINK_PATH" \
      "$HOME/.local/bin/uv" \
      "$HOME/.cargo/bin/uv" \
      "/usr/local/bin/uv"; do
      if [[ -x "$candidate" ]]; then
        printf '%s\n' "$candidate"
        return 0
      fi
    done

    if command -v uv >/dev/null 2>&1; then
      command -v uv
      return 0
    fi

    return 1
  }

  install_uv() {
    if find_uv >/dev/null 2>&1; then
      log "uv already exists: $(find_uv)"
      return 0
    fi

    log "uv not found; installing uv"
    if ! command -v curl >/dev/null 2>&1; then
      try_install_system_packages
      if ! command -v curl >/dev/null 2>&1; then
        log "curl not found; unable to install uv automatically"
        return 1
      fi
    fi

    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
  }

  link_uv() {
    local uv_bin
    uv_bin="$(find_uv)" || return 1

    if [[ -z "$UV_LINK_PATH" || "$uv_bin" == "$UV_LINK_PATH" ]]; then
      return 0
    fi

    log "Linking uv to $UV_LINK_PATH"
    if [[ "$(id -u)" == "0" ]]; then
      mkdir -p "$(dirname "$UV_LINK_PATH")"
      ln -sf "$uv_bin" "$UV_LINK_PATH"
    elif command -v sudo >/dev/null 2>&1; then
      if run_sudo mkdir -p "$(dirname "$UV_LINK_PATH")" && run_sudo ln -sf "$uv_bin" "$UV_LINK_PATH"; then
        return 0
      fi
      log "Unable to link uv to $UV_LINK_PATH; using $uv_bin directly"
    else
      log "sudo not found; skip linking uv to $UV_LINK_PATH and use $uv_bin directly"
    fi
  }

  ensure_python_venv() {
    local uv_bin
    uv_bin="$(find_uv)"

    log "Installing Python $PYTHON_VERSION via uv"
    [[ -n "$PIP_INDEX_URL" ]] && export UV_DEFAULT_INDEX="$PIP_INDEX_URL"
    "$uv_bin" python install "$PYTHON_VERSION"

    if [[ -x "$VENV_DIR/bin/python" ]]; then
      local existing_version
      existing_version="$("$VENV_DIR/bin/python" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")' 2>/dev/null || true)"
      if [[ "$existing_version" != "$PYTHON_VERSION" ]]; then
        local backup_dir
        backup_dir="${VENV_DIR}.backup.$(date +%Y%m%d%H%M%S)"
        log "Existing venv is Python ${existing_version:-unknown}; moving it to $backup_dir"
        mv "$VENV_DIR" "$backup_dir"
      fi
    fi

    if [[ ! -x "$VENV_DIR/bin/python" ]]; then
      log "Creating Python $PYTHON_VERSION virtualenv: $VENV_DIR"
      "$uv_bin" venv --python "$PYTHON_VERSION" "$VENV_DIR"
    fi
  }

  configure_global_python_indexes() {
    local pip_config_tmp
    local uv_config_dir
    local uv_config_tmp

    if [[ -z "$PIP_INDEX_URL" ]]; then
      log "Python package index is empty; skip global uv/pip mirror configuration"
      return 0
    fi

    uv_config_dir="$(dirname "$UV_GLOBAL_CONFIG_PATH")"
    uv_config_tmp="$(mktemp)"
    pip_config_tmp="$(mktemp)"
    run_sudo install -d -m 755 "$uv_config_dir"
    {
      printf '%s\n' '[[index]]'
      printf 'url = "%s"\n' "$PIP_INDEX_URL"
      printf '%s\n' 'default = true'
    } > "$uv_config_tmp"
    run_sudo install -m 644 "$uv_config_tmp" "$UV_GLOBAL_CONFIG_PATH"

    {
      printf '%s\n' '[global]'
      printf 'index-url = %s\n' "$PIP_INDEX_URL"
      if [[ -n "$PIP_TRUSTED_HOST" ]]; then
        printf 'trusted-host = %s\n' "$PIP_TRUSTED_HOST"
      fi
    } > "$pip_config_tmp"
    run_sudo install -m 644 "$pip_config_tmp" "$PIP_GLOBAL_CONFIG_PATH"
    rm -f "$uv_config_tmp" "$pip_config_tmp"

    log "Configured global uv mirror: $UV_GLOBAL_CONFIG_PATH -> $PIP_INDEX_URL"
    log "Configured global pip mirror: $PIP_GLOBAL_CONFIG_PATH -> $PIP_INDEX_URL"
  }

  load_nvm() {
    export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
    # shellcheck disable=SC1091
    [[ -s "$NVM_DIR/nvm.sh" ]] && . "$NVM_DIR/nvm.sh"
  }

  install_nvm() {
    export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
    if [[ -s "$NVM_DIR/nvm.sh" ]]; then
      return 0
    fi

    mkdir -p "$NVM_DIR"
    if command -v curl >/dev/null 2>&1; then
      # Force nvm's script installer instead of its default git clone path.
      # Fresh cloud nodes have intermittently failed the GitHub clone with
      # GnuTLS recv error (-110), while raw.githubusercontent.com remains
      # reachable. curl retries cover transient CDN/TLS resets as well.
      curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors \
        https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh |
        PROFILE=/dev/null METHOD=script NVM_DIR="$NVM_DIR" bash
    elif command -v wget >/dev/null 2>&1; then
      wget -qO- https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh |
        PROFILE=/dev/null METHOD=script NVM_DIR="$NVM_DIR" bash
    else
      log "curl/wget not found; trying OS package manager"
      if command -v apt-get >/dev/null 2>&1; then
        run_sudo_with_env apt-get update
        run_sudo_with_env DEBIAN_FRONTEND=noninteractive apt-get install -y curl ca-certificates
        curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors \
          https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh |
          PROFILE=/dev/null METHOD=script NVM_DIR="$NVM_DIR" bash
      elif command -v dnf >/dev/null 2>&1; then
        run_sudo_with_env dnf install -y curl ca-certificates
        curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors \
          https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh |
          PROFILE=/dev/null METHOD=script NVM_DIR="$NVM_DIR" bash
      elif command -v yum >/dev/null 2>&1; then
        run_sudo_with_env yum install -y curl ca-certificates
        curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors \
          https://raw.githubusercontent.com/nvm-sh/nvm/v0.40.3/install.sh |
          PROFILE=/dev/null METHOD=script NVM_DIR="$NVM_DIR" bash
      else
        return 1
      fi
    fi
  }

  configure_nvm_shell_startup() {
    local login_profile="$HOME/.profile"
    local startup_file
    # Bash reads only the first existing login profile; .bashrc may return
    # early for non-interactive shells, so configure both entry points.
    if [[ -f "$HOME/.bash_profile" ]]; then
      login_profile="$HOME/.bash_profile"
    elif [[ -f "$HOME/.bash_login" ]]; then
      login_profile="$HOME/.bash_login"
    fi
    for startup_file in "$HOME/.bashrc" "$login_profile"; do
      if ! grep -Fq '# BEGIN GOLURK NVM' "$startup_file" 2>/dev/null; then
        if [[ -f "$startup_file" ]]; then
          cp -p "$startup_file" "${startup_file}.golurk-backup-$(date +%Y%m%d%H%M%S)"
        fi
        cat >> "$startup_file" <<'NVM_STARTUP'

# BEGIN GOLURK NVM
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
if ! command -v nvm >/dev/null 2>&1 && [ -s "$NVM_DIR/nvm.sh" ]; then
  . "$NVM_DIR/nvm.sh"
fi
# END GOLURK NVM
NVM_STARTUP
      fi
    done
  }

  create_profile_file() {
    local profile_file="$HOME/${ENV_PROFILE_FILE:-.golurk_env}"
    cat > "$profile_file" <<EOF
export BASE_PATH="$APP_DIR"
export PYTHONPATH="\${PYTHONPATH:-}:$APP_DIR"
export PATH="\$HOME/.local/bin:\$HOME/.cargo/bin:\$PATH"
export TZ="$SERVER_TIMEZONE"
export UV_DEFAULT_INDEX="$PIP_INDEX_URL"
export UV_INDEX_URL="$PIP_INDEX_URL"
export PIP_INDEX_URL="$PIP_INDEX_URL"
export NPM_CONFIG_REGISTRY="$NPM_REGISTRY_URL"
export NVM_NODEJS_ORG_MIRROR="$NODE_DIST_MIRROR_URL"
export BOOTSTRAP_PROXY_URL="$BOOTSTRAP_PROXY_URL"
export NVM_DIR="\${NVM_DIR:-\$HOME/.nvm}"
[ -s "\$NVM_DIR/nvm.sh" ] && . "\$NVM_DIR/nvm.sh"
[ -f "$VENV_DIR/bin/activate" ] && . "$VENV_DIR/bin/activate"
EOF
    chmod 600 "$profile_file"
    log "Wrote environment profile: $profile_file"
  }

  if should_skip_bootstrap; then
    log "Bootstrap marker exists, skip bootstrap: $BOOTSTRAP_MARKER_PATH"
    return 0
  fi

  log "Creating application directories"
  run_sudo mkdir -p "$APP_DIR" "$(dirname "$VENV_DIR")" "$LOG_DIR" "$DATA_DIR" "$TMP_DIR"
  run_sudo chown -R "$(id -u):$(id -g)" "$APP_DIR" "$(dirname "$VENV_DIR")" "$LOG_DIR" "$DATA_DIR" "$TMP_DIR"

  if [[ -n "${EXTRA_DIRS_PAYLOAD:-}" ]]; then
    while IFS= read -r extra_dir; do
      [[ -z "$extra_dir" ]] && continue
      mkdir -p "$extra_dir"
    done <<< "$EXTRA_DIRS_PAYLOAD"
  fi

  apply_proxy_env
  try_install_system_packages || log "Base package installation skipped or failed; continuing with uv-managed Python"
  ensure_timezone
  [[ -n "$PIP_INDEX_URL" ]] && export UV_DEFAULT_INDEX="$PIP_INDEX_URL"
  [[ -n "$PIP_INDEX_URL" ]] && export UV_INDEX_URL="$PIP_INDEX_URL"
  [[ -n "$PIP_INDEX_URL" ]] && export PIP_INDEX_URL="$PIP_INDEX_URL"
  [[ -n "$NPM_REGISTRY_URL" ]] && export NPM_CONFIG_REGISTRY="$NPM_REGISTRY_URL"
  [[ -n "$NODE_DIST_MIRROR_URL" ]] && export NVM_NODEJS_ORG_MIRROR="$NODE_DIST_MIRROR_URL"

  configure_global_python_indexes
  install_uv
  link_uv
  ensure_python_venv

  if [[ "$INSTALL_REQUIREMENTS" == "1" && -n "$REMOTE_REQUIREMENTS" && -f "$REMOTE_REQUIREMENTS" ]]; then
    log "Installing Python requirements"
    UV_BIN="$(find_uv)"
    UV_GLOBAL_ARGS=()
    PIP_ARGS=()
    [[ -n "$PIP_TRUSTED_HOST" ]] && UV_GLOBAL_ARGS+=(--allow-insecure-host "$PIP_TRUSTED_HOST")
    [[ -n "$PIP_INDEX_URL" ]] && PIP_ARGS+=(--default-index "$PIP_INDEX_URL")
    run_without_proxy "$UV_BIN" "${UV_GLOBAL_ARGS[@]}" pip install --python "$VENV_DIR/bin/python" "${PIP_ARGS[@]}" -r "$REMOTE_REQUIREMENTS"
    rm -f "$REMOTE_REQUIREMENTS"
  fi

  if [[ "$INSTALL_NODE" == "1" ]]; then
    log "Preparing Node.js via the configured mirror without proxy: $NODE_VERSION"
    install_nvm
    load_nvm
    if ! command -v nvm >/dev/null 2>&1; then
      log "nvm is not available after installation"
      exit 1
    fi
    (
      clear_proxy_env
      nvm install "$NODE_VERSION"
      nvm alias default "$NODE_VERSION"
      nvm use "$NODE_VERSION"
      [[ -n "$NPM_REGISTRY_URL" ]] && npm config set registry "$NPM_REGISTRY_URL"
      npm config set fund false
      npm config set audit false
      npm install -g node-gyp
    )
    configure_nvm_shell_startup
    # The first nvm use ran in a subshell; refresh this shell for the summary.
    load_nvm
  fi

  create_profile_file
  write_bootstrap_marker

  log "Bootstrap summary"
  printf '  app dir:        %s\n' "$APP_DIR"
  printf '  venv dir:       %s\n' "$VENV_DIR"
  printf '  log dir:        %s\n' "$LOG_DIR"
  printf '  data dir:       %s\n' "$DATA_DIR"
  printf '  tmp dir:        %s\n' "$TMP_DIR"
  printf '  timezone:       %s (%s)\n' "$(current_timezone)" "$(date '+%Z %z')"
  printf '  proxy:          %s\n' "${BOOTSTRAP_PROXY_URL:-none}"
  printf '  uv index:       %s\n' "${PIP_INDEX_URL:-default}"
  printf '  uv config:      %s\n' "$UV_GLOBAL_CONFIG_PATH"
  printf '  pip config:     %s\n' "$PIP_GLOBAL_CONFIG_PATH"
  printf '  uv:             %s\n' "$("$(find_uv)" --version 2>&1)"
  printf '  python:         %s\n' "$("$VENV_DIR/bin/python" --version 2>&1)"
  if [[ "$INSTALL_NODE" == "1" ]]; then
    printf '  npm registry:   %s\n' "$(npm config get registry 2>/dev/null || printf '%s' "${NPM_REGISTRY_URL:-default}")"
    printf '  node:           %s\n' "$(node --version 2>&1)"
    printf '  npm:            %s\n' "$(npm --version 2>&1)"
  fi
  printf '  env profile:    %s\n' "$HOME/${ENV_PROFILE_FILE:-.golurk_env}"
  printf '  marker:         %s\n' "$BOOTSTRAP_MARKER_PATH"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      TARGET="${2:-}"
      shift 2
      ;;
    --jump)
      JUMP="${2:-}"
      shift 2
      ;;
    --ssh-key)
      SSH_KEY="${2:-}"
      shift 2
      ;;
    --target-port)
      TARGET_PORT="${2:-}"
      shift 2
      ;;
    --jump-port)
      JUMP_PORT="${2:-}"
      shift 2
      ;;
    --app-dir)
      APP_DIR="${2:-}"
      shift 2
      ;;
    --venv-dir)
      VENV_DIR="${2:-}"
      shift 2
      ;;
    --log-dir)
      LOG_DIR="${2:-}"
      shift 2
      ;;
    --data-dir)
      DATA_DIR="${2:-}"
      shift 2
      ;;
    --tmp-dir)
      TMP_DIR="${2:-}"
      shift 2
      ;;
    --extra-dir)
      EXTRA_DIRS+=("${2:-}")
      shift 2
      ;;
    --python-version)
      PYTHON_VERSION="${2:-}"
      shift 2
      ;;
    --uv-link-path)
      UV_LINK_PATH="${2:-}"
      shift 2
      ;;
    --timezone)
      SERVER_TIMEZONE="${2:-}"
      shift 2
      ;;
    --requirements)
      REQUIREMENTS_FILE="${2:-}"
      shift 2
      ;;
    --install-requirements)
      INSTALL_REQUIREMENTS="1"
      shift
      ;;
    --no-requirements)
      INSTALL_REQUIREMENTS="0"
      shift
      ;;
    --node-version)
      NODE_VERSION="${2:-}"
      shift 2
      ;;
    --npm-registry)
      NPM_REGISTRY_URL="${2:-}"
      shift 2
      ;;
    --node-dist-mirror)
      NODE_DIST_MIRROR_URL="${2:-}"
      shift 2
      ;;
    --no-node)
      INSTALL_NODE="0"
      shift
      ;;
    --uv-index-url|--pip-index-url)
      PIP_INDEX_URL="${2:-}"
      shift 2
      ;;
    --pip-trusted-host)
      PIP_TRUSTED_HOST="${2:-}"
      shift 2
      ;;
    --proxy-url)
      BOOTSTRAP_PROXY_URL="${2:-}"
      shift 2
      ;;
    --bootstrap-marker)
      BOOTSTRAP_MARKER_PATH="${2:-}"
      shift 2
      ;;
    --force-bootstrap)
      FORCE_BOOTSTRAP="1"
      shift
      ;;
    --sync-project)
      SYNC_PROJECT="1"
      shift
      ;;
    --sync-root)
      SYNC_ROOT="${2:?missing sync root}"
      shift 2
      ;;
    -o)
      SSH_USER_OPTIONS+=("-o" "${2:-}")
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "Unknown option: $1"
      ;;
  esac
done

[[ "$TARGET_PORT" =~ ^[0-9]+$ ]] || die "--target-port must be a number"
[[ "$JUMP_PORT" =~ ^[0-9]+$ ]] || die "--jump-port must be a number"

if [[ ${#EXTRA_DIRS[@]} -gt 0 ]]; then
  EXTRA_DIRS_PAYLOAD="$(printf '%s\n' "${EXTRA_DIRS[@]}")"
fi

LOCAL_MODE="0"
if [[ -z "$TARGET" && -z "$JUMP" ]]; then
  LOCAL_MODE="1"
elif [[ -z "$TARGET" || -z "$JUMP" ]]; then
  die "--target and --jump must be provided together, or omit both to run directly on this server"
fi

if [[ "$INSTALL_REQUIREMENTS" == "1" && ! -f "$REQUIREMENTS_FILE" ]]; then
  die "requirements file not found: $REQUIREMENTS_FILE"
fi
if [[ "$SYNC_PROJECT" == "1" ]]; then
  die "--sync-project is retired: use deployment_flow_cli.py plan/execute with a reviewed immutable release"
fi

# Bootstrap control code is bundled locally or staged by the Ansible wrapper.
# A target without system Python/root admission must use the existing Ansible
# initialization path; never install dependencies before obtaining admission.
BOOTSTRAP_SOURCE_ROOT="${GOLURK_BOOTSTRAP_SOURCE_ROOT:-$PROJECT_ROOT}"
BOOTSTRAP_GUARD="$BOOTSTRAP_SOURCE_ROOT/ansible/scripts/bootstrap_guard.py"
[[ -x /usr/bin/python3 ]] || die "system Python is required for protected bootstrap; use the Ansible initialization entry"
/usr/bin/python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 2)' || die "protected bootstrap requires system Python >= 3.9 before admission"
[[ -f "$BOOTSTRAP_GUARD" ]] || die "protected bootstrap helper is missing; use the repository or Ansible initialization entry"

JUMP_SPEC="$JUMP"
if [[ "$JUMP_PORT" != "22" ]] && ! has_colon_port "$JUMP_SPEC"; then
  JUMP_SPEC="${JUMP_SPEC}:${JUMP_PORT}"
fi

SSH_OPTS=(
  -o BatchMode=yes
  -o ServerAliveInterval=30
  -o ServerAliveCountMax=4
  -J "$JUMP_SPEC"
  -p "$TARGET_PORT"
)

if [[ -n "$SSH_KEY" ]]; then
  SSH_OPTS+=(-i "$SSH_KEY")
fi

if [[ ${#SSH_USER_OPTIONS[@]} -gt 0 ]]; then
  SSH_OPTS+=("${SSH_USER_OPTIONS[@]}")
fi


REMOTE_COMMAND=(
  "APP_DIR=$(shell_quote "$APP_DIR")"
  "VENV_DIR=$(shell_quote "$VENV_DIR")"
  "LOG_DIR=$(shell_quote "$LOG_DIR")"
  "DATA_DIR=$(shell_quote "$DATA_DIR")"
  "TMP_DIR=$(shell_quote "$TMP_DIR")"
  "PYTHON_VERSION=$(shell_quote "$PYTHON_VERSION")"
  "UV_LINK_PATH=$(shell_quote "$UV_LINK_PATH")"
  "SERVER_TIMEZONE=$(shell_quote "$SERVER_TIMEZONE")"
  "NODE_VERSION=$(shell_quote "$NODE_VERSION")"
  "NPM_REGISTRY_URL=$(shell_quote "$NPM_REGISTRY_URL")"
  "NODE_DIST_MIRROR_URL=$(shell_quote "$NODE_DIST_MIRROR_URL")"
  "INSTALL_NODE=$(shell_quote "$INSTALL_NODE")"
  "INSTALL_REQUIREMENTS=$(shell_quote "$INSTALL_REQUIREMENTS")"
  "REMOTE_REQUIREMENTS=$(shell_quote "$REMOTE_REQUIREMENTS")"
  "ALLOW_SUDO_PROMPT=0"
  "PIP_INDEX_URL=$(shell_quote "$PIP_INDEX_URL")"
  "PIP_TRUSTED_HOST=$(shell_quote "$PIP_TRUSTED_HOST")"
  "UV_GLOBAL_CONFIG_PATH=$(shell_quote "$UV_GLOBAL_CONFIG_PATH")"
  "PIP_GLOBAL_CONFIG_PATH=$(shell_quote "$PIP_GLOBAL_CONFIG_PATH")"
  "BOOTSTRAP_PROXY_URL=$(shell_quote "$BOOTSTRAP_PROXY_URL")"
  "BOOTSTRAP_MARKER_PATH=$(shell_quote "$BOOTSTRAP_MARKER_PATH")"
  "FORCE_BOOTSTRAP=$(shell_quote "$FORCE_BOOTSTRAP")"
  "EXTRA_DIRS_PAYLOAD=$(shell_quote "$EXTRA_DIRS_PAYLOAD")"
)

BOOTSTRAP_CONTROL_DIR="$(mktemp -d)"
chmod 700 "$BOOTSTRAP_CONTROL_DIR"
trap 'rm -rf -- "$BOOTSTRAP_CONTROL_DIR"' EXIT
{
  printf '%s\n' "${REMOTE_COMMAND[*]}"
  declare -f run_bootstrap
  printf '%s\n' run_bootstrap
} > "$BOOTSTRAP_CONTROL_DIR/body.sh"
chmod 600 "$BOOTSTRAP_CONTROL_DIR/body.sh"
BOOTSTRAP_BUILD_ARGS=(
  build --root "$BOOTSTRAP_SOURCE_ROOT" --script "$BOOTSTRAP_CONTROL_DIR/body.sh"
  --node "${GOLURK_BOOTSTRAP_NODE:-${TARGET:-local-bootstrap}}"
  --target "$APP_DIR" --target "$VENV_DIR" --target "$LOG_DIR" --target "$DATA_DIR" --target "$TMP_DIR"
)
if [[ "$INSTALL_REQUIREMENTS" == "1" ]]; then
  BOOTSTRAP_BUILD_ARGS+=(--requirements "$REQUIREMENTS_FILE")
fi
/usr/bin/python3 "$BOOTSTRAP_GUARD" "${BOOTSTRAP_BUILD_ARGS[@]}" > "$BOOTSTRAP_CONTROL_DIR/payload.json"
chmod 600 "$BOOTSTRAP_CONTROL_DIR/payload.json"

if [[ "$LOCAL_MODE" == "1" ]]; then
  log "Requesting protected bootstrap admission on this server"
  /usr/bin/python3 "$BOOTSTRAP_GUARD" execute "$BOOTSTRAP_CONTROL_DIR/payload.json"
else
  # Sources, credentials and body travel as private SSH stdin, never as command
  # arguments. Only temporary control files precede admission on the target.
  BOOTSTRAP_REMOTE_LAUNCH='import json,sys
p=json.load(sys.stdin)
n={"__name__":"golurk_bootstrap_remote"}
exec(p["launcher_source"],n)
try:
    code=n["run_payload"](p)
except Exception:
    print("Protected bootstrap failed; preserve the host reservation and inspect evidence.",file=sys.stderr)
    code=2
raise SystemExit(code)'
  log "Requesting protected bootstrap admission on $TARGET"
  ssh "${SSH_OPTS[@]}" "$TARGET" "/usr/bin/python3 -c $(shell_quote "$BOOTSTRAP_REMOTE_LAUNCH")" < "$BOOTSTRAP_CONTROL_DIR/payload.json"
fi
log "Done"
