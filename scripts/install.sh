#!/usr/bin/env bash
# install.sh - Quick setup script for NetGuardian-CLI on a new server.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

INSTALL_MODE="venv" # venv | system
ADD_ALIAS_LOCAL=0
ADD_ALIAS_DOCKER=0
RC_FILE=""

print_help() {
  cat <<'EOF'
Usage: ./scripts/install.sh [options]

Options:
  --venv            Install in .venv (default).
  --system          Install into current Python environment.
  --alias-local     Append alias `ng='netguardian'` to shell rc file.
  --alias-docker    Append alias `ng='docker run --rm --network host --privileged netguardian'`.
  --rc <file>       Override shell rc file path.
  -h, --help        Show this help.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --venv)
      INSTALL_MODE="venv"
      shift
      ;;
    --system)
      INSTALL_MODE="system"
      shift
      ;;
    --alias-local)
      ADD_ALIAS_LOCAL=1
      shift
      ;;
    --alias-docker)
      ADD_ALIAS_DOCKER=1
      shift
      ;;
    --rc)
      RC_FILE="${2:-}"
      if [[ -z "${RC_FILE}" ]]; then
        echo "Error: --rc requires a file path."
        exit 1
      fi
      shift 2
      ;;
    -h|--help)
      print_help
      exit 0
      ;;
    *)
      echo "Unknown option: $1"
      print_help
      exit 1
      ;;
  esac
done

if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN="python"
else
  echo "Error: Python is not installed."
  exit 1
fi

if [[ "${INSTALL_MODE}" == "venv" ]]; then
  VENV_PATH="${REPO_DIR}/.venv"
  echo "[1/3] Creating virtual environment at ${VENV_PATH}"
  "${PYTHON_BIN}" -m venv "${VENV_PATH}"

  # shellcheck disable=SC1091
  source "${VENV_PATH}/bin/activate"
  echo "[2/3] Installing NetGuardian-CLI in editable mode"
  python -m pip install --upgrade pip
  pip install -e "${REPO_DIR}"
  echo "[3/3] Installation complete"
  echo
  echo "Activate environment when needed:"
  echo "  source .venv/bin/activate"
else
  echo "[1/2] Installing NetGuardian-CLI in current environment"
  "${PYTHON_BIN}" -m pip install --upgrade pip
  "${PYTHON_BIN}" -m pip install -e "${REPO_DIR}"
  echo "[2/2] Installation complete"
fi

if [[ -z "${RC_FILE}" ]]; then
  case "${SHELL:-}" in
    */zsh) RC_FILE="${HOME}/.zshrc" ;;
    */bash) RC_FILE="${HOME}/.bashrc" ;;
    *) RC_FILE="${HOME}/.profile" ;;
  esac
fi

append_alias_if_needed() {
  local alias_line="$1"
  local rc_file="$2"
  mkdir -p "$(dirname "${rc_file}")"
  touch "${rc_file}"
  if grep -Fqx "${alias_line}" "${rc_file}"; then
    echo "Alias already present in ${rc_file}: ${alias_line}"
  else
    echo "${alias_line}" >> "${rc_file}"
    echo "Alias added to ${rc_file}: ${alias_line}"
  fi
}

if [[ "${ADD_ALIAS_LOCAL}" -eq 1 ]]; then
  append_alias_if_needed "alias ng='netguardian'" "${RC_FILE}"
fi

if [[ "${ADD_ALIAS_DOCKER}" -eq 1 ]]; then
  append_alias_if_needed "alias ng='docker run --rm --network host --privileged netguardian'" "${RC_FILE}"
fi

echo
echo "Quick check:"
echo "  netguardian --help"
