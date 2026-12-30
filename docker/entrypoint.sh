#!/bin/sh
set -eu

# Allow running explicit subcommands (e.g. `bench`, `export-rules`, `test-payload`, `serve`, `mcp`, `upgrade`, `--help`)
case "${1:-}" in
  serve|bench|export-rules|import-yarx|train-model|test-payload|check-config|mcp|upgrade|-h|--help|-V|--version)
    exec nanowaf "$@"
    ;;
esac

DATA_DIR="${NANOWAF_DATA_DIR:-/data}"
CONFIG_PATH="${DATA_DIR}/nanowaf.toml"
RULES_DIR="${DATA_DIR}/rules"

mkdir -p "${DATA_DIR}" "${RULES_DIR}"

if [ ! -f "${CONFIG_PATH}" ]; then
  sed \
    -e 's|^admin_listen = "127.0.0.1:9090"|admin_listen = "0.0.0.0:9090"|' \
    -e "s|^rules_dir = \"rules\"|rules_dir = \"${RULES_DIR}\"|" \
    -e 's|^model_path = "models/nanoscore.json"|model_path = "/etc/nanowaf/models/nanoscore.json"|' \
    /etc/nanowaf/nanowaf.example.toml > "${CONFIG_PATH}"
fi

if [ -z "$(ls -A "${RULES_DIR}" 2>/dev/null || true)" ]; then
  cp -a /etc/nanowaf/rules/. "${RULES_DIR}/"
fi

set -- serve --config "${CONFIG_PATH}" --rules-dir "${RULES_DIR}" "$@"

if [ -n "${NANOWAF_UPSTREAM:-}" ]; then
  set -- "$@" --upstream "${NANOWAF_UPSTREAM}"
fi

if [ -n "${NANOWAF_MODE:-}" ]; then
  set -- "$@" --mode "${NANOWAF_MODE}"
fi

exec nanowaf "$@"
