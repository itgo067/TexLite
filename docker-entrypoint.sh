#!/bin/sh
set -e

DATA_DIR="${TEXLITE_DATA_DIR:-/data}"
mkdir -p "$DATA_DIR"

# lazycat renders unset deploy params as the literal string "<no value>";
# treat it (and empty values) as unset.
unset_or_placeholder() {
  case "$1" in "" | "<no value>") return 0 ;; *) return 1 ;; esac
}

if unset_or_placeholder "${TEXLITE_INIT_USERNAME:-}"; then
  TEXLITE_INIT_USERNAME=admin
fi
export TEXLITE_INIT_USERNAME

# An empty adminEmail env would fail config validation, so drop placeholders
# entirely and let TexLite fall back to its empty default.
if unset_or_placeholder "${TEXLITE_ADMIN_EMAIL:-}"; then
  unset TEXLITE_ADMIN_EMAIL
fi

# Existing installs may already carry the placeholder in the persisted config;
# rewrite it back to an empty contact address.
CONFIG_FILE="${TEXLITE_CONFIG:-$DATA_DIR/texlite.config.json}"
if [ -f "$CONFIG_FILE" ] && grep -q '"adminEmail": "<no value>"' "$CONFIG_FILE"; then
  sed -i 's/"adminEmail": "<no value>"/"adminEmail": ""/' "$CONFIG_FILE"
fi

# First boot: create the configuration, storage and the first administrator.
# Subsequent boots reuse the existing database and skip initialization.
if [ ! -f "$DATA_DIR/texlite.db" ]; then
  if unset_or_placeholder "${TEXLITE_INIT_PASSWORD:-}"; then
    TEXLITE_INIT_PASSWORD="$(node -e 'process.stdout.write(require("node:crypto").randomBytes(12).toString("hex"))')"
    echo "================================================================"
    echo "texlite: TEXLITE_INIT_PASSWORD was not provided; generated an"
    echo "initial administrator password for user '${TEXLITE_INIT_USERNAME}':"
    echo
    echo "    ${TEXLITE_INIT_PASSWORD}"
    echo
    echo "Sign in and change it from the administration page."
    echo "================================================================"
  fi
  export TEXLITE_INIT_PASSWORD
  echo "texlite: initializing administrator account..."
  node /app/dist/server/cli.js init
fi

exec node /app/dist/server/index.js
