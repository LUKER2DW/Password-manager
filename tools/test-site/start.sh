#!/bin/sh
# The container's start: makes the self-signed certificate once (ten years, every name in
# TEST_SITE_NAMES), then serves HTTP and HTTPS on port 8080.
set -eu
data=${TEST_SITE_DATA:-/data}
names=${TEST_SITE_NAMES:-localhost}
mkdir -p "$data"
if [ ! -s "$data/self.crt" ] || [ ! -s "$data/self.key" ] || [ "$(cat "$data/self.names" 2>/dev/null)" != "$names" ]; then
    san=""
    for name in $(echo "$names" | tr ',' ' '); do
        case "$name" in
            *[!0-9.]*) san="$san,DNS:$name" ;;
            *) san="$san,IP:$name" ;;
        esac
    done
    umask 077
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
        -subj "/CN=Test site" -addext "subjectAltName=${san#,}" \
        -keyout "$data/self.key" -out "$data/self.crt" 2>/dev/null
    printf '%s' "$names" > "$data/self.names"
fi
exec python3 /app/serve.py --data "$data/accounts.json" --listen 0.0.0.0:8080 \
    --cert "$data/self.crt" --key "$data/self.key" --alias "$names"
