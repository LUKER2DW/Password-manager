#!/bin/sh
# The container's start: makes the site's certificates once, then serves HTTP and HTTPS on
# port 8080.
#
# - self.crt: every name and address in TEST_SITE_NAMES; never trusted (the warning for an
#   untrusted certificate). Answered to clients that ask for an address, or for no name.
# - trusted.crt: the host names only (no addresses), for the person to install as trusted on
#   their computer, so passkeys work on those names. It is not a CA (CA:FALSE): trusting it
#   lets nothing else be signed, it vouches for these names alone.
#
# Both are made again when TEST_SITE_NAMES changes; trusted.crt lasts 398 days.
set -eu
data=${TEST_SITE_DATA:-/data}
names=${TEST_SITE_NAMES:-localhost}
mkdir -p "$data"
umask 077

all=""
hosts=""
for name in $(echo "$names" | tr ',' ' '); do
    case "$name" in
        *[!0-9.]*) all="$all,DNS:$name"; hosts="$hosts,DNS:$name" ;;
        *) all="$all,IP:$name" ;;
    esac
done

if [ ! -s "$data/self.crt" ] || [ ! -s "$data/self.key" ] || [ "$(cat "$data/self.names" 2>/dev/null)" != "$names" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
        -subj "/CN=Test site (untrusted)" -addext "subjectAltName=${all#,}" \
        -keyout "$data/self.key" -out "$data/self.crt" 2>/dev/null
    printf '%s' "$names" > "$data/self.names"
fi

trusted=""
if [ -n "$hosts" ]; then
    if [ ! -s "$data/trusted.crt" ] || [ "$(cat "$data/trusted.names" 2>/dev/null)" != "$names" ] ||
        ! openssl x509 -checkend 2592000 -noout -in "$data/trusted.crt" >/dev/null 2>&1; then
        first=$(echo "${hosts#,}" | cut -d, -f1 | sed 's/^DNS://')
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 398 \
            -subj "/CN=$first" -addext "subjectAltName=${hosts#,}" \
            -addext "basicConstraints=critical,CA:FALSE" \
            -addext "keyUsage=critical,digitalSignature" \
            -addext "extendedKeyUsage=serverAuth" \
            -keyout "$data/trusted.key" -out "$data/trusted.crt" 2>/dev/null
        printf '%s' "$names" > "$data/trusted.names"
    fi
    trusted="--trusted-cert $data/trusted.crt --trusted-key $data/trusted.key"
fi

# shellcheck disable=SC2086
exec python3 /app/serve.py --data "$data/accounts.json" --listen 0.0.0.0:8080 \
    --cert "$data/self.crt" --key "$data/self.key" --alias "$names" $trusted
