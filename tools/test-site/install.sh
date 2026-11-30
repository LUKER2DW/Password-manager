#!/bin/sh
# Installs the test site as a service on a Linux machine in a Tailscale network, reachable
# from that network only (it listens on the machine's Tailscale addresses, nothing else):
#
#   :8090  plain HTTP
#   :8091  HTTPS with a self-signed certificate (made here)
#   :8092  HTTPS with the machine's real *.ts.net certificate (`tailscale cert`)
#   :8093  the same as :8092, another origin (frames from another site)
#
# Run from this folder: sudo sh install.sh. Again to update. Needs python3, openssl, tailscale
# with HTTPS certificates on in the tailnet (admin console → DNS).
set -eu

[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
app=/opt/vault-test-site
data=/var/lib/vault-test-site

name=$(tailscale status --self --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))')
echo "machine name: $name"

id vault-test-site >/dev/null 2>&1 ||
    useradd --system --home-dir "$data" --shell /usr/sbin/nologin vault-test-site
install -d -m 0755 "$app" "$app/site"
install -d -m 0750 -o vault-test-site -g vault-test-site "$data"
install -m 0644 "$here/serve.py" "$app/serve.py"
cp -r "$here/site/." "$app/site/"
chmod -R a+rX "$app"

# The self-signed certificate, made once (ten years).
if [ ! -f "$data/self.crt" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
        -subj "/CN=$name" -addext "subjectAltName=DNS:$name" \
        -keyout "$data/self.key" -out "$data/self.crt" 2>/dev/null
fi

# The real certificate, from Tailscale (renewed weekly by the timer below).
tailscale cert --cert-file "$data/ts.crt" --key-file "$data/ts.key" "$name"
chown vault-test-site:vault-test-site "$data"/*.crt "$data"/*.key
chmod 0640 "$data"/*.key

cat > /etc/systemd/system/vault-test-site.service <<EOF
[Unit]
Description=Test site for the password manager (Tailscale only)
After=tailscaled.service network-online.target
Wants=network-online.target

[Service]
User=vault-test-site
Group=vault-test-site
ExecStart=/usr/bin/python3 $app/serve.py --data $data/accounts.json \\
    --http tailscale:8090 \\
    --https tailscale:8091,$data/self.crt,$data/self.key \\
    --https tailscale:8092,$data/ts.crt,$data/ts.key \\
    --https tailscale:8093,$data/ts.crt,$data/ts.key
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=$data
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
CapabilityBoundingSet=
MemoryMax=256M

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/vault-test-site-cert.service <<EOF
[Unit]
Description=Renew the test site's Tailscale certificate
After=tailscaled.service

[Service]
Type=oneshot
ExecStart=/usr/bin/tailscale cert --cert-file $data/ts.crt --key-file $data/ts.key $name
ExecStartPost=/bin/chown vault-test-site:vault-test-site $data/ts.crt $data/ts.key
ExecStartPost=/bin/systemctl try-restart vault-test-site.service
EOF

cat > /etc/systemd/system/vault-test-site-cert.timer <<EOF
[Unit]
Description=Renew the test site's Tailscale certificate weekly

[Timer]
OnCalendar=weekly
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now vault-test-site-cert.timer
systemctl enable vault-test-site.service
systemctl restart vault-test-site.service
sleep 2
systemctl --no-pager --lines=8 status vault-test-site.service
echo
echo "http://$name:8090   https://$name:8091 (self-signed)   https://$name:8092   https://$name:8093"
