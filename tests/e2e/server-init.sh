#!/usr/bin/env bash
set -euo pipefail

# A private CA and a server certificate for stunnel and wstunnel, which a client checks.
tls=/etc/vpn/oauth2-tls
mkdir -p "${tls}"
if [ ! -f "${tls}/e2e-fullchain.pem" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -sha384 \
        -keyout "${tls}/e2e-ca.key" -out "${tls}/e2e-ca.crt" \
        -days 1 -nodes -subj '/CN=culvert-e2e-ca' 2>/dev/null
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -sha384 \
        -CA "${tls}/e2e-ca.crt" -CAkey "${tls}/e2e-ca.key" \
        -keyout "${tls}/e2e.key" -out "${tls}/e2e.crt" \
        -days 1 -nodes -subj '/CN=vpn-server' \
        -addext 'subjectAltName=DNS:vpn-server' \
        -addext 'basicConstraints=critical,CA:FALSE' \
        -addext 'extendedKeyUsage=serverAuth' 2>/dev/null
    cat "${tls}/e2e.crt" "${tls}/e2e-ca.crt" > "${tls}/e2e-fullchain.pem"
fi

# The entrypoint's setup_network only MASQUERADEs VPN subnets on the default
# route interface. In a multi-homed compose setup the target may be on a
# different interface. Add catch-all MASQUERADE for all VPN subnets so traffic
# routes correctly regardless of which interface leads to the target.
for subnet in 10.8.0.0/24 10.8.2.0/24 10.8.1.0/24 10.8.3.0/24; do
    iptables -t nat -A POSTROUTING -s "${subnet}" -j MASQUERADE 2>/dev/null || true
done

# Hand off to the real entrypoint
exec /entrypoint.py "$@"
