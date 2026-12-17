#!/usr/bin/env bash
# Desfaz tudo: firewall, redirecionamento e config do Tor.
# Uso: sudo ./desfazer.sh
set -euo pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
	echo "Rode com sudo: sudo $0" >&2
	exit 1
fi

echo "==> Desativando firewall"
systemctl disable --now nftables 2>/dev/null || true
nft flush ruleset 2>/dev/null || true

echo "==> Reativando IPv6"
rm -f /etc/sysctl.d/99-tor-sem-ipv6.conf
sysctl -q -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 || true

echo "==> Parando Tor"
systemctl disable --now tor 2>/dev/null || true

echo "==> Removendo bloco do /etc/tor/torrc"
sed -i '/^# >>> tor-suica$/,/^# <<< tor-suica$/d' /etc/tor/torrc 2>/dev/null || true
# Descomenta opcoes que o instalador comentou
sed -i -E 's/^#[[:space:]]+((ExitNodes|StrictNodes|TransPort|DNSPort|VirtualAddrNetworkIPv4|AutomapHostsOnResolve)[[:space:]])/\1/' /etc/tor/torrc 2>/dev/null || true

echo "==> Restaurando /etc/nftables.conf padrao"
cat > /etc/nftables.conf <<'EOF'
#!/usr/sbin/nft -f

flush ruleset

table inet filter {
	chain input {
		type filter hook input priority filter;
	}
	chain forward {
		type filter hook forward priority filter;
	}
	chain output {
		type filter hook output priority filter;
	}
}
EOF

echo "==> Removendo rotacao de MAC"
systemctl disable --now mac-spoof.service mac-spoof-rotate.timer mac-spoof-rotate.service 2>/dev/null || true
rm -f /etc/systemd/system/mac-spoof.service /etc/systemd/system/mac-spoof-rotate.service /etc/systemd/system/mac-spoof-rotate.timer
rm -f /usr/local/bin/mac-spoof.sh
# Restaurar MAC de fabrica na interface principal
IFACE=$(ip -4 route show default | awk '{print $5; exit}')
if [[ -n "$IFACE" ]] && command -v macchanger >/dev/null 2>&1; then
	macchanger -p "$IFACE" >/dev/null 2>&1 || true
fi

echo "==> Removendo configuracao central (tor-suica)"
rm -rf /etc/tor-suica

echo "==> Removendo cache DNS local (dnsmasq)"
systemctl disable --now dnsmasq 2>/dev/null || true
if grep -q 'tor-suica' /etc/dnsmasq.conf 2>/dev/null; then
	rm -f /etc/dnsmasq.conf
fi

echo "Feito. Rede normal de volta."
