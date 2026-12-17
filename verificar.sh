#!/usr/bin/env bash
# Checagem rapida do estado (nao precisa de sudo, mas sem sudo nao mostra regras).
set -u

echo "== Tor via SOCKS (127.0.0.1:9050) =="
curl -s --max-time 20 --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip || echo "falhou"
echo
echo "== Trafego normal do sistema =="
curl -s --max-time 20 https://check.torproject.org/api/ip || echo "falhou"
echo
echo "== Pais do exit =="
curl -s --max-time 20 https://ipinfo.io/country || echo "falhou"
echo
echo "== MAC da interface principal (local-admin 02: = rotacionado?) =="
IFACE=$(ip -4 route show default | awk '{print $5; exit}')
if [[ -n "$IFACE" ]]; then
	macchanger -s "$IFACE" 2>/dev/null || echo "sem macchanger ou falha ao ler MAC"
else
	echo "sem interface default"
fi
echo
echo "== IPv6 desligado? (1 = sim) =="
cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null || echo "sem ipv6"
echo
echo "== Sockets escutando fora do loopback =="
ss -tulpn 2>/dev/null | awk 'NR>1 && $5 !~ /^(127\.|\[::1\]|\[::ffff:127\.)/ {print $1, $5, $7}'
echo "(vazio acima = nada exposto na rede)"
echo
echo "== Servicos =="
systemctl is-active tor nftables dnsmasq 2>/dev/null
echo
echo "== DNS local (dnsmasq escutando :53?) =="
ss -tulpn 2>/dev/null | grep -E ':53[[:space:]]' || echo "dnsmasq nao escutando em :53"
echo
echo "== Regras (precisa root) =="
nft list ruleset 2>/dev/null | head -60 || echo "sem permissao; rode: sudo nft list ruleset"
