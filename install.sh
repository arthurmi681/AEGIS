#!/usr/bin/env bash
# Instala: Tor transparente com exit na Suica + firewall fechado (fail-closed).
# Uso: sudo ./install.sh
set -euo pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
	echo "Rode com sudo: sudo $0" >&2
	exit 1
fi

DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# Tudo do painel (codigo, env, config, banco, backups) vive aqui.
PANEL_DIR=/opt/tor-suica/painel-web
DATA_DIR="$PANEL_DIR/data"

echo "==> [1/10] Instalando pacotes (tor, tor-geoipdb, nftables, dnsmasq, obfs4proxy)"
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
	tor tor-geoipdb nftables curl dnsmasq obfs4proxy \
	python3-argon2 python3-cryptography

echo "==> [2/10] Configuracao central (painel-web/tor-suica.conf)"
CONF_DIR="$PANEL_DIR"
CONF="$CONF_DIR/tor-suica.conf"
install -d -m 0755 "$CONF_DIR"
if [[ ! -f "$CONF" ]]; then
	cat > "$CONF" <<'EOF'
# Configuracao do tor-suica (editavel pelo painel web em /api/*)
# Isolamento de LAN: 0 = permite LAN direta; 1 = bloqueia LAN no nftables
LAN_ISOLATE=0
# Pais do exit do Tor (codigo de 2 letras entre chaves, ex. {ch}, {us}, {de})
EXIT_COUNTRY={ch}
# Bridges obfs4 para ocultar uso do Tor (uma por linha, ou vazio para desligar)
USE_BRIDGES=0
BRIDGES=
EOF
fi
# Carrega variaveis do arquivo de configuracao
# shellcheck source=/dev/null
. "$CONF"

echo "==> [3/10] Configurando /etc/tor/torrc"
TORRC=/etc/tor/torrc
touch "$TORRC"

# Idempotencia: remove bloco antigo
sed -i '/^# >>> tor-suica$/,/^# <<< tor-suica$/d' "$TORRC"

# Evita opcoes duplicadas/conflitantes de execucoes anteriores
sed -i -E 's/^[[:space:]]*(ExitNodes|StrictNodes|TransPort|DNSPort|VirtualAddrNetworkIPv4|AutomapHostsOnResolve)([[:space:]]|$)/# &/' "$TORRC"

# SocksPort so se ainda nao existir
if ! grep -qE '^[[:space:]]*SocksPort[[:space:]]' "$TORRC"; then
	echo 'SocksPort 127.0.0.1:9050' >> "$TORRC"
fi

TORRC_BLOCK="
# >>> tor-suica
# Portas locais usadas pelo redirecionamento transparente do nftables.
TransPort 127.0.0.1:9040
DNSPort 127.0.0.1:5353
VirtualAddrNetworkIPv4 10.192.0.0/10
AutomapHostsOnResolve 1

# Ajustes de performance (entry guards extras, circuitos mais rapidos)
NumEntryGuards 8
MaxCircuitDirtiness 600
NewCircuitPeriod 30
CircuitBuildTimeout 60
LearnCircuitBuildTimeout 1
UseEntryGuards 1

# Pais de saida configuravel (padrao: Suica {ch}). StrictNodes = falha fechada.
ExitNodes $EXIT_COUNTRY
StrictNodes 1
"

# Bridges obfs4 para ocultar uso do Tor (opcional, DENTRO do bloco tor-suica).
if [[ "$USE_BRIDGES" = "1" && -n "$BRIDGES" ]]; then
	TORRC_BLOCK+="
# Bridges obfs4 para ocultar uso do Tor.
UseBridges 1
ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy
"
	while IFS= read -r bridge; do
		[[ -z "$bridge" ]] && continue
		TORRC_BLOCK+="Bridge $bridge"$'\n'
	done <<< "$BRIDGES"
fi

TORRC_BLOCK+="# <<< tor-suica"

cat >> "$TORRC" <<< "$TORRC_BLOCK"

echo "==> [4/10] Desligando IPv6 (evita vazamento fora do Tor)"
cat > /etc/sysctl.d/99-tor-sem-ipv6.conf <<'EOF'
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
EOF
sysctl -q --system || true

echo "==> [5/10] Gerando /etc/nftables.conf"
IFACE=$(ip -4 route show default | awk '{print $5; exit}')
CIDR=$(ip -4 -o addr show dev "$IFACE" scope global | awk '{print $4; exit}')
LAN=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_network(sys.argv[1], strict=False))' "$CIDR")
echo "    interface=$IFACE  LAN=$LAN"

sed "s|__LAN__|$LAN|g" "$DIR/nftables.conf" > /etc/nftables.conf

# Isolamento de LAN: se LAN_ISOLATE=1, remove as regras que liberam a rede
# local direta (tanto no NAT de saida quanto no filtro de saida).
if [[ "$LAN_ISOLATE" = "1" ]]; then
	sed -i '/ip daddr \$LAN return/d; /ip daddr \$LAN accept/d' /etc/nftables.conf
fi

chmod 0644 /etc/nftables.conf

if ! nft -c -f /etc/nftables.conf; then
	echo "ERRO: /etc/nftables.conf invalido. Nada foi ativado." >&2
	exit 1
fi

echo "==> [6/10] Configurando dnsmasq (DNS local -> Tor)"
mkdir -p /etc/dnsmasq.d
cat > /etc/dnsmasq.d/tor-suica.conf <<'EOF'
no-resolv
server=127.0.0.1#5353
listen-address=127.0.0.1
port=53
cache-size=1000
EOF

# O pacote dnsmasq deixa "conf-dir=/etc/dnsmasq.d" comentado por padrao;
# sem esta linha o arquivo acima seria ignorado.
if ! grep -qE '^[[:space:]]*conf-dir=/etc/dnsmasq\.d' /etc/dnsmasq.conf 2>/dev/null; then
	echo 'conf-dir=/etc/dnsmasq.d' >> /etc/dnsmasq.conf
fi

systemctl enable --now dnsmasq

echo "==> [7/10] Instalando rotacao de MAC (boot + timer opcional)"
install -m 0755 "$DIR/mac-spoof.sh" /usr/local/bin/mac-spoof.sh
install -m 0644 "$DIR/mac-spoof.service"        /etc/systemd/system/mac-spoof.service
install -m 0644 "$DIR/mac-spoof-rotate.service" /etc/systemd/system/mac-spoof-rotate.service
install -m 0644 "$DIR/mac-spoof-rotate.timer"   /etc/systemd/system/mac-spoof-rotate.timer
systemctl daemon-reload
systemctl enable --now mac-spoof.service
# Timer de rotacao periodica: desligado por padrao; o painel liga/desliga.
systemctl disable --now mac-spoof-rotate.timer 2>/dev/null || true

echo "==> [8/10] Instalando AEGIS (painel web loopback 127.0.0.1:8080, com login e Duo)"
install -d -m 0755 "$PANEL_DIR" "$PANEL_DIR/Login" "$PANEL_DIR/img" "$PANEL_DIR/fonts"
rm -rf "$PANEL_DIR/__pycache__"
install -m 0755 "$DIR/painel-web/server.py"   "$PANEL_DIR/server.py"
install -m 0755 "$DIR/painel-web/db.py"       "$PANEL_DIR/db.py"
install -m 0755 "$DIR/painel-web/security.py" "$PANEL_DIR/security.py"
install -m 0755 "$DIR/painel-web/duo.py"      "$PANEL_DIR/duo.py"
install -m 0755 "$DIR/painel-web/auth.py"     "$PANEL_DIR/auth.py"
install -m 0755 "$DIR/painel-web/manage.py"   "$PANEL_DIR/manage.py"
install -m 0755 "$DIR/painel-web/panelenv.py" "$PANEL_DIR/panelenv.py"
install -m 0644 "$DIR/painel-web/index.html"  "$PANEL_DIR/index.html"
install -m 0644 "$DIR/painel-web/duo.html"    "$PANEL_DIR/duo.html"
install -m 0644 "$DIR/painel-web/requirements.txt" "$PANEL_DIR/requirements.txt"
install -m 0755 "$DIR/desfazer.sh"            /opt/tor-suica/desfazer.sh
cp -a "$DIR/painel-web/Login/." "$PANEL_DIR/Login/"
cp -a "$DIR/painel-web/img/."   "$PANEL_DIR/img/"
cp -a "$DIR/painel-web/fonts/." "$PANEL_DIR/fonts/"
install -m 0644 "$DIR/painel-web/tor-suica-panel.service" /etc/systemd/system/tor-suica-panel.service

# Env, banco, backups e chave ficam dentro da pasta do projeto (painel-web).
PANEL_ENV="$PANEL_DIR/panel.env"
if [[ ! -f "$PANEL_ENV" && -f "$DIR/painel-web/panel.env" ]]; then
	install -m 0600 "$DIR/painel-web/panel.env" "$PANEL_ENV"
fi
if [[ ! -f "$PANEL_ENV" ]]; then
	cat > "$PANEL_ENV" <<'EOF'
# Variaveis do AEGIS. Mantenha este arquivo em chmod 600.
# Caminhos relativos a pasta do painel; tudo dentro do projeto.
TOR_SUICA_DB=/opt/tor-suica/painel-web/data/panel.db
TOR_SUICA_BACKUP_DIR=/opt/tor-suica/painel-web/data/backups
TOR_SUICA_BACKUP_KEY=/opt/tor-suica/painel-web/data/backup.key
# Sessao: 8h absoluta, 1h de inatividade.
TOR_SUICA_SESSION_TTL=28800
TOR_SUICA_SESSION_IDLE=3600
# 0 desliga o autocadastro ("Criar conta") na tela de login.
TOR_SUICA_REGISTRATION=1
# 1 = segundo fator (Cisco Duo) obrigatorio no cadastro e no login.
# Desligue (0) somente para testar o painel sem Duo; nunca em producao.
TOR_SUICA_REQUIRE_DUO=1
# Cisco Duo: preencha as chaves e mude DUO_ENABLED para 1.
# DUO_* = Auth API (validacao de codigo/push no login e na recuperacao).
# DUO_ADMIN_* = Admin API (convite de registro). Se vazio, usa DUO_*.
# Use DUO_ADMIN_ENABLED=0 quando o app for somente Auth API.
DUO_ENABLED=0
DUO_IKEY=
DUO_SKEY=
DUO_HOST=
DUO_ADMIN_ENABLED=1
DUO_ADMIN_IKEY=
DUO_ADMIN_SKEY=
DUO_ADMIN_HOST=
EOF
fi
chmod 600 "$PANEL_ENV"

# Carrega os caminhos configurados (inclui personalizacoes do usuario).
set -a
# shellcheck disable=SC1090
. "$PANEL_ENV"
set +a

# Banco WAL com permissoes restritas + primeiro admin.
install -d -m 0700 "$DATA_DIR"
# Migracao de instalacoes antigas que guardavam em /var/lib/tor-suica.
if [[ -f /var/lib/tor-suica/panel.db && ! -f "$DATA_DIR/panel.db" ]]; then
	echo "    migrando banco de /var/lib/tor-suica para $DATA_DIR"
	install -m 0600 /var/lib/tor-suica/panel.db "$DATA_DIR/panel.db"
	[[ -f /var/lib/tor-suica/backup.key ]] && \
		install -m 0600 /var/lib/tor-suica/backup.key "$DATA_DIR/backup.key"
	[[ -d /var/lib/tor-suica/backups ]] && \
		cp -a /var/lib/tor-suica/backups "$DATA_DIR/backups"
fi
python3 "$PANEL_DIR/manage.py" init
NEEDS_ADMIN=$(python3 - "$PANEL_DIR" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
import auth, db
conn = db.connect()
try:
    print(1 if auth.needs_setup(conn) else 0)
finally:
    conn.close()
PY
)
if [[ "$NEEDS_ADMIN" = "1" ]]; then
	if [[ -t 0 ]]; then
		while true; do
			read -r -p "Usuario admin [admin]: " ADMIN_USER
			ADMIN_USER=${ADMIN_USER:-admin}
			read -r -p "Email do admin: " ADMIN_EMAIL
			read -r -s -p "Senha do admin (min 12, 3 tipos): " ADMIN_PASS; echo
			read -r -s -p "Repita a senha: " ADMIN_PASS2; echo
			[[ "$ADMIN_PASS" = "$ADMIN_PASS2" ]] || { echo "senhas diferentes"; continue; }
			if TOR_SUICA_PASSWORD="$ADMIN_PASS" python3 "$PANEL_DIR/manage.py" \
				create-admin --username "$ADMIN_USER" --email "$ADMIN_EMAIL" --no-force-change; then
				break
			fi
		done
	else
		ADMIN_PASS=$(python3 -c "import secrets; print('Aa1!' + secrets.token_urlsafe(16))")
		TOR_SUICA_PASSWORD="$ADMIN_PASS" python3 "$PANEL_DIR/manage.py" \
			create-admin --username admin --email admin@example.local
		echo "==============================================================="
		echo " AEGIS: admin criado (admin)"
		echo " Senha inicial: $ADMIN_PASS"
		echo " Troque no primeiro login. Guarde em local seguro."
		echo " Depois configure o Duo em $PANEL_ENV."
		echo "==============================================================="
	fi
	echo "Admin pronto. Com o Duo configurado, o primeiro login pede o registro"
	echo "do segundo fator no card 'Cisco Duo' antes de liberar o painel."
fi

systemctl daemon-reload
systemctl enable tor-suica-panel.service
# restart (e não "enable --now"): garante que o código novo entre no ar mesmo
# quando o serviço já estava rodando com a versão anterior.
systemctl restart tor-suica-panel.service

echo "==> [9/10] Subindo o Tor e esperando bootstrap"
systemctl enable --now tor

ok=0
for _ in $(seq 1 90); do
	if curl -s --max-time 5 --socks5-hostname 127.0.0.1:9050 \
		https://check.torproject.org/api/ip 2>/dev/null | grep -q '"IsTor":[[:space:]]*true'; then
		ok=1
		break
	fi
	sleep 2
done

if [[ $ok -ne 1 ]]; then
	echo "ERRO: o Tor nao conseguiu bootstrap. Firewall NAO foi ativado." >&2
	echo "Veja: journalctl -u tor -n 80" >&2
	exit 1
fi

echo "==> [10/10] Ativando firewall (fail-closed)"
systemctl enable --now nftables

echo
echo "==> Conferindo saida (trafego do sistema, sem proxy manual):"
curl -s --max-time 30 https://check.torproject.org/api/ip || true
echo
printf 'Pais do exit: '
curl -s --max-time 30 https://ipinfo.io/country || true
echo
echo
echo "Pronto. Para desfazer: sudo $DIR/desfazer.sh"
