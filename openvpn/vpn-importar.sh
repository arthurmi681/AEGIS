#!/usr/bin/env bash
# Importa um arquivo .ovpn para o systemd (openvpn-client@NOME).
# Uso: sudo ./vpn-importar.sh arquivo.ovpn
set -euo pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
	echo "Rode com sudo: sudo $0 arquivo.ovpn" >&2
	exit 1
fi

if [[ $# -ne 1 ]]; then
	echo "Uso: sudo $0 arquivo.ovpn" >&2
	exit 1
fi

SRC=$1
if [[ ! -f $SRC ]]; then
	echo "Arquivo nao encontrado: $SRC" >&2
	exit 1
fi

NAME=$(basename "$SRC" .ovpn)
DST="/etc/openvpn/client/${NAME}.conf"

install -m 0600 "$SRC" "$DST"

echo "Instalado: $DST"
echo
echo "Se o .ovpn referencia ca.crt / cert / key / credenciais, copie esses"
echo "arquivos para /etc/openvpn/client/ e ajuste os caminhos no .conf."
echo
echo "Ativar:  sudo systemctl start openvpn-client@${NAME}"
echo "Log:     journalctl -u openvpn-client@${NAME} -f"
echo "Parar:   sudo systemctl stop openvpn-client@${NAME}"
