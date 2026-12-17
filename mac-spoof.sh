#!/usr/bin/env bash
# Rotacao de MAC (macchanger -r) para ocultacao de hardware.
#
# Uso:
#   sudo ./mac-spoof.sh on   IFACE=eth0   # aleatoriza MAC agora (bit local-admin 02:...)
#   sudo ./mac-spoof.sh off  IFACE=eth0   # restaura MAC de fabrica (permanente)
#   sudo ./mac-spoof.sh status IFACE=eth0 # mostra MAC atual e permanente
#
# Variaveis de ambiente:
#   IFACE      interface de rede (padrao: detectada pela rota default)
#   MAC_SPOOF  1 = ativa aleatorizacao; 0 = desativa (controlado pelo painel)
set -euo pipefail

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    echo "Rode com sudo: sudo $0 <on|off|status>" >&2
    exit 1
fi

IFACE="${IFACE:-$(ip -4 route show default | awk '{print $5; exit}')}"
if [[ -z "$IFACE" ]]; then
    echo "Nenhuma interface com rota default encontrada. Especifique IFACE=<interface>." >&2
    exit 1
fi

if ! command -v macchanger >/dev/null 2>&1; then
    echo "macchanger nao instalado." >&2
    exit 1
fi

case "${1:-}" in
    on)
        echo "==> Randomizando MAC de $IFACE (macchanger -r)"
        ip link set "$IFACE" down 2>/dev/null || true
        macchanger -r "$IFACE" >/dev/null
        ip link set "$IFACE" up 2>/dev/null || true
        echo "==> MAC atual: $(macchanger -s "$IFACE" | awk -F': ' '{print $2}')"
        ;;
    off)
        echo "==> Restaurando MAC de fabrica de $IFACE"
        ip link set "$IFACE" down 2>/dev/null || true
        macchanger -p "$IFACE" >/dev/null
        ip link set "$IFACE" up 2>/dev/null || true
        echo "==> MAC atual: $(macchanger -s "$IFACE" | awk -F': ' '{print $2}')"
        ;;
    status)
        macchanger -s "$IFACE"
        ;;
    *)
        echo "Uso: sudo $0 {on|off|status} [IFACE=<interface>]" >&2
        exit 1
        ;;
esac
