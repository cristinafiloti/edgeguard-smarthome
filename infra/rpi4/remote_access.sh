#!/usr/bin/env bash
# EdgeGuard — acces de la distanță prin Tailscale (VPN WireGuard), fără porturi deschise pe router.
#
#   sudo bash infra/rpi4/remote_access.sh on      # instalează Tailscale (dacă lipsește), publică hub-ul prin HTTPS în tailnet
#   sudo bash infra/rpi4/remote_access.sh off     # oprește publicarea; Tailscale rămâne instalat, aplicația merge doar acasă
#   bash infra/rpi4/remote_access.sh status
#
# Ce face `on`:
#   1. conectează Pi-ul la contul tău Tailscale (prima dată afișează un link de autentificare);
#   2. pornește `tailscale serve`: HTTPS cu certificat valid pe https://<nume>.<tailnet>.ts.net,
#      vizibil DOAR dispozitivelor din tailnet-ul tău, trimis local către portul dedicat al hub-ului;
#   3. scrie EDGE_REMOTE_PROXY_PORT și EDGE_REMOTE_URL în .env și repornește edge-core.
#
# Înainte, în consola Tailscale (https://login.tailscale.com/admin/dns) trebuie pornite MagicDNS și
# „HTTPS Certificates". Pe telefon: instalează aplicația Tailscale, intră în același cont, apoi
# asociază telefonul din panou (Setări → Telefoane → Asociază).
#
# Nu deschide nimic spre internet (nu folosește `tailscale funnel`) și nu atinge rețeaua AP izolată.
set -euo pipefail

ACTION="${1:-status}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${INSTALL_DIR:-/opt/edge_guard}"
ENV_FILE="${INSTALL_DIR}/.env"
LINUX_USER="${LINUX_USER:-pi}"
UNIT=/etc/systemd/system/edge-core.service
PROXY_PORT="${EDGE_REMOTE_PROXY_PORT:-8443}"
HTTPS_PORT=443

need_root() {
  if [[ ${EUID} -ne 0 ]]; then echo "Rulează cu sudo: sudo bash $0 ${ACTION}" >&2; exit 1; fi
}

set_env() {  # set_env CHEIE VALOARE — fără a afișa sau atinge celelalte valori din .env
  local key="$1" value="$2"
  touch "${ENV_FILE}"
  if grep -q "^${key}=" "${ENV_FILE}"; then
    sed -i "s|^${key}=.*|${key}=${value}|" "${ENV_FILE}"
  else
    printf '\n%s=%s\n' "${key}" "${value}" >> "${ENV_FILE}"
  fi
  chown "${LINUX_USER}:${LINUX_USER}" "${ENV_FILE}"
}

get_env() {
  grep -E "^$1=" "${ENV_FILE}" 2>/dev/null | tail -n1 | cut -d= -f2- || true
}

tailnet_name() {  # numele DNS al Pi-ului în tailnet, fără punctul final; gol dacă nu e conectat
  tailscale status --json 2>/dev/null | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
if data.get("BackendState") == "Running":
    print((data.get("Self") or {}).get("DNSName", "").rstrip("."))
' || true
}

restart_core() {
  systemctl daemon-reload
  systemctl restart edge-core.service
  for _ in $(seq 1 40); do
    curl -fs -o /dev/null "http://127.0.0.1:8000/health" && return 0
    sleep 0.5
  done
  echo "Atenție: edge-core nu răspunde încă; vezi: journalctl -u edge-core -n 50" >&2
}

case "${ACTION}" in
  on)
    need_root
    if [[ ! -f "${INSTALL_DIR}/edgeguard/launch.py" ]]; then
      echo "Instalează întâi versiunea curentă a aplicației: sudo bash ${SCRIPT_DIR}/mobile_app.sh on" >&2
      exit 1
    fi
    if ! command -v tailscale >/dev/null 2>&1; then
      echo "[remote] Instalez Tailscale (pachetul oficial)..."
      curl -fsSL https://tailscale.com/install.sh | sh
    fi
    systemctl enable --now tailscaled

    if [[ -z "$(tailnet_name)" ]]; then
      echo "[remote] Conectez Pi-ul la contul tău Tailscale. Deschide linkul de mai jos și aprobă dispozitivul:"
      tailscale up
    fi
    NAME="$(tailnet_name)"
    if [[ -z "${NAME}" ]]; then
      echo "Pi-ul nu este conectat la Tailscale; rulează din nou după autentificare." >&2
      exit 1
    fi

    echo "[remote] Public hub-ul în tailnet: https://${NAME} -> 127.0.0.1:${PROXY_PORT}"
    # Dacă certificatele HTTPS nu sunt pornite în tailnet, comanda de mai jos afișează linkul de activare.
    tailscale serve --bg --https="${HTTPS_PORT}" "http://127.0.0.1:${PROXY_PORT}"

    install -m 644 "${SCRIPT_DIR}/systemd/edge-core.service" "${UNIT}"
    set_env EDGE_REMOTE_PROXY_PORT "${PROXY_PORT}"
    set_env EDGE_REMOTE_URL "https://${NAME}"
    set_env EDGE_MOBILE_ENABLED true
    restart_core

    echo
    echo "Accesul de la distanță este pornit."
    echo "  Adresa (doar din tailnet-ul tău): https://${NAME}/app/m/"
    echo "  Pe telefon: aplicația Tailscale pornită, în același cont, apoi"
    echo "              panou → Setări → Telefoane → Asociază și scanezi codul QR."
    echo "  Telefoanele asociate înainte pe adresa de acasă (http://...:8000) trebuie asociate din nou"
    echo "  pe adresa nouă ca să meargă și de afară."
    echo "  Oprire: sudo bash $0 off"
    ;;
  off)
    need_root
    if command -v tailscale >/dev/null 2>&1; then
      tailscale serve --https="${HTTPS_PORT}" off 2>/dev/null || true
    fi
    set_env EDGE_REMOTE_PROXY_PORT ""
    set_env EDGE_REMOTE_URL ""
    restart_core
    echo "Accesul de la distanță este oprit. Aplicația pentru telefon merge în continuare în rețeaua de acasă."
    echo "Tailscale a rămas instalat; pentru a scoate Pi-ul din tailnet: sudo tailscale logout"
    ;;
  status)
    echo "EDGE_REMOTE_PROXY_PORT=$(get_env EDGE_REMOTE_PROXY_PORT)"
    echo "EDGE_REMOTE_URL=$(get_env EDGE_REMOTE_URL)"
    if command -v tailscale >/dev/null 2>&1; then
      NAME="$(tailnet_name)"
      echo "Tailscale: ${NAME:-neconectat}"
      tailscale serve status 2>/dev/null || true
    else
      echo "Tailscale: neinstalat"
    fi
    echo "edge-core: $(systemctl is-active edge-core.service 2>/dev/null || true)"
    ;;
  *)
    echo "Folosire: sudo bash $0 on|off|status" >&2
    exit 2
    ;;
esac
