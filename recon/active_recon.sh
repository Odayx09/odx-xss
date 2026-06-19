#!/usr/bin/env bash
#
# active_recon.sh — resolve + lightly probe discovered hosts.
#
# ⚠️ ACTIVE: this sends DNS queries and HTTP(S) requests to the TARGET.
# The Hinge program PROHIBITS automated testing of live apps. Do NOT run this
# unless you have confirmed active/automated probing is permitted for your
# engagement. It is intentionally gated behind --i-am-authorized.
#
# It stays deliberately light: DNS resolution + a single HEAD/GET per host.
# No port scanning, no brute forcing, no fuzzing, no vuln scanning.
#
# Usage: ./active_recon.sh <apex-domain> --i-am-authorized
#
set -euo pipefail

DOMAIN="${1:-}"
GATE="${2:-}"

if [[ -z "$DOMAIN" ]]; then
  echo "usage: $0 <apex-domain> --i-am-authorized" >&2
  exit 1
fi
if [[ "$GATE" != "--i-am-authorized" ]]; then
  cat >&2 <<'EOF'
[!] Refusing to run.
    This script contacts the target directly. The Hinge program prohibits
    automated testing of live applications. Re-run with --i-am-authorized
    only if active probing is explicitly permitted for your engagement.
EOF
  exit 2
fi

OUTDIR="$(dirname "$0")/out"
SUBS="$OUTDIR/${DOMAIN}.subs.txt"
LIVE="$OUTDIR/${DOMAIN}.live.csv"
mkdir -p "$OUTDIR"

if [[ ! -s "$SUBS" ]]; then
  echo "[!] No subdomain list at $SUBS — run passive_recon.sh first." >&2
  exit 1
fi

echo "host,resolved_ip,scheme,http_status,server,title" > "$LIVE"
log() { printf '[*] %s\n' "$*" >&2; }

resolve() {
  # Prefer dnsx/dig/host/getent, whatever exists.
  local h="$1"
  if command -v dig >/dev/null 2>&1; then
    dig +short "$h" A | grep -E '^[0-9]' | head -n1
  elif command -v host >/dev/null 2>&1; then
    host "$h" 2>/dev/null | awk '/has address/{print $4; exit}'
  else
    getent hosts "$h" 2>/dev/null | awk '{print $1; exit}'
  fi
}

while IFS= read -r host; do
  [[ -z "$host" ]] && continue
  ip="$(resolve "$host")"
  [[ -z "$ip" ]] && continue   # unresolved → skip
  for scheme in https http; do
    # -s silent, -m timeout, -o body, capture status/server; single polite request.
    read -r status server < <(
      curl -s -m 10 -o /tmp/_body."$$" \
        -w '%{http_code} %header{server}\n' \
        -A "recon-active/1.0" "${scheme}://${host}/" 2>/dev/null || echo "000 -"
    )
    title="$(tr -d '\r\n' < /tmp/_body."$$" 2>/dev/null \
              | grep -oiE '<title>[^<]*' | head -n1 | sed 's/<title>//I' | cut -c1-80)"
    if [[ "$status" != "000" ]]; then
      echo "${host},${ip},${scheme},${status},${server:--},${title:--}" >> "$LIVE"
      log "${host} → ${ip} [${scheme} ${status}]"
      break   # one live scheme is enough
    fi
  done
  rm -f /tmp/_body."$$"
done < "$SUBS"

log "Done → $LIVE"
echo "$LIVE"
