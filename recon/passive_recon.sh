#!/usr/bin/env bash
#
# passive_recon.sh — OSINT-only subdomain discovery for a target apex domain.
#
# PASSIVE: every request below hits a THIRD-PARTY public dataset, never the
# target's own infrastructure. No DNS is sent to the target, no ports touched,
# no HTTP request to the target. Safe under bug-bounty programs that prohibit
# automated testing of live apps.
#
# Requires: curl, jq, openssl (for nothing here actually — just curl + jq).
#
# Usage: ./passive_recon.sh <apex-domain>
#        ./passive_recon.sh hingeaws.net
#
set -euo pipefail

DOMAIN="${1:-}"
if [[ -z "$DOMAIN" ]]; then
  echo "usage: $0 <apex-domain>" >&2
  exit 1
fi

OUTDIR="$(dirname "$0")/out"
mkdir -p "$OUTDIR"
RAW="$OUTDIR/${DOMAIN}.subs.raw"
SORTED="$OUTDIR/${DOMAIN}.subs.txt"
: > "$RAW"

UA="recon-passive/1.0"
log() { printf '[*] %s\n' "$*" >&2; }
fetch() { curl -fsS -m 30 -A "$UA" "$@" 2>/dev/null || true; }

# 1) crt.sh — Certificate Transparency logs
log "crt.sh (Certificate Transparency)…"
fetch "https://crt.sh/?q=%25.${DOMAIN}&output=json" \
  | jq -r '.[].name_value' 2>/dev/null \
  | tr '[:upper:]' '[:lower:]' | sed 's/^\*\.//' | tr ',' '\n' >> "$RAW" || true

# 2) CertSpotter — Certificate Transparency
log "CertSpotter…"
fetch "https://api.certspotter.com/v1/issuances?domain=${DOMAIN}&include_subdomains=true&expand=dns_names" \
  | jq -r '.[].dns_names[]?' 2>/dev/null \
  | tr '[:upper:]' '[:lower:]' | sed 's/^\*\.//' >> "$RAW" || true

# 3) AlienVault OTX — passive DNS
log "AlienVault OTX (passive DNS)…"
fetch "https://otx.alienvault.com/api/v1/indicators/domain/${DOMAIN}/passive_dns" \
  | jq -r '.passive_dns[]?.hostname' 2>/dev/null \
  | tr '[:upper:]' '[:lower:]' >> "$RAW" || true

# 4) HackerTarget — host search (rate limited, free tier)
log "HackerTarget…"
fetch "https://api.hackertarget.com/hostsearch/?q=${DOMAIN}" \
  | cut -d, -f1 | tr '[:upper:]' '[:lower:]' >> "$RAW" || true

# 5) RapidDNS — passive subdomain dataset
log "RapidDNS…"
fetch "https://rapiddns.io/subdomain/${DOMAIN}?full=1" \
  | grep -oE "[a-zA-Z0-9._-]+\.${DOMAIN//./\\.}" 2>/dev/null \
  | tr '[:upper:]' '[:lower:]' >> "$RAW" || true

# 6) Wayback Machine — historical hostnames from archived URLs
log "Wayback Machine (CDX)…"
fetch "http://web.archive.org/cdx/search/cdx?url=*.${DOMAIN}/*&output=text&fl=original&collapse=urlkey&limit=20000" \
  | awk -F/ '{print $3}' | cut -d: -f1 | tr '[:upper:]' '[:lower:]' >> "$RAW" || true

# Normalize: keep only in-scope, valid hostnames, dedupe.
grep -E "(^|\.)${DOMAIN//./\\.}$" "$RAW" \
  | grep -vE '[*@ ]' \
  | sort -u > "$SORTED"

COUNT=$(wc -l < "$SORTED" | tr -d ' ')
log "Done. ${COUNT} unique subdomains → $SORTED"
echo "$SORTED"
