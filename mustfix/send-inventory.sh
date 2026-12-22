#!/bin/sh

# Send this machine's installed-package list to a must-fix server and print the
# must-fix report it returns. Copy this file to any Debian/Ubuntu/Raspberry Pi OS host.
#
#   export MUSTFIX_URL=http://<must-fix-server>:8090   # https:// if the server has a certificate
#   export MUSTFIX_TOKEN=<LAN_TOKEN from the server's .env>
#   ./send-inventory.sh                 # Markdown report
#   ./send-inventory.sh --json          # JSON report
#   ./send-inventory.sh --sbom sbom.json
#       (any other OS: make an SBOM first, e.g. trivy rootfs / --format cyclonedx -o sbom.json)
#
# The list is also stored on the server, so this host is included in its daily report.

# Stop at the first failing command or unset variable. The server URL and token are required.

set -eu
URL="${MUSTFIX_URL:?set MUSTFIX_URL, e.g. http://my-server:8090}"
TOKEN="${MUSTFIX_TOKEN:?set MUSTFIX_TOKEN to the LAN_TOKEN from the server's .env}"
FORMAT=md
SBOM=""

# Options: --json asks for the report as JSON; --sbom <file> sends that SBOM instead of the
# package list.

while [ $# -gt 0 ]; do
  case "$1" in
    --json) FORMAT=json ;;
    --sbom) SBOM="${2:?--sbom needs a file}"; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

# The short host name identifies this machine on the server, where its list is stored under that
# name; the server accepts only letters, digits, '.', '_' and '-'.

HOST="$(hostname -s)"

# An SBOM is sent as it is.

if [ -n "$SBOM" ]; then
  exec curl -sS -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
    --data-binary "@$SBOM" "$URL/v1/must-fix/$HOST?format=$FORMAT"
fi

# Otherwise the package list comes from dpkg-query, which only Debian-based systems have.

if ! command -v dpkg-query >/dev/null 2>&1; then
  echo "dpkg-query not found. Create an SBOM and use --sbom (see the top of this script)." >&2
  exit 1
fi

# The OS ID and version come from /etc/os-release, read in subshells so its variables stay out of
# this script.

OS_ID="$(. /etc/os-release && echo "$ID")"
OS_VERSION="$(. /etc/os-release && echo "${VERSION_ID:-}")"

# The dpkg inventory format the server expects: key=value header lines, a '---' line, then one
# tab-separated line per package with its name, version, architecture, source package and status
# (the server keeps only installed packages).

{
  printf 'format=dpkg-v1\nhost=%s\nos_id=%s\nos_version=%s\n---\n' "$HOST" "$OS_ID" "$OS_VERSION"
  dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${Source}\t${Status}\n'
} | curl -sS -H "Authorization: Bearer $TOKEN" -H "Content-Type: text/plain" \
    --data-binary @- "$URL/v1/must-fix/$HOST?format=$FORMAT"
