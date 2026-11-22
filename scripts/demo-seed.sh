#!/usr/bin/env bash
# Fill a running vt-api with demo data (VR-67): three demo accounts and a dozen scans,
# so the web pages (scan list, scan details, correlations, leaderboard) have something to show.
#
# Needs: the API running (`make vt-api`, or the Docker quick start), and curl, jq.
# Only uses the harmless files in tests/sample-files/ (the EICAR test file, small PE/ELF/PNG/ZIP
# samples) plus a generated text file. Nothing is executed.
#
# Run it on a demo or development database: the accounts below use a known password.
# Running it again does nothing if the demo accounts already have scans.
set -euo pipefail
cd "$(dirname "$0")/.."

API_URL="${VT_API_URL:-http://localhost:9001}"
PASSWORD="${DEMO_PASSWORD:-demo-passphrase-2026}"
SAMPLES="tests/sample-files"

for tool in curl jq; do
    command -v "$tool" >/dev/null 2>&1 || { echo "ERROR: '$tool' is required (apt install curl jq)" >&2; exit 1; }
done
curl -sf -m 5 "$API_URL/health" >/dev/null || { echo "ERROR: vt-api not reachable at $API_URL (run 'make vt-api')" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# A harmless text file with a URL and an IP address in it: reported as suspicious strings.
cat > "$WORK/meeting-notes.txt" <<'EOF'
Project meeting notes
- Demo build: https://downloads.example.com/vt-desktop/latest
- Staging API on 203.0.113.42, port 9001
- Next review on Friday
EOF

# Register an account (an existing one is fine) and print its token. $1 = name, $2 = e-mail.
login() {
    local name="$1" email="$2" code
    code="$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' \
        -d "$(jq -n --arg n "$name" --arg e "$email" --arg p "$PASSWORD" '{name:$n, email:$e, password:$p}')" \
        "$API_URL/auth/register")"
    case "$code" in
        201) echo "  created  $email" >&2 ;;
        409) echo "  exists   $email" >&2 ;;
        *) echo "ERROR: registering $email returned HTTP $code" >&2; exit 1 ;;
    esac
    curl -sf -H 'Content-Type: application/json' \
        -d "$(jq -n --arg e "$email" --arg p "$PASSWORD" '{email:$e, password:$p}')" \
        "$API_URL/auth/login" | jq -er .token \
        || { echo "ERROR: cannot log in as $email (was it created with another password?)" >&2; exit 1; }
}

# Upload one file. $1 = token ("" = anonymous), $2 = path, $3 = name to send ("" = keep), $4 = who.
upload() {
    local token="$1" path="$2" name="${3:-$(basename "$2")}" auth=() out
    [ -n "$token" ] && auth=(-H "Authorization: Bearer $token")
    out="$(curl -sf "${auth[@]}" -F "file=@$path;filename=$name" "$API_URL/scans/upload")" \
        || { echo "ERROR: upload of $name failed" >&2; exit 1; }
    printf '  %-8s %-20s (%s)\n' "$(echo "$out" | jq -r .severity.level)" "$(echo "$out" | jq -r .file_name)" "${4:-anonymous}"
}

echo "==> Demo accounts on $API_URL"
alice="$(login "Alice Martin" alice@demo.example)"
bob="$(login "Bob Durand" bob@demo.example)"
chloe="$(login "Chloé Bernard" chloe@demo.example)"

already="$(curl -sf -o /dev/null -D - -H "Authorization: Bearer $alice" "$API_URL/scans?mine=true&limit=1" \
    | tr -d '\r' | awk -F': ' 'tolower($1)=="x-total-count"{print $2}')"
if [ "${already:-0}" -gt 0 ]; then
    echo "==> The demo accounts already have scans: nothing to do."
    exit 0
fi

echo "==> Uploading demo scans"
upload "$alice" "$SAMPLES/eicar.com"         ""                  alice
upload "$alice" "$SAMPLES/sample.exe"        "setup-tool.exe"    alice
upload "$alice" "$SAMPLES/sample.zip"        "invoices-2026.zip" alice
upload "$alice" "$WORK/meeting-notes.txt"    ""                  alice
upload "$bob"   "$SAMPLES/Legit-Program.com" ""                  bob
upload "$bob"   "$SAMPLES/sample.elf"        "backup-agent"      bob
upload "$bob"   "$SAMPLES/sample.png"        "logo.png"          bob
upload "$bob"   "$SAMPLES/sample.exe"        ""                  bob
upload "$chloe" "$SAMPLES/eicar.com"         "free-game.com"     chloe
upload "$chloe" "$WORK/meeting-notes.txt"    "notes-copy.txt"    chloe
upload ""       "$SAMPLES/sample.png"        "screenshot.png"
upload ""       "$SAMPLES/eicar.com"         "eicar-test.com"

echo "==> Done. Log in on the web app as alice@demo.example, bob@demo.example or chloe@demo.example"
echo "    (password: \$DEMO_PASSWORD, default demo-passphrase-2026)."
