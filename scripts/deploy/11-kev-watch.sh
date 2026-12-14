#!/usr/bin/env bash
# scripts/deploy/11-kev-watch.sh
#
# CISA Known Exploited Vulnerabilities catalog watcher. Fetches the
# published KEV JSON, filters on tech used in this stack, and reports
# any hits. Exits non-zero if new matches found since last run (so it
# can be used as a cron with alerting).
#
# Compliance: SI-5 (security alerts), SI-2 (flaw remediation)

source "$(dirname "$0")/lib/common.sh"

KEV_URL="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
LAST_SEEN_FILE="$(dirname "$0")/.kev-last-seen.txt"
TMP_KEV="/tmp/kev-$(date +%Y%m%d).json"

# Tech used in this stack — add to this list as the stack grows.
# These patterns are matched case-insensitively against vendor + product
# fields of each KEV entry.
STACK_KEYWORDS=(
    "vite"
    "node.js"
    "nodejs"
    "python"
    "postgres"
    "postgresql"
    "terraform"
    "cloudflare"
    "aws lambda"
    "amazon web services"
    "api gateway"
    "authlib"
    "cryptography"
    "openssl"
    "boto"
    "psycopg"
    "react"
    "cognito"
    "cloudfront"
    "cloudwatch"
    "github actions"
    "pyjwt"
    "requests"
    "urllib"
    "yaml"
    "jinja"
)

banner "CISA KEV CATALOG WATCH"

step "Fetching KEV catalog"
if ! curl -sSfL --max-time 30 "$KEV_URL" -o "$TMP_KEV"; then
    err "Failed to fetch KEV catalog from $KEV_URL"
    exit 2
fi

catalog_version=$(python3 -c "import json; print(json.load(open('$TMP_KEV')).get('catalogVersion','unknown'))")
total=$(python3 -c "import json; print(json.load(open('$TMP_KEV')).get('count',0))")
ok "KEV catalog version: $catalog_version, $total total entries"

step "Filtering on stack keywords"
python3 <<PYEOF
import json

with open("$TMP_KEV") as f:
    kev = json.load(f)

keywords = [
$(for kw in "${STACK_KEYWORDS[@]}"; do echo "    \"$kw\","; done)
]

hits = []
for v in kev.get("vulnerabilities", []):
    haystack = " ".join([
        v.get("vendorProject", ""),
        v.get("product", ""),
        v.get("vulnerabilityName", ""),
        v.get("shortDescription", ""),
    ]).lower()
    for kw in keywords:
        if kw.lower() in haystack:
            hits.append({
                "cve": v.get("cveID"),
                "vendor": v.get("vendorProject"),
                "product": v.get("product"),
                "date_added": v.get("dateAdded"),
                "due_date": v.get("dueDate"),
                "ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
                "matched_keyword": kw,
            })
            break

# Dedup by CVE
seen = set()
unique = []
for h in hits:
    if h["cve"] not in seen:
        seen.add(h["cve"])
        unique.append(h)

# Load last seen
try:
    with open("$LAST_SEEN_FILE") as f:
        last_seen = set(line.strip() for line in f if line.strip())
except FileNotFoundError:
    last_seen = set()

current_cves = {h["cve"] for h in unique}
new_cves = current_cves - last_seen

print(f"\nTotal stack-relevant KEV entries: {len(unique)}")
print(f"New since last run: {len(new_cves)}")
print()

if unique:
    print(f"{'CVE':<20}{'Vendor':<25}{'Product':<30}{'Added':<12}{'Due':<12}{'KW':<20}")
    print("-" * 119)
    for h in sorted(unique, key=lambda x: x.get("date_added",""), reverse=True):
        marker = " NEW" if h["cve"] in new_cves else "    "
        print(f"{h['cve']:<20}{h['vendor'][:24]:<25}{h['product'][:29]:<30}{h['date_added'][:10]:<12}{h['due_date'][:10]:<12}{h['matched_keyword'][:19]:<20}{marker}")

# Write current list for next run
with open("$LAST_SEEN_FILE", "w") as f:
    for cve in sorted(current_cves):
        f.write(cve + "\n")

import sys
sys.exit(1 if new_cves else 0)
PYEOF
rc=$?

echo >&2
if [[ $rc -eq 0 ]]; then
    ok "No new stack-relevant KEV entries since last run"
elif [[ $rc -eq 1 ]]; then
    warn "NEW stack-relevant KEV entries found — review and triage per runbook"
    exit 1
else
    err "Unexpected error ($rc)"
    exit $rc
fi
