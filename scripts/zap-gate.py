#!/usr/bin/env python3
"""Quality gate DAST : lit le rapport JSON de ZAP et bloque le pipeline
si au moins une alerte de risque High (riskcode 3) est trouvee sur le staging.
Medium / Low : affichees mais non bloquantes. Rapport absent ou illisible = echec."""
import json
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "reports/zap-report.json"
try:
    with open(path) as f:
        data = json.load(f)
except (OSError, ValueError) as e:
    print(f"Rapport ZAP absent ou illisible ({e}) : DAST non realise -> BLOQUE")
    sys.exit(1)

counts = {"3": [], "2": [], "1": [], "0": []}
for site in data.get("site", []):
    for alert in site.get("alerts", []):
        counts.setdefault(str(alert.get("riskcode")), []).append(alert.get("name"))

print(f"ZAP - High : {len(counts['3'])} | Medium : {len(counts['2'])} | "
      f"Low : {len(counts['1'])} | Info : {len(counts['0'])}")
for name in counts["3"]:
    print(f"  [HIGH] {name}")

if counts["3"]:
    print("DAST : alerte High sur le staging -> mise en production BLOQUEE")
    sys.exit(1)
print("DAST : aucune alerte High -> mise en production autorisee")