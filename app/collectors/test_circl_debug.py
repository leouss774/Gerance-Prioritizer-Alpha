import requests
import json
from datetime import datetime

CIRCL_URL = "https://cve.circl.lu/api/last"

def fetch_from_circl():
    print("Trying CIRCL API...")

    r = requests.get(CIRCL_URL, timeout=15)
    r.raise_for_status()

    data = r.json()
    results = []

    print(f"\n[DEBUG] Total CIRCL items: {len(data)}")
    for idx, item in enumerate(data[:3]):  # Show first 3 items
        print(f"\n[DEBUG] Item #{idx}")
        print(f"[DEBUG] Keys available: {list(item.keys())}")
        print(f"[DEBUG] Full item:\n{json.dumps(item, indent=2)}\n")
        results.append({
            "id": item.get("id"),
            "description": item.get("summary", ""),
            "cvss": item.get("cvss"),
            "severity": None,
            "source": "CIRCL"
        })

    return results

def display_vulnerabilities(vulns):
    if not vulns:
        print("No data available.")
        return

    print("\n=== Latest Vulnerabilities ===\n")

    for v in vulns:
        print(f"CVE ID      : {v.get('id')}")
        print(f"Source      : {v.get('source')}")
        print(f"CVSS Score  : {v.get('cvss', 'N/A')}")
        print(f"Severity    : {v.get('severity', 'N/A')}")
        print(f"Description : {v.get('description', '')[:200]}")
        print("-" * 80)

if __name__ == "__main__":
    print(f"Execution time: {datetime.now()}\n")
    vulnerabilities = fetch_from_circl()
    display_vulnerabilities(vulnerabilities)
