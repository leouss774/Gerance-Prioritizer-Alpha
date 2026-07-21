import requests
import json
import re
from datetime import datetime

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CIRCL_URL = "https://cve.circl.lu/api/last"
CACHE_FILE = "cve_cache.json"


# =========================
# CACHE
# =========================
def save_cache(data):
    try:
        with open(CACHE_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except Exception as e:
        print(f"Cache save error: {e}")


def load_cache():
    try:
        with open(CACHE_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


# =========================
# NVD
# =========================
def fetch_from_nvd():
    print("Trying NVD API...")

    params = {"resultsPerPage": 10}

    r = requests.get(NVD_URL, params=params, timeout=15)
    r.raise_for_status()

    data = r.json()
    results = []

    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})

        metrics = cve.get("metrics", {})
        score = None

        try:
            score = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
        except Exception:
            try:
                score = metrics["cvssMetricV30"][0]["cvssData"]["baseScore"]
            except Exception:
                pass

        results.append({
            "id": cve.get("id"),
            "description": cve.get("descriptions", [{}])[0].get("value", ""),
            "cvss": score,
            "severity": None,
            "source": "NVD"
        })

    return results


# =========================
# CIRCL
# =========================
def fetch_from_circl():
    print("Trying CIRCL API...")

    r = requests.get(CIRCL_URL, timeout=15)
    r.raise_for_status()

    data = r.json()
    results = []

    print(f"\n[DEBUG] Total CIRCL items: {len(data)}")
    for item in data:
        print(f"\n[DEBUG] Raw CIRCL item keys: {item.keys()}")
        print(f"[DEBUG] Full item: {json.dumps(item, indent=2)}\n")
        results.append({
            "id": item.get("id"),
            "description": item.get("summary", ""),
            "cvss": item.get("cvss"),
            "severity": None,
            "source": "CIRCL"
        })

    return results


# =========================
# RED HAT CSAF
# =========================
def fetch_from_redhat_csaf(url):
    print("Trying RedHat CSAF...")

    r = requests.get(url, timeout=15)
    r.raise_for_status()

    data = r.json()
    results = []

    for entry in data:
        doc = entry.get("document", {})

        severity = doc.get("aggregate_severity", {}).get("text")
        notes = doc.get("notes", [])

        for v in doc.get("vulnerabilities", []):
            cve_id = v.get("cve")

            description = ""
            cves_found = []

            for note in v.get("notes", []):
                text = note.get("text", "")

                if not description:
                    description = text

                cves_found.extend(re.findall(r"CVE-\d{4}-\d{4,7}", text))

            score = None
            scores = v.get("scores", [])
            if scores:
                score = scores[0].get("cvss_v3", {}).get("baseScore")

            results.append({
                "id": cve_id or (cves_found[0] if cves_found else None),
                "description": description,
                "cvss": score,
                "severity": severity,
                "source": "RedHat CSAF",
                "all_cves": list(set(cves_found))
            })

    return results


# =========================
# MAIN PIPELINE
# =========================
def get_vulnerabilities():
    try:
        data = fetch_from_nvd()
        save_cache(data)
        return data

    except Exception as e:
        print(f"NVD failed: {e}")

    try:
        data = fetch_from_circl()
        save_cache(data)
        return data

    except Exception as e:
        print(f"CIRCL failed: {e}")

    try:
        # example Red Hat CSAF feed URL (you can replace with dynamic one)
        url = "https://security.access.redhat.com/data/csaf/v2/advisories/index.json"
        data = fetch_from_redhat_csaf(url)
        save_cache(data)
        return data

    except Exception as e:
        print(f"RedHat failed: {e}")

    print("Loading cache...")
    return load_cache() or []


# =========================
# DISPLAY
# =========================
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


# =========================
# RUN
# =========================
if __name__ == "__main__":
    print(f"Execution time: {datetime.now()}\n")

    vulnerabilities = get_vulnerabilities()
    display_vulnerabilities(vulnerabilities)