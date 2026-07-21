import requests

def test_kev_connection():
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    response = requests.get(url, timeout=15)
    print(f"Status : {response.status_code}")
    data = response.json()
    kev_ids = {v["cveID"] for v in data["vulnerabilities"]}
    print(f"Total CVE dans KEV : {len(kev_ids)}")

    # Tester quelques CVE connues
    test_cves = ["CVE-2021-44228", "CVE-2024-21732", "CVE-2099-99999"]
    for cve in test_cves:
        status = "✔ DANS KEV" if cve in kev_ids else "✘ absente"
        print(f"  {cve} → {status}")

test_kev_connection()