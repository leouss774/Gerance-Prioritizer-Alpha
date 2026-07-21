import requests

def test_epss_connection():
    cves = ["CVE-2021-44228", "CVE-2024-21732", "CVE-2022-30190"]
    for cve in cves:
        url = f"https://api.first.org/data/v1/epss?cve={cve}"
        response = requests.get(url, timeout=10)
        print(f"Status : {response.status_code}")
        data = response.json()
        if data["data"]:
            item = data["data"][0]
            print(f"{item['cve']} → EPSS : {float(item['epss']):.4f}")
        else:
            print(f"{cve} → not found")

test_epss_connection()