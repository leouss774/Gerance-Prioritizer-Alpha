import requests

apis = {
    'NVD': 'https://services.nvd.nist.gov/rest/json/cves/2.0',
    'CIRCL': 'https://cve.circl.lu/api/last',
    'EPSS': 'https://api.first.org/data/v1/epss',
    'CISA KEV': 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
    'RedHat CSAF': 'https://security.access.redhat.com/data/csaf/v2/advisories/index.json'
}

def test_apis_status():
    for name, url in apis.items():
        r = requests.get(url, timeout=10)
        assert r.status_code == 200, f"{name} failed with {r.status_code}"