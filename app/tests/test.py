import os
import requests

url = "https://services.nvd.nist.gov/rest/json/cves/2.0/"

headers = {"apiKey": os.getenv("NVD_API_KEY")}

params = {"resultsPerPage": 1}

r = requests.get(url, headers=headers, params=params)

print(r.status_code)
print(r.text[:200])