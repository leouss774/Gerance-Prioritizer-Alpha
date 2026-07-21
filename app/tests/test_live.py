"""
Live integration test for VulnerabilityCollector.

Before running:
    pip install feedparser requests
    set NVD_API_KEY="aebb755a-c577-4c0e-9e52-a55cc6a2a3ca"
    set VULN_COLLECTOR_USER_AGENT="vuln-risk-demo/1.0 (contact: meftehoussema69@gmail.com)"

Run:
    python3 test_live.py
"""
import sys
import os

# Adjust if your project root differs
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.collectors.unified_collector import VulnerabilityCollector

collector = VulnerabilityCollector()

print("NVD_API_KEY set:", bool(collector.nvd_api_key))
print("User-Agent:", collector.headers["User-Agent"])
print()

print("=" * 60)
print("LIVE TEST 1: NVD (5 results)")
print("=" * 60)
nvd_vulns = collector.fetch_from_nvd(limit=5)
for v in nvd_vulns[:3]:
    print(f"  {v.id} | CVSS: {v.cvss_score} | severity: {v.severity} | published: {v.published_date}")
print(f"Total: {len(nvd_vulns)}\n")

print("=" * 60)
print("LIVE TEST 2: CIRCL (5 results)")
print("=" * 60)
circl_vulns = collector.fetch_from_circl(limit=5)
for v in circl_vulns[:3]:
    print(f"  {v.id} | CVSS: {v.cvss_score} | severity: {v.severity} | published: {v.published_date}")
print(f"Total: {len(circl_vulns)}\n")

print("=" * 60)
print("LIVE TEST 3: EPSS scores")
print("=" * 60)
all_cve_ids = [v.id for v in (nvd_vulns + circl_vulns) if v.id and v.id.startswith("CVE-")]
if all_cve_ids:
    epss_scores = collector.fetch_epss_scores(all_cve_ids)
    for cve_id, score in list(epss_scores.items())[:5]:
        print(f"  {cve_id}: {score}")
else:
    print("  No CVE IDs collected yet to test EPSS against.")
print()

print("=" * 60)
print("LIVE TEST 4: CISA KEV list")
print("=" * 60)
kev_set = collector.fetch_kev_list()
print(f"  Total KEV entries: {len(kev_set)}")
overlap = [cid for cid in all_cve_ids if cid in kev_set]
print(f"  Of our fetched CVEs, {len(overlap)} are in the KEV list: {overlap}\n")

print("=" * 60)
print("LIVE TEST 5: Full collect_all() pipeline")
print("=" * 60)
vulns, threat_intel = collector.collect_all(nvd_limit=5, circl_limit=5)
print(f"  Unique vulnerabilities: {len(vulns)}")
print(f"  Threat intel records: {len(threat_intel)}")
for vuln_id, ti in list(threat_intel.items())[:3]:
    print(f"  {vuln_id}: exploited={ti.is_exploited}, epss={ti.epss_score}")

print("\nDONE — if all sections above returned data, the pipeline is working end to end.")