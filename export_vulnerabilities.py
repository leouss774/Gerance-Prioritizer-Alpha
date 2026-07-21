"""
export_vulnerabilities.py
Step 1 of the prioritization pipeline.

Reuses the existing VulnerabilityCollector (NVD, CIRCL, EPSS, KEV) and
writes its output to CSV instead of SQLite, so it can feed risk_scorer.py.

Run from project root:
    python export_vulnerabilities.py --nvd-limit 50 --circl-limit 50
"""

import argparse
import csv
import json
import sys
import os
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from app.collectors.unified_collector import VulnerabilityCollector


VULN_FIELDS = [
    "cve_id",
    "title",
    "description",
    "cvss_score",
    "cvss_vector",
    "severity",
    "source",
    "published_date",
    "is_malware",
    "is_exploited_active",
    "cwe_ids",
    "affected_packages",
    "epss_score",
    "created_at",
]

THREAT_INTEL_FIELDS = [
    "vulnerability_id", "is_exploited", "epss_score", "trend"
]


def export(nvd_limit: int, circl_limit: int, out_dir: str):
    collector = VulnerabilityCollector()
    vulnerabilities, threat_intel = collector.collect_all(
        nvd_limit=nvd_limit, circl_limit=circl_limit
    )

    os.makedirs(out_dir, exist_ok=True)
    vuln_path = os.path.join(out_dir, "vulnerabilities_sample.csv")
    ti_path = os.path.join(out_dir, "threat_intelligence_sample.csv")

    def _serialize_list(items):
        return "|".join(items or [])

    def _serialize_packages(items):
        packages = []
        for package in items or []:
            vendor = (package or {}).get("vendor", "").strip()
            product = (package or {}).get("product", "").strip()
            if vendor and product:
                packages.append(f"{vendor}:{product}")
            elif vendor:
                packages.append(vendor)
            elif product:
                packages.append(product)
        return "|".join(packages)

    with open(vuln_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=VULN_FIELDS)
        writer.writeheader()
        for v in vulnerabilities:
            writer.writerow({
                "cve_id": v.id,
                "title": v.title,
                "description": (v.description or "").replace("\n", " ")[:1000],
                "cvss_score": v.cvss_score if v.cvss_score is not None else "",
                "cvss_vector": getattr(v, "cvss_vector", "") or "",
                "severity": getattr(v.severity, "value", v.severity) or "",
                "source": getattr(v.source, "value", v.source) or "",
                "published_date": v.published_date.isoformat() if v.published_date else "",
                "is_malware": bool(getattr(v, "is_malware", False)),
                "is_exploited_active": bool(getattr(v, "is_exploited_active", False)),
                "cwe_ids": _serialize_list(v.cwe_ids),
                "affected_packages": _serialize_packages(v.affected_packages),
                "epss_score": v.epss_score if v.epss_score is not None else "",
                "created_at": v.created_at.isoformat() if getattr(v, "created_at", None) else datetime.now().isoformat(),
            })

    with open(ti_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=THREAT_INTEL_FIELDS)
        writer.writeheader()
        for cve_id, ti in threat_intel.items():
            writer.writerow({
                "vulnerability_id": cve_id,
                "is_exploited": ti.is_exploited,
                "epss_score": ti.epss_score if ti.epss_score is not None else "",
                "trend": ti.trend,
            })

    print(f"Wrote {len(vulnerabilities)} rows -> {vuln_path}")
    print(f"Wrote {len(threat_intel)} rows -> {ti_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--nvd-limit", type=int, default=20)
    parser.add_argument("--circl-limit", type=int, default=20)
    parser.add_argument("--out-dir", default=os.path.join(os.path.dirname(__file__), "data"))
    args = parser.parse_args()

    export(args.nvd_limit, args.circl_limit, args.out_dir)