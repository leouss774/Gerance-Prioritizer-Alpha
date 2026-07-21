"""
Unified Vulnerability Collector
Integrates: NVD, CIRCL, EPSS, KEV
Week 2 - Technical Architecture
"""

import os
import requests
import json
import re
try:
    import feedparser  # pip install feedparser
except ImportError:
    feedparser = None
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple
import sqlite3

from app.models.schemas import Vulnerability, ThreatIntelligence
from app.models.database import get_db_connection


class VulnerabilityCollector:
    """Collect and normalize vulnerability data from multiple sources"""

    def __init__(self):
        self.nvd_url = "https://services.nvd.nist.gov/rest/json/cves/2.0/"
        self.circl_feed_url = "https://vulnerability.circl.lu/recent/cvelistv5.atom"
        self.circl_cve_url = "https://vulnerability.circl.lu/api/cve"
        self.epss_url = "https://api.first.org/data/v1/epss"
        self.kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        self.redhat_url = "https://security.access.redhat.com/data/csaf/v2/advisories/index.json"

        self.timeout = 30
        self.cache_file = "cve_cache.json"

        # Shared identifying header for all outbound requests.
        # Set VULN_COLLECTOR_USER_AGENT env var to override.
        self.headers = {
            "User-Agent": os.environ.get(
                "VULN_COLLECTOR_USER_AGENT",
                "vuln-risk-demo/1.0 (contact: meftehoussema69@gmail.com)"
            )
        }

        # NVD API key — set NVD_API_KEY env var rather than hardcoding it.
        # Without a key: ~5 requests/30s. With a key: ~50 requests/30s.
        self.nvd_api_key = os.environ.get("NVD_API_KEY")
        self.nvd_headers = dict(self.headers)
        if self.nvd_api_key:
            self.nvd_headers["apiKey"] = self.nvd_api_key

    # ========================
    # NVD COLLECTION
    # ========================
    def fetch_from_nvd(self, limit: int = 10) -> List[Vulnerability]:
        """Fetch from NVD API"""
        print(" Fetching from NVD...")
        try:
            params = {"resultsPerPage": limit}
            r = requests.get(
                self.nvd_url,
                params=params,
                headers=self.nvd_headers,
                timeout=self.timeout
            )
            r.raise_for_status()

            data = r.json()
            vulnerabilities = []

            for item in data.get("vulnerabilities", []):
                cve = item.get("cve", {})
                metrics = cve.get("metrics", {})
                score = None
                severity = None

                try:
                    metric_block = metrics["cvssMetricV31"][0]["cvssData"]
                    score = metric_block["baseScore"]
                    severity = metric_block.get("baseSeverity")
                except Exception:
                    try:
                        metric_block = metrics["cvssMetricV30"][0]["cvssData"]
                        score = metric_block["baseScore"]
                        severity = metric_block.get("baseSeverity")
                    except Exception:
                        pass

                vuln = Vulnerability(
                    cve_id=cve.get("id"),
                    id=cve.get("id"),
                    title=cve.get("id", "Unknown"),
                    description=cve.get("descriptions", [{}])[0].get("value", ""),
                    cvss_score=score,
                    source="NVD",
                    is_malware=False,
                    is_exploited_active=False,
                    cwe_ids=self._extract_cwe_ids_nvd(cve),
                    affected_packages=[],
                    severity=severity,
                    published_date=self._parse_date(cve.get("published")),
                    created_at=datetime.now()
                )
                vulnerabilities.append(vuln)

            print(f"   Got {len(vulnerabilities)} vulnerabilities from NVD")
            return vulnerabilities
        except Exception as e:
            print(f"   NVD failed: {e}")
            return []

    # ========================
    # CIRCL COLLECTION (Vulnerability-Lookup)
    # ========================
    def fetch_from_circl(self, limit: int = 30) -> List[Vulnerability]:
        """Fetch recent CVEs from CIRCL's Vulnerability-Lookup service"""
        print(" Fetching from CIRCL (Vulnerability-Lookup)...")
        try:
            # Step 1: get recent CVE IDs from the Atom feed (cvelistv5 source)
            cve_ids = self._read_circl_feed_cve_ids(limit)

            # Step 2: fetch full details for each CVE
            vulnerabilities = []
            for cve_id in cve_ids:
                r = requests.get(
                    f"{self.circl_cve_url}/{cve_id}",
                    timeout=self.timeout,
                    headers=self.headers
                )
                if r.status_code != 200:
                    continue
                item = r.json()

                cna = item.get("containers", {}).get("cna", {})
                description = ""
                if cna.get("descriptions"):
                    description = cna["descriptions"][0].get("value", "")

                vuln = Vulnerability(
                    cve_id=cve_id,
                    id=cve_id,
                    title=cve_id,
                    description=description,
                    cvss_score=self._extract_cvss(cna),
                    severity=self._extract_severity(cna),
                    source="CIRCL",
                    is_malware=False,
                    is_exploited_active=False,
                    cwe_ids=self._extract_cwe_ids_circl(cna),
                    affected_packages=self._extract_affected_packages(cna),
                    published_date=self._parse_date(
                        item.get("cveMetadata", {}).get("datePublished")
                    ),
                    created_at=datetime.now()
                )
                vulnerabilities.append(vuln)

            print(f"   Got {len(vulnerabilities)} vulnerabilities from CIRCL")
            return vulnerabilities
        except Exception as e:
            print(f"   CIRCL failed: {e}")
            return []

    # ========================
    # THREAT INTELLIGENCE COLLECTION
    # ========================
    def fetch_epss_scores(self, cve_ids: List[str]) -> Dict[str, Optional[float]]:
        """Fetch EPSS scores for CVEs"""
        print(" Fetching EPSS scores...")
        epss_data = {}

        # EPSS supports comma-separated CVE IDs in one call — batch instead
        # of one request per CVE.
        batch_size = 50
        for i in range(0, len(cve_ids), batch_size):
            batch = cve_ids[i:i + batch_size]
            try:
                params = {"cve": ",".join(batch)}
                r = requests.get(
                    self.epss_url,
                    params=params,
                    headers=self.headers,
                    timeout=self.timeout
                )
                r.raise_for_status()

                response_data = r.json()
                for record in response_data.get("data", []):
                    epss_data[record["cve"]] = float(record["epss"])
            except Exception:
                for cve_id in batch:
                    epss_data.setdefault(cve_id, None)

        scored = len([v for v in epss_data.values() if v is not None])
        print(f"   Got EPSS scores for {scored}/{len(cve_ids)} CVEs")
        return epss_data

    def fetch_kev_list(self) -> set:
        """Fetch list of known exploited vulnerabilities"""
        print(" Fetching KEV list...")
        try:
            r = requests.get(
                self.kev_url,
                headers=self.headers,
                timeout=self.timeout
            )
            r.raise_for_status()

            data = r.json()
            kev_ids = {v["cveID"] for v in data.get("vulnerabilities", [])}

            print(f"   Got {len(kev_ids)} known exploited vulnerabilities")
            return kev_ids
        except Exception as e:
            print(f"   KEV fetch failed: {e}")
            return set()

    # ========================
    # DATA INTEGRATION
    # ========================
    def collect_all(self, nvd_limit: int = 10, circl_limit: int = 30) -> Tuple[List[Vulnerability], Dict[str, ThreatIntelligence]]:
        """
        Collect from all sources and integrate data

        Returns:
            Tuple of (vulnerabilities, threat_intel_dict)
        """
        print("\n Starting vulnerability collection...\n")

        vulnerabilities = []
        vulnerabilities.extend(self.fetch_from_nvd(nvd_limit))
        vulnerabilities.extend(self.fetch_from_circl(circl_limit))

        # Remove duplicates (keep first occurrence)
        seen = set()
        unique_vulns = []
        for vuln in vulnerabilities:
            if vuln.id not in seen:
                unique_vulns.append(vuln)
                seen.add(vuln.id)

        print(f"\n Total unique vulnerabilities: {len(unique_vulns)}")

        # Collect threat intelligence
        cve_ids = [v.id for v in unique_vulns if v.id.startswith("CVE-")]
        epss_scores = self.fetch_epss_scores(cve_ids)
        kev_list = self.fetch_kev_list()

        threat_intel = {}
        for vuln in unique_vulns:
            threat_intel[vuln.id] = ThreatIntelligence(
                vulnerability_id=vuln.id,
                is_exploited=vuln.id in kev_list,
                epss_score=epss_scores.get(vuln.id) if vuln.id.startswith("CVE-") else None,
                trend="stable"
            )

        print(f" Collection complete: {len(unique_vulns)} vulnerabilities, {len(threat_intel)} threat intel records\n")

        return unique_vulns, threat_intel

    # ========================
    # HELPERS
    # ========================
    def _parse_date(self, date_str: Optional[str]) -> Optional[datetime]:
        """Parse ISO datetime string"""
        if not date_str:
            return None
        try:
            return datetime.fromisoformat(date_str.replace("Z", "+00:00"))
        except Exception:
            return None

    def _extract_cvss(self, cna: Dict) -> Optional[float]:
        """Extract a CVSS base score from a CVE 5.0 'cna' container"""
        metrics = cna.get("metrics", [])
        for metric in metrics:
            for key in ("cvssV3_1", "cvssV3_0", "cvssV2_0"):
                if key in metric:
                    return metric[key].get("baseScore")
        return None

    def _extract_severity(self, cna: Dict) -> Optional[str]:
        """Extract CVSS base severity from a CVE 5.0 'cna' container"""
        metrics = cna.get("metrics", [])
        for metric in metrics:
            for key in ("cvssV3_1", "cvssV3_0"):
                if key in metric:
                    return metric[key].get("baseSeverity")
        return None

    def _extract_cwe_ids_circl(self, cna: Dict) -> List[str]:
        """Extract CWE IDs from a CVE 5.0 'cna' container"""
        cwe_ids = []
        for problem_type in cna.get("problemTypes", []):
            for desc in problem_type.get("descriptions", []):
                cwe_id = desc.get("cweId")
                if cwe_id:
                    cwe_ids.append(cwe_id)
        return cwe_ids

    def _extract_cwe_ids_nvd(self, cve: Dict) -> List[str]:
        """Extract CWE IDs from an NVD CVE record"""
        cwe_ids = []
        for weakness in cve.get("weaknesses", []):
            for desc in weakness.get("description", []):
                cwe_id = desc.get("value")
                if cwe_id and cwe_id.startswith("CWE-"):
                    cwe_ids.append(cwe_id)
        return cwe_ids

    def _extract_affected_packages(self, cna: Dict) -> List[Dict[str, str]]:
        """Extract affected vendor/product pairs from a CVE 5.0 'cna' container"""
        packages: List[Dict[str, str]] = []
        for affected in cna.get("affected", []):
            vendor = affected.get("vendor", "")
            product = affected.get("product", "")
            if vendor or product:
                packages.append({"vendor": vendor, "product": product})
        return packages

    def _extract_severity_from_details(self, details: str) -> Optional[str]:
        """Extract severity from malware details (CIRCL malware advisories)"""
        if "fully compromised" in details.lower():
            return "CRITICAL"
        elif "malicious" in details.lower():
            return "HIGH"
        return None

    def _read_circl_feed_cve_ids(self, limit: int) -> List[str]:
        """Read CVE IDs from the CIRCL Atom feed using feedparser when available.

        Falls back to the standard library so live collection still works when the
        optional feedparser dependency is not installed.
        """

        if feedparser is not None:
            feed = feedparser.parse(self.circl_feed_url)
            cve_ids = []
            for entry in feed.entries[:limit]:
                cve_id = getattr(entry, "title", "").upper()
                if cve_id.startswith("CVE-"):
                    cve_ids.append(cve_id)
            return cve_ids

        response = requests.get(self.circl_feed_url, timeout=self.timeout, headers=self.headers)
        response.raise_for_status()

        root = ET.fromstring(response.text)
        namespace = {"atom": "http://www.w3.org/2005/Atom"}
        cve_ids: List[str] = []

        for entry in root.findall("atom:entry", namespace)[:limit]:
            title = (entry.findtext("atom:title", default="", namespaces=namespace) or "").upper()
            if title.startswith("CVE-"):
                cve_ids.append(title)

        return cve_ids


def save_to_database(vulnerabilities: List[Vulnerability], threat_intel: Dict[str, ThreatIntelligence]):
    """Save collected data to SQLite database"""
    print(" Saving to database...")
    conn = get_db_connection()
    cursor = conn.cursor()

    try:
        for vuln in vulnerabilities:
            cursor.execute("""
                INSERT OR REPLACE INTO vulnerabilities
                (id, title, description, cvss_score, severity, source, published_date, is_malware, cwe_ids)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                vuln.id,
                vuln.title,
                vuln.description,
                vuln.cvss_score,
                vuln.severity,
                vuln.source,
                vuln.published_date,
                vuln.is_malware,
                json.dumps(vuln.cwe_ids) if vuln.cwe_ids else None
            ))

        for ti in threat_intel.values():
            cursor.execute("""
                INSERT OR REPLACE INTO threat_intelligence
                (vulnerability_id, is_exploited, epss_score, trend)
                VALUES (?, ?, ?, ?)
            """, (
                ti.vulnerability_id,
                ti.is_exploited,
                ti.epss_score,
                ti.trend
            ))

        conn.commit()
        print(f"   Saved {len(vulnerabilities)} vulnerabilities and {len(threat_intel)} threat intel records")
    except Exception as e:
        print(f"   Database save failed: {e}")
        conn.rollback()
    finally:
        conn.close()