"""Unit tests for the CSV vulnerability collector."""

from __future__ import annotations

import tempfile
import unittest
import os
import sys
from pathlib import Path


sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from app.collectors.csv_collector import CSVCollectorError, CSVVulnerabilityCollector
from app.models.schemas import SeverityLevel, ThreatIntelligence, Vulnerability, VulnerabilitySource


VULNERABILITIES_CSV = """cve_id,title,description,cvss_score,cvss_vector,severity,source,published_date,is_malware,is_exploited_active,cwe_ids,affected_packages,epss_score,created_at
CVE-2024-0001,Test Vulnerability,First test vulnerability,7.5,CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H,HIGH,NVD,2024-01-01T10:00:00Z,true,false,CWE-79|CWE-89,vendor-a:product-a|vendor-b:product-b,0.71,2024-01-02T09:00:00Z
CVE-2024-0001,Duplicate Vulnerability,Duplicate row should be ignored,9.0,,CRITICAL,NVD,2024-01-03T10:00:00Z,false,false,,,
CVE-2024-0002,Second Vulnerability,Second test vulnerability,,,,CIRCL,,,,,,,
"""

THREAT_INTEL_CSV = """vulnerability_id,is_exploited,epss_score,trend
CVE-2024-0001,true,0.91,trending_up
"""


class TestCSVVulnerabilityCollector(unittest.TestCase):
    def _write_file(self, directory: Path, name: str, content: str) -> Path:
        path = directory / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_collect_all_returns_pydantic_models_and_deduplicates(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            vulnerabilities_path = self._write_file(directory, "vulnerabilities.csv", VULNERABILITIES_CSV)
            threat_intelligence_path = self._write_file(directory, "threat.csv", THREAT_INTEL_CSV)

            collector = CSVVulnerabilityCollector(
                vulnerabilities_path=str(vulnerabilities_path),
                threat_intelligence_path=str(threat_intelligence_path),
            )

            vulnerabilities, threat_intel = collector.collect_all()

            self.assertEqual(len(vulnerabilities), 2)
            self.assertIsInstance(vulnerabilities[0], Vulnerability)
            self.assertIsInstance(threat_intel["CVE-2024-0001"], ThreatIntelligence)
            self.assertEqual(vulnerabilities[0].id, "CVE-2024-0001")
            self.assertEqual(vulnerabilities[0].source, VulnerabilitySource.NVD)
            self.assertEqual(vulnerabilities[0].severity, SeverityLevel.HIGH)
            self.assertEqual(vulnerabilities[0].cwe_ids, ["CWE-79", "CWE-89"])
            self.assertEqual(
                vulnerabilities[0].affected_packages,
                [
                    {"vendor": "vendor-a", "product": "product-a"},
                    {"vendor": "vendor-b", "product": "product-b"},
                ],
            )
            self.assertTrue(threat_intel["CVE-2024-0001"].is_exploited)
            self.assertAlmostEqual(threat_intel["CVE-2024-0001"].epss_score, 0.91)
            self.assertIn("CVE-2024-0002", threat_intel)

    def test_load_vulnerabilities_rejects_missing_required_columns(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            path = self._write_file(
                directory,
                "invalid.csv",
                "cve_id,description,source\nCVE-2024-0003,Missing title,NVD\n",
            )

            collector = CSVVulnerabilityCollector(vulnerabilities_path=str(path))

            with self.assertRaises(CSVCollectorError):
                collector.load_vulnerabilities()

    def test_load_vulnerabilities_rejects_invalid_values(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            path = self._write_file(
                directory,
                "invalid_values.csv",
                "cve_id,title,description,cvss_score,source\nCVE-2024-0004,Bad score,Bad score row,not-a-number,NVD\n",
            )

            collector = CSVVulnerabilityCollector(vulnerabilities_path=str(path))

            with self.assertRaises(CSVCollectorError):
                collector.load_vulnerabilities()

    def test_collect_all_raises_for_missing_file(self):
        collector = CSVVulnerabilityCollector(vulnerabilities_path="d:/does/not/exist.csv")

        with self.assertRaises(CSVCollectorError):
            collector.load_vulnerabilities()

    def test_empty_csv_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = Path(temp_dir)
            path = self._write_file(directory, "empty.csv", "")

            collector = CSVVulnerabilityCollector(vulnerabilities_path=str(path))

            with self.assertRaises(CSVCollectorError):
                collector.load_vulnerabilities()
