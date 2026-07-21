"""API test for CSV-backed collection output."""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from fastapi.testclient import TestClient

from app.api.main import app


CSV_CONTENT = """cve_id,title,description,cvss_score,source,severity,published_date,is_malware,is_exploited_active,cwe_ids,affected_packages,epss_score,created_at
CVE-2024-9001,API CSV Vulnerability,Used to verify API output,8.1,NVD,HIGH,2024-01-10T12:00:00Z,false,true,CWE-79,vendor:product,0.84,2024-01-11T08:30:00Z
"""


def test_collection_endpoint_returns_csv_payload(monkeypatch):
    with tempfile.TemporaryDirectory() as temp_dir:
        directory = Path(temp_dir)
        vulnerabilities_path = directory / "vulnerabilities.csv"
        vulnerabilities_path.write_text(CSV_CONTENT, encoding="utf-8")

        monkeypatch.setenv("VULN_COLLECTION_SOURCE", "csv")
        monkeypatch.setenv("VULN_CSV_VULNERABILITIES_PATH", str(vulnerabilities_path))
        monkeypatch.delenv("VULN_CSV_THREAT_INTELLIGENCE_PATH", raising=False)

        monkeypatch.setattr("app.api.main.save_to_database", lambda vulnerabilities, threat_intel: None)

        client = TestClient(app)
        response = client.post("/api/collection/start?include_payload=true")

        assert response.status_code == 200
        payload = response.json()
        assert payload["status"] == "success"
        assert payload["vulnerabilities_collected"] == 1
        assert payload["threat_intel_records"] == 1
        assert payload["vulnerabilities"][0]["id"] == "CVE-2024-9001"
        assert payload["vulnerabilities"][0]["source"] == "NVD"
