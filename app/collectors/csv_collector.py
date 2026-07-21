"""CSV-based vulnerability ingestion.

This module mirrors the existing collector contract by returning the same
Pydantic models used by the SQLite-backed implementation.
"""

from __future__ import annotations

import csv
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from app.models.schemas import SeverityLevel, ThreatIntelligence, Vulnerability, VulnerabilitySource


class CSVCollectorError(ValueError):
    """Raised when a CSV file cannot be parsed into valid records."""


class CSVVulnerabilityCollector:
    """Load vulnerability and threat-intelligence data from CSV files."""

    def __init__(self, vulnerabilities_path: str, threat_intelligence_path: Optional[str] = None):
        self.vulnerabilities_path = Path(vulnerabilities_path)
        self.threat_intelligence_path = Path(threat_intelligence_path) if threat_intelligence_path else None

    def collect_all(self) -> Tuple[List[Vulnerability], Dict[str, ThreatIntelligence]]:
        """Load, validate, and return the same output contract as the SQLite collector."""

        vulnerabilities = self.load_vulnerabilities()
        threat_intel = self.load_threat_intelligence(vulnerabilities)
        return vulnerabilities, threat_intel

    def load_vulnerabilities(self) -> List[Vulnerability]:
        """Load vulnerability rows and validate each one through the existing Pydantic model."""

        rows = self._read_csv(self.vulnerabilities_path)
        vulnerabilities: List[Vulnerability] = []
        seen_ids = set()

        for row_number, row in rows:
            vuln = self._parse_vulnerability_row(row, row_number)
            if vuln.id in seen_ids:
                continue
            seen_ids.add(vuln.id)
            vulnerabilities.append(vuln)

        return vulnerabilities

    def load_threat_intelligence(self, vulnerabilities: Sequence[Vulnerability]) -> Dict[str, ThreatIntelligence]:
        """Load threat intelligence rows or derive a default record for each vulnerability."""

        if self.threat_intelligence_path is None:
            return {vuln.id: ThreatIntelligence(vulnerability_id=vuln.id) for vuln in vulnerabilities}

        rows = self._read_csv(self.threat_intelligence_path)
        threat_intel: Dict[str, ThreatIntelligence] = {}

        for row_number, row in rows:
            ti = self._parse_threat_intelligence_row(row, row_number)
            threat_intel[ti.vulnerability_id] = ti

        for vuln in vulnerabilities:
            threat_intel.setdefault(vuln.id, ThreatIntelligence(vulnerability_id=vuln.id))

        return threat_intel

    def _read_csv(self, path: Path) -> List[Tuple[int, Dict[str, str]]]:
        if not path.exists():
            raise CSVCollectorError(f"CSV file not found: {path}")

        try:
            with path.open("r", encoding="utf-8-sig", newline="") as handle:
                reader = csv.DictReader(handle)
                if not reader.fieldnames:
                    raise CSVCollectorError(f"CSV file is empty: {path}")

                rows: List[Tuple[int, Dict[str, str]]] = []
                for row_number, row in enumerate(reader, start=2):
                    rows.append((row_number, row))
                return rows
        except CSVCollectorError:
            raise
        except Exception as exc:
            raise CSVCollectorError(f"Could not read CSV file {path}: {exc}") from exc

    def _parse_vulnerability_row(self, row: Dict[str, str], row_number: int) -> Vulnerability:
        try:
            cve_id = self._required(row, "cve_id", row_number)
            return Vulnerability(
                id=cve_id,
                cve_id=cve_id,
                title=self._required(row, "title", row_number),
                description=self._optional_str(row.get("description")) or "",
                cvss_score=self._parse_optional_float(row.get("cvss_score"), "cvss_score"),
                cvss_vector=self._optional_str(row.get("cvss_vector")),
                severity=self._parse_severity(row.get("severity")),
                source=self._parse_source(row.get("source")),
                published_date=self._parse_optional_datetime(row.get("published_date")),
                is_malware=self._parse_bool(row.get("is_malware"), default=False),
                is_exploited_active=self._parse_bool(row.get("is_exploited_active"), default=False),
                cwe_ids=self._parse_list(row.get("cwe_ids")),
                affected_packages=self._parse_affected_packages(row.get("affected_packages")),
                epss_score=self._parse_optional_float(row.get("epss_score"), "epss_score"),
                created_at=self._parse_optional_datetime(row.get("created_at")) or datetime.now(),
            )
        except Exception as exc:
            raise CSVCollectorError(f"Invalid vulnerability row {row_number}: {exc}") from exc

    def _parse_threat_intelligence_row(self, row: Dict[str, str], row_number: int) -> ThreatIntelligence:
        try:
            return ThreatIntelligence(
                vulnerability_id=self._required(row, "vulnerability_id", row_number),
                is_exploited=self._parse_bool(row.get("is_exploited"), default=False),
                epss_score=self._parse_optional_float(row.get("epss_score"), "epss_score"),
                trend=(row.get("trend") or "stable").strip(),
            )
        except Exception as exc:
            raise CSVCollectorError(f"Invalid threat-intelligence row {row_number}: {exc}") from exc

    def _required(self, row: Dict[str, str], key: str, row_number: int) -> str:
        value = (row.get(key) or "").strip()
        if not value:
            raise ValueError(f"missing required column '{key}'")
        return value

    def _optional_str(self, value: Optional[str]) -> Optional[str]:
        cleaned = (value or "").strip()
        return cleaned or None

    def _parse_source(self, value: Optional[str]) -> VulnerabilitySource:
        cleaned = (value or VulnerabilitySource.CUSTOM.value).strip()
        try:
            return VulnerabilitySource(cleaned)
        except ValueError as exc:
            raise ValueError(f"invalid source '{value}'") from exc

    def _parse_severity(self, value: Optional[str]) -> Optional[SeverityLevel]:
        cleaned = (value or "").strip()
        if not cleaned:
            return None
        if cleaned == "INFO":
            cleaned = SeverityLevel.INFORMATIONAL.value
        try:
            return SeverityLevel(cleaned)
        except ValueError as exc:
            raise ValueError(f"invalid severity '{value}'") from exc

    def _parse_optional_float(self, value: Optional[str], field_name: str) -> Optional[float]:
        cleaned = (value or "").strip()
        if not cleaned:
            return None
        try:
            return float(cleaned)
        except ValueError as exc:
            raise ValueError(f"invalid {field_name} '{value}'") from exc

    def _parse_optional_datetime(self, value: Optional[str]) -> Optional[datetime]:
        cleaned = (value or "").strip()
        if not cleaned:
            return None
        try:
            return datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError(f"invalid datetime '{value}'") from exc

    def _parse_bool(self, value: Optional[str], default: bool) -> bool:
        cleaned = (value or "").strip().lower()
        if not cleaned:
            return default
        if cleaned in {"1", "true", "yes", "y", "t"}:
            return True
        if cleaned in {"0", "false", "no", "n", "f"}:
            return False
        raise ValueError(f"invalid boolean '{value}'")

    def _parse_list(self, value: Optional[str]) -> List[str]:
        cleaned = (value or "").strip()
        if not cleaned:
            return []
        return [item.strip() for item in cleaned.split("|") if item.strip()]

    def _parse_affected_packages(self, value: Optional[str]) -> List[Dict[str, str]]:
        cleaned = (value or "").strip()
        if not cleaned:
            return []

        packages: List[Dict[str, str]] = []
        for item in cleaned.split("|"):
            item = item.strip()
            if not item:
                continue
            if ":" in item:
                vendor, product = item.split(":", 1)
            elif "/" in item:
                vendor, product = item.split("/", 1)
            else:
                vendor, product = item, ""
            packages.append({"vendor": vendor.strip(), "product": product.strip()})
        return packages
