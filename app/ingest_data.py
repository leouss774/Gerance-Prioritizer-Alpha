"""
Database Data Ingestion Script
Week 2 - Database Population

Fetches vulnerability data from sources (NVD, CIRCL, EPSS, CISA KEV)
Calculates risk scores
Stores in SQLite database
"""

import sys
import os
import json
from datetime import datetime
from typing import List, Dict, Optional

# Add root to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from app.models.database import get_db_connection, init_database
from app.models.schemas import (
    RiskFactors, Criticality, Exposure, SeverityLevel
)
from app.engine.scorer import RiskScorer
from app.engine.rules_engine import RulesEngine
from app.collectors.csv_collector import CSVVulnerabilityCollector

try:
    from app.collectors.unified_collector import VulnerabilityCollector
except ImportError:
    VulnerabilityCollector = None


class DatabaseIngestion:
    """Manage data ingestion into database"""
    
    def __init__(self):
        """Initialize components"""
        self.conn = get_db_connection()
        self.cursor = self.conn.cursor()
        self.scorer = RiskScorer()
        self.rules_engine = RulesEngine()
        self.collection_source = os.environ.get("VULN_COLLECTION_SOURCE", "sqlite").strip().lower()
        self.collector = self._create_collector()

    def _create_collector(self):
        """Create the data collector without changing the default SQLite-backed flow."""

        if self.collection_source == "csv":
            vulnerabilities_path = os.environ.get("VULN_CSV_VULNERABILITIES_PATH")
            if not vulnerabilities_path:
                raise ValueError("VULN_CSV_VULNERABILITIES_PATH is required when VULN_COLLECTION_SOURCE=csv")

            threat_intelligence_path = os.environ.get("VULN_CSV_THREAT_INTELLIGENCE_PATH")
            return CSVVulnerabilityCollector(vulnerabilities_path, threat_intelligence_path)

        if VulnerabilityCollector is None:
            raise RuntimeError("The unified collector dependencies are not installed")

        return VulnerabilityCollector()

    def collect_vulnerabilities(self, nvd_limit: int = 5, circl_limit: int = 5):
        """Collect vulnerability data from the configured source."""

        if self.collection_source == "csv":
            vulnerabilities, _ = self.collector.collect_all()
            return vulnerabilities

        vulnerabilities = []

        try:
            print("   Fetching from NVD...")
            nvd_vulns = self.collector.fetch_from_nvd(limit=nvd_limit)
            vulnerabilities.extend(nvd_vulns)
            print(f"     Got {len(nvd_vulns)} from NVD")
        except Exception as e:
            print(f"    ️  NVD: {str(e)[:50]}")

        try:
            print("   Fetching from CIRCL...")
            circl_vulns = self.collector.fetch_from_circl(limit=circl_limit)
            vulnerabilities.extend(circl_vulns)
            print(f"     Got {len(circl_vulns)} from CIRCL")
        except Exception as e:
            print(f"    ️  CIRCL: {str(e)[:50]}")

        return vulnerabilities
    
    
    def insert_asset(self, asset: Dict) -> bool:
        """Insert or update an asset"""
        try:
            self.cursor.execute("""
                INSERT OR REPLACE INTO assets 
                (id, name, type, criticality, location, owner, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                asset['id'],
                asset['name'],
                asset['type'],
                asset['criticality'],
                asset['location'],
                asset['owner'],
                datetime.now().isoformat()
            ))
            self.conn.commit()
            return True
        except Exception as e:
            print(f" Error inserting asset {asset['id']}: {e}")
            return False
    
    
    def insert_vulnerability(self, vuln: Dict) -> bool:
        """Insert or update a vulnerability"""
        try:
            self.cursor.execute("""
                INSERT OR REPLACE INTO vulnerabilities
                (id, title, description, cvss_score, cvss_vector, severity, 
                 source, published_date, is_malware, cwe_ids, affected_packages, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                vuln.get('id'),
                vuln.get('title', ''),
                vuln.get('description', '')[:500],
                vuln.get('cvss_score'),
                vuln.get('cvss_vector'),
                vuln.get('severity'),
                vuln.get('source', 'Unknown'),
                vuln.get('published_date'),
                vuln.get('is_malware', False),
                json.dumps(vuln.get('cwe_ids', [])),
                json.dumps(vuln.get('affected_packages', [])),
                datetime.now().isoformat()
            ))
            self.conn.commit()
            return True
        except Exception as e:
            print(f" Error inserting vulnerability {vuln.get('id')}: {e}")
            return False
    
    
    def insert_risk_score(self, risk_data: Dict) -> bool:
        """Insert risk score calculation"""
        try:
            self.cursor.execute("""
                INSERT INTO risk_scores
                (vulnerability_id, asset_id, base_score, probability_score, 
                 impact_score, asset_criticality_weight, vulnerability_age_factor, 
                 trend_factor, composite_score, priority_level, calculated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                risk_data['vulnerability_id'],
                risk_data['asset_id'],
                risk_data.get('base_score', 0),
                risk_data.get('probability_score', 0),
                risk_data.get('impact_score', 0),
                risk_data.get('criticality_weight', 1),
                risk_data.get('age_factor', 1),
                risk_data.get('trend_factor', 1),
                risk_data['composite_score'],
                risk_data['priority_level'],
                datetime.now().isoformat()
            ))
            self.conn.commit()
            return True
        except Exception as e:
            print(f" Error inserting risk score: {e}")
            return False
    
    
    def close(self):
        """Close database connection"""
        self.conn.close()


def create_sample_assets() -> List[Dict]:
    """Create sample IT assets for testing"""
    return [
        {
            'id': 'web-server-01',
            'name': 'Production Web Server',
            'type': 'server',
            'criticality': 3,  # Critical
            'location': 'DMZ',
            'owner': 'Infrastructure Team'
        },
        {
            'id': 'db-server-01',
            'name': 'Payment Database',
            'type': 'database',
            'criticality': 3,  # Critical
            'location': 'Internal',
            'owner': 'Database Team'
        },
        {
            'id': 'app-server-01',
            'name': 'API Application Server',
            'type': 'application',
            'criticality': 2,  # Medium
            'location': 'Internal',
            'owner': 'Development Team'
        },
        {
            'id': 'test-server-01',
            'name': 'Test Environment',
            'type': 'server',
            'criticality': 1,  # Low
            'location': 'Internal',
            'owner': 'QA Team'
        }
    ]


def main():
    """Main ingestion workflow"""
    print("\n" + "="*76)
    print(" DATABASE INGESTION - POPULATE WITH VULNERABILITY DATA".center(76))
    print("="*76 + "\n")

    collection_source = os.environ.get("VULN_COLLECTION_SOURCE", "sqlite").strip().lower()
    
    # Step 1: Initialize database
    print(" Step 1: Initializing database...")
    init_database()
    print()
    
    # Step 2: Create ingestion instance
    print(" Step 2: Connecting to database...")
    ingestion = DatabaseIngestion()
    print(" Connected")
    print()
    
    # Step 3: Insert sample assets
    print(" Step 3: Loading 4 sample assets...")
    assets = create_sample_assets()
    for asset in assets:
        if ingestion.insert_asset(asset):
            print(f"   {asset['name']}")
    print()
    
    # Step 4: Fetch vulnerabilities
    print(" Step 4: Fetching vulnerabilities (may take 30-60 seconds)...")
    vulnerabilities = ingestion.collect_vulnerabilities()

    if collection_source == "csv":
        print("   CSV output preview:")
        for vuln in vulnerabilities[:3]:
            print(f"     {vuln.id} | {vuln.title} | {vuln.source}")
    
    print()
    
    # Step 5: Insert vulnerabilities
    print(" Step 5: Storing vulnerabilities...")
    for vuln in vulnerabilities[:10]:
        vuln_dict = {
            'id': vuln.id,
            'title': vuln.title,
            'description': vuln.description[:500] if vuln.description else '',
            'cvss_score': vuln.cvss_score,
            'cvss_vector': getattr(vuln, 'cvss_vector', None),
            'severity': str(vuln.severity.value) if vuln.severity else None,
            'source': str(vuln.source.value) if hasattr(vuln.source, 'value') else str(vuln.source),
            'published_date': vuln.published_date,
            'is_malware': vuln.is_malware,
            'cwe_ids': getattr(vuln, 'cwe_ids', []),
            'affected_packages': getattr(vuln, 'affected_packages', [])
        }
        ingestion.insert_vulnerability(vuln_dict)
    print(f" Stored {len(vulnerabilities[:10])} vulnerabilities")
    print()
    
    # Step 6: Calculate risk scores
    print("️  Step 6: Calculating risk scores...")
    risk_count = 0
    
    for asset in assets[:2]:
        for vuln in vulnerabilities[:3]:
            try:
                factors = RiskFactors(
                    cvss_score=vuln.cvss_score or 5.0,
                    epss_score=0.3,
                    asset_criticality=Criticality(asset['criticality']),
                    asset_exposure=Exposure.INTERNET if 'web' in asset['id'] else Exposure.INTERNAL,
                    vulnerability_age_days=0,
                    has_personal_data=asset['id'] == 'db-server-01'
                )
                
                risk_score = ingestion.scorer.calculate_score(
                    vuln.id, asset['id'], factors
                )
                
                adjusted, _ = ingestion.rules_engine.apply_rules(risk_score.raw_score, factors)
                
                risk_data = {
                    'vulnerability_id': vuln.id,
                    'asset_id': asset['id'],
                    'base_score': risk_score.raw_score,
                    'probability_score': 0.3,
                    'impact_score': 0.5,
                    'criticality_weight': asset['criticality'] / 3,
                    'composite_score': adjusted,
                    'priority_level': risk_score.severity_level.value
                }
                
                if ingestion.insert_risk_score(risk_data):
                    risk_count += 1
            except Exception as e:
                pass
    
    print(f" Calculated {risk_count} risk scores")
    print()
    
    # Step 7: Summary
    print("="*76)
    print(" DATABASE INGESTION COMPLETE")
    print("="*76)
    print(f"Assets:        {len(assets)}")
    print(f"Vulnerabilities: {len(vulnerabilities[:10])}")
    print(f"Risk Scores:   {risk_count}")
    print()
    
    ingestion.close()


if __name__ == "__main__":
    main()