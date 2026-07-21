"""
SQLite Database Schema and Connection Handler
Week 2 - Technical Architecture
"""

import sqlite3
import os
from datetime import datetime
from typing import Optional

# Database path
DB_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "data")
DB_PATH = os.path.join(DB_DIR, "gerance_prioritizer.db")


def get_db_connection():
    """Get database connection"""
    os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_database():
    """Initialize database schema"""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # Drop existing tables (for testing)
    # cursor.execute("DROP TABLE IF EXISTS vulnerability_mappings")
    # cursor.execute("DROP TABLE IF EXISTS risk_scores")
    # cursor.execute("DROP TABLE IF EXISTS threat_intelligence")
    # cursor.execute("DROP TABLE IF EXISTS vulnerabilities")
    # cursor.execute("DROP TABLE IF EXISTS assets")
    
    # =========================
    # ASSETS TABLE
    # =========================
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS assets (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            type TEXT NOT NULL,
            criticality INTEGER NOT NULL CHECK (criticality BETWEEN 1 AND 5),
            location TEXT NOT NULL,
            owner TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # =========================
    # VULNERABILITIES TABLE
    # =========================
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            description TEXT,
            cvss_score REAL CHECK (cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10)),
            cvss_vector TEXT,
            severity TEXT CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO', NULL)),
            source TEXT NOT NULL,
            published_date TIMESTAMP,
            is_malware BOOLEAN DEFAULT 0,
            cwe_ids TEXT,  -- JSON array
            affected_packages TEXT,  -- JSON array
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    
    # =========================
    # THREAT INTELLIGENCE TABLE
    # =========================
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS threat_intelligence (
            vulnerability_id TEXT PRIMARY KEY,
            is_exploited BOOLEAN DEFAULT 0,
            epss_score REAL CHECK (epss_score IS NULL OR (epss_score >= 0 AND epss_score <= 1)),
            epss_percentile REAL,
            exploit_count INTEGER DEFAULT 0,
            trend TEXT DEFAULT 'stable' CHECK (trend IN ('trending_up', 'trending_down', 'stable')),
            last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id)
        )
    """)
    
    # =========================
    # RISK SCORES TABLE
    # =========================
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS risk_scores (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vulnerability_id TEXT NOT NULL,
            asset_id TEXT NOT NULL,
            
            base_score REAL NOT NULL,
            probability_score REAL NOT NULL,
            impact_score REAL NOT NULL,
            
            asset_criticality_weight REAL NOT NULL,
            vulnerability_age_factor REAL NOT NULL,
            trend_factor REAL NOT NULL,
            
            composite_score REAL NOT NULL,
            priority_level TEXT NOT NULL CHECK (priority_level IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
            
            calculated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            
            FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id),
            FOREIGN KEY (asset_id) REFERENCES assets(id),
            UNIQUE(vulnerability_id, asset_id)
        )
    """)
    
    # =========================
    # VULNERABILITY MAPPINGS TABLE
    # =========================
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS vulnerability_mappings (
            id TEXT PRIMARY KEY,
            vulnerability_id TEXT NOT NULL,
            asset_id TEXT NOT NULL,
            affected_version TEXT,
            mitigation_status TEXT DEFAULT 'not_started' 
                CHECK (mitigation_status IN ('not_started', 'in_progress', 'mitigated', 'accepted')),
            mitigation_notes TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            
            FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id),
            FOREIGN KEY (asset_id) REFERENCES assets(id),
            UNIQUE(vulnerability_id, asset_id)
        )
    """)
    
    # =========================
    # INDEXES FOR PERFORMANCE
    # =========================
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerabilities(severity)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_vuln_source ON vulnerabilities(source)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_risk_composite ON risk_scores(composite_score DESC)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_risk_priority ON risk_scores(priority_level)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_mapping_asset ON vulnerability_mappings(asset_id)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_mapping_vuln ON vulnerability_mappings(vulnerability_id)")
    
    conn.commit()
    conn.close()
    print("✓ Database initialized successfully")


if __name__ == "__main__":
    init_database()
