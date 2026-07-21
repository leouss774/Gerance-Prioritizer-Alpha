"""
FastAPI Endpoints for Vulnerability Risk Prioritization System
Week 2 - API Layer
"""

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import List, Optional, Dict
from datetime import datetime
import os
import json
from app.models.database import get_db_connection, init_database
from app.models.schemas import Asset, Vulnerability, RiskScore
from app.engine.risk_calculator import RiskCalculationEngine
from app.collectors.csv_collector import CSVVulnerabilityCollector

try:
    from app.collectors.unified_collector import VulnerabilityCollector, save_to_database
except ImportError:
    VulnerabilityCollector = None

    def save_to_database(*args, **kwargs):
        raise RuntimeError("The unified collector dependencies are not installed")

# Initialize FastAPI app
app = FastAPI(
    title="Gerance Prioritizer API",
    description="Vulnerability Risk Prioritization System - Week 2",
    version="1.0.0"
)

# Initialize database on startup
@app.on_event("startup")
async def startup_event():
    init_database()


# ========================
# PYDANTIC MODELS (Request/Response)
# ========================
class AssetRequest(BaseModel):
    id: str
    name: str
    type: str
    criticality: int
    location: str
    owner: str


class AssetResponse(BaseModel):
    id: str
    name: str
    type: str
    criticality: int
    location: str
    owner: str
    created_at: str


class RiskScoreResponse(BaseModel):
    vulnerability_id: str
    asset_id: str
    base_score: float
    probability_score: float
    impact_score: float
    asset_criticality_weight: float
    vulnerability_age_factor: float
    trend_factor: float
    composite_score: float
    priority_level: str
    calculated_at: str


class VulnerabilityResponse(BaseModel):
    id: str
    title: str
    description: str
    cvss_score: Optional[float]
    severity: Optional[str]
    source: str
    published_date: Optional[str]
    is_malware: bool


class ThreatIntelligenceResponse(BaseModel):
    vulnerability_id: str
    is_exploited: bool
    epss_score: Optional[float]
    epss_percentile: Optional[float]
    exploit_count: int
    trend: str


class CollectionStatusResponse(BaseModel):
    status: str
    vulnerabilities_collected: int
    threat_intel_records: int
    timestamp: str
    vulnerabilities: Optional[List[Dict]] = None
    threat_intelligence: Optional[Dict[str, Dict]] = None


def create_collection_collector():
    """Create the configured collection source without changing the default API behavior."""

    source = os.environ.get("VULN_COLLECTION_SOURCE", "sqlite").strip().lower()
    if source == "csv":
        vulnerabilities_path = os.environ.get("VULN_CSV_VULNERABILITIES_PATH")
        if not vulnerabilities_path:
            raise ValueError("VULN_CSV_VULNERABILITIES_PATH is required when VULN_COLLECTION_SOURCE=csv")
        threat_intelligence_path = os.environ.get("VULN_CSV_THREAT_INTELLIGENCE_PATH")
        return CSVVulnerabilityCollector(vulnerabilities_path, threat_intelligence_path)

    if VulnerabilityCollector is None:
        raise RuntimeError("The unified collector dependencies are not installed")

    return VulnerabilityCollector()


# ========================
# COLLECTION ENDPOINTS
# ========================
@app.post("/api/collection/start", response_model=CollectionStatusResponse)
async def start_collection(
    nvd_limit: int = Query(10, ge=1, le=100),
    circl_limit: int = Query(30, ge=1, le=100),
    include_payload: bool = Query(False)
):
    """
    Start vulnerability collection from all sources
    
    - **nvd_limit**: Number of vulnerabilities to fetch from NVD (1-100)
    - **circl_limit**: Number of vulnerabilities to fetch from CIRCL (1-100)
    """
    try:
        collector = create_collection_collector()
        if isinstance(collector, CSVVulnerabilityCollector):
            vulnerabilities, threat_intel = collector.collect_all()
        else:
            vulnerabilities, threat_intel = collector.collect_all(nvd_limit, circl_limit)
        
        # Save to database
        save_to_database(vulnerabilities, threat_intel)

        vulnerability_payload = [v.model_dump(mode="json") for v in vulnerabilities] if include_payload else None
        threat_intel_payload = (
            {key: value.model_dump(mode="json") for key, value in threat_intel.items()}
            if include_payload else None
        )
        
        return CollectionStatusResponse(
            status="success",
            vulnerabilities_collected=len(vulnerabilities),
            threat_intel_records=len(threat_intel),
            timestamp=datetime.now().isoformat(),
            vulnerabilities=vulnerability_payload,
            threat_intelligence=threat_intel_payload
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ========================
# ASSET MANAGEMENT ENDPOINTS
# ========================
@app.post("/api/assets", response_model=AssetResponse)
async def create_asset(asset: AssetRequest):
    """Create a new asset"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT INTO assets (id, name, type, criticality, location, owner)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (asset.id, asset.name, asset.type, asset.criticality, asset.location, asset.owner))
        
        conn.commit()
        conn.close()
        
        return AssetResponse(
            id=asset.id,
            name=asset.name,
            type=asset.type,
            criticality=asset.criticality,
            location=asset.location,
            owner=asset.owner,
            created_at=datetime.now().isoformat()
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.get("/api/assets", response_model=List[AssetResponse])
async def list_assets():
    """Get all assets"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM assets")
        rows = cursor.fetchall()
        conn.close()
        
        assets = [
            AssetResponse(
                id=row["id"],
                name=row["name"],
                type=row["type"],
                criticality=row["criticality"],
                location=row["location"],
                owner=row["owner"],
                created_at=row["created_at"]
            )
            for row in rows
        ]
        
        return assets
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/assets/{asset_id}", response_model=AssetResponse)
async def get_asset(asset_id: str):
    """Get specific asset"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM assets WHERE id = ?", (asset_id,))
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            raise HTTPException(status_code=404, detail="Asset not found")
        
        return AssetResponse(
            id=row["id"],
            name=row["name"],
            type=row["type"],
            criticality=row["criticality"],
            location=row["location"],
            owner=row["owner"],
            created_at=row["created_at"]
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ========================
# VULNERABILITY ENDPOINTS
# ========================
@app.get("/api/vulnerabilities", response_model=List[VulnerabilityResponse])
async def list_vulnerabilities(
    source: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500)
):
    """
    Get vulnerabilities with optional filters
    
    - **source**: Filter by source (NVD, CIRCL, RedHat)
    - **severity**: Filter by severity (CRITICAL, HIGH, MEDIUM, LOW)
    - **limit**: Maximum number of results
    """
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        query = "SELECT * FROM vulnerabilities WHERE 1=1"
        params = []
        
        if source:
            query += " AND source = ?"
            params.append(source)
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        
        query += " LIMIT ?"
        params.append(limit)
        
        cursor.execute(query, params)
        rows = cursor.fetchall()
        conn.close()
        
        vulnerabilities = []
        for row in rows:
            vulnerabilities.append(VulnerabilityResponse(
                id=row["id"],
                title=row["title"],
                description=row["description"],
                cvss_score=row["cvss_score"],
                severity=row["severity"],
                source=row["source"],
                published_date=row["published_date"],
                is_malware=bool(row["is_malware"])
            ))
        
        return vulnerabilities
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ========================
# RISK CALCULATION ENDPOINTS
# ========================
@app.post("/api/risk/calculate-all")
async def calculate_all_risks():
    """Calculate risk scores for all vulnerability-asset combinations"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        # Get all vulnerabilities
        cursor.execute("SELECT * FROM vulnerabilities")
        vuln_rows = cursor.fetchall()
        
        # Get all assets
        cursor.execute("SELECT * FROM assets")
        asset_rows = cursor.fetchall()
        
        # Get all threat intelligence
        cursor.execute("SELECT * FROM threat_intelligence")
        ti_rows = cursor.fetchall()
        conn.close()
        
        if not vuln_rows or not asset_rows:
            raise HTTPException(
                status_code=400,
                detail="No vulnerabilities or assets found"
            )
        
        # Calculate risks
        engine = RiskCalculationEngine()
        total_risks = 0
        critical_count = 0
        high_count = 0
        
        conn = get_db_connection()
        cursor = conn.cursor()
        
        for vuln_row in vuln_rows:
            for asset_row in asset_rows:
                try:
                    vuln = Vulnerability(
                        id=vuln_row["id"],
                        title=vuln_row["title"],
                        description=vuln_row["description"],
                        cvss_score=vuln_row["cvss_score"],
                        severity=vuln_row["severity"],
                        source=vuln_row["source"],
                        published_date=None,
                        is_malware=bool(vuln_row["is_malware"])
                    )
                    
                    asset = Asset(
                        id=asset_row["id"],
                        name=asset_row["name"],
                        type=asset_row["type"],
                        criticality=asset_row["criticality"],
                        location=asset_row["location"],
                        owner=asset_row["owner"]
                    )
                    
                    # Calculate risk
                    risk_score = engine.calculate_risk_score(vuln, asset)
                    
                    # Save to database
                    cursor.execute("""
                        INSERT OR REPLACE INTO risk_scores
                        (vulnerability_id, asset_id, base_score, probability_score, impact_score,
                         asset_criticality_weight, vulnerability_age_factor, trend_factor,
                         composite_score, priority_level)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        risk_score.vulnerability_id,
                        risk_score.asset_id,
                        risk_score.base_score,
                        risk_score.probability_score,
                        risk_score.impact_score,
                        risk_score.asset_criticality_weight,
                        risk_score.vulnerability_age_factor,
                        risk_score.trend_factor,
                        risk_score.composite_score,
                        risk_score.priority_level
                    ))
                    
                    total_risks += 1
                    if risk_score.priority_level == "CRITICAL":
                        critical_count += 1
                    elif risk_score.priority_level == "HIGH":
                        high_count += 1
                except Exception as e:
                    print(f"Error calculating risk: {e}")
        
        conn.commit()
        conn.close()
        
        return {
            "status": "success",
            "total_risks_calculated": total_risks,
            "critical": critical_count,
            "high": high_count,
            "timestamp": datetime.now().isoformat()
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/risk/top-critical", response_model=List[RiskScoreResponse])
async def get_top_critical_risks(limit: int = Query(20, ge=1, le=100)):
    """Get top critical risks"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT * FROM risk_scores
            WHERE priority_level = 'CRITICAL'
            ORDER BY composite_score DESC
            LIMIT ?
        """, (limit,))
        
        rows = cursor.fetchall()
        conn.close()
        
        risks = [
            RiskScoreResponse(
                vulnerability_id=row["vulnerability_id"],
                asset_id=row["asset_id"],
                base_score=row["base_score"],
                probability_score=row["probability_score"],
                impact_score=row["impact_score"],
                asset_criticality_weight=row["asset_criticality_weight"],
                vulnerability_age_factor=row["vulnerability_age_factor"],
                trend_factor=row["trend_factor"],
                composite_score=row["composite_score"],
                priority_level=row["priority_level"],
                calculated_at=row["calculated_at"]
            )
            for row in rows
        ]
        
        return risks
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/risk/by-asset/{asset_id}", response_model=List[RiskScoreResponse])
async def get_asset_risks(
    asset_id: str,
    priority_level: Optional[str] = None,
    limit: int = Query(50, ge=1, le=500)
):
    """Get all risks for a specific asset"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        query = """
            SELECT * FROM risk_scores
            WHERE asset_id = ?
        """
        params = [asset_id]
        
        if priority_level:
            query += " AND priority_level = ?"
            params.append(priority_level)
        
        query += " ORDER BY composite_score DESC LIMIT ?"
        params.append(limit)
        
        cursor.execute(query, params)
        rows = cursor.fetchall()
        conn.close()
        
        risks = [
            RiskScoreResponse(
                vulnerability_id=row["vulnerability_id"],
                asset_id=row["asset_id"],
                base_score=row["base_score"],
                probability_score=row["probability_score"],
                impact_score=row["impact_score"],
                asset_criticality_weight=row["asset_criticality_weight"],
                vulnerability_age_factor=row["vulnerability_age_factor"],
                trend_factor=row["trend_factor"],
                composite_score=row["composite_score"],
                priority_level=row["priority_level"],
                calculated_at=row["calculated_at"]
            )
            for row in rows
        ]
        
        return risks
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# ========================
# HEALTH CHECK & STATS
# ========================
@app.get("/health")
async def health_check():
    """Health check endpoint"""
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) as count FROM vulnerabilities")
        vuln_count = cursor.fetchone()["count"]
        
        cursor.execute("SELECT COUNT(*) as count FROM assets")
        asset_count = cursor.fetchone()["count"]
        
        cursor.execute("SELECT COUNT(*) as count FROM risk_scores")
        risk_count = cursor.fetchone()["count"]
        
        conn.close()
        
        return {
            "status": "healthy",
            "vulnerabilities": vuln_count,
            "assets": asset_count,
            "risk_scores": risk_count,
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Unhealthy: {str(e)}")


@app.get("/")
async def root():
    """Root endpoint with API documentation"""
    return {
        "message": "Gerance Prioritizer API - Week 2",
        "version": "1.0.0",
        "docs": "/docs",
        "endpoints": {
            "collection": "/api/collection/start",
            "assets": "/api/assets",
            "vulnerabilities": "/api/vulnerabilities",
            "risk_calculation": "/api/risk/calculate-all",
            "top_critical_risks": "/api/risk/top-critical",
            "asset_risks": "/api/risk/by-asset/{asset_id}",
            "health": "/health"
        }
    }
