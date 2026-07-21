"""
Pydantic schemas for data validation and serialization
Week 2 - Technical Architecture
Per Fiche Technique: Modèle composite avec CVSS + EPSS + Criticité + Exposition + Âge
"""

from pydantic import BaseModel, Field, field_validator
from datetime import datetime
from typing import Optional, List, Dict, Any
from enum import Enum


# ========================
# ENUMERATIONS
# ========================
class AssetType(str, Enum):
    SERVER = "server"
    DATABASE = "database"
    APPLICATION = "application"
    NETWORK = "network"
    WORKSTATION = "workstation"
    OTHER = "other"


class Criticality(int, Enum):
    """Asset criticality level: 1=Low, 2=Medium, 3=Critical"""
    LOW = 1
    MEDIUM = 2
    CRITICAL = 3


class Exposure(int, Enum):
    """Network exposure: 1=Internal, 2=DMZ, 3=Internet"""
    INTERNAL = 1
    DMZ = 2
    INTERNET = 3


class SeverityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class VulnerabilitySource(str, Enum):
    NVD = "NVD"
    CIRCL = "CIRCL"
    REDHAT = "RedHat"
    GITHUB = "GitHub"
    CUSTOM = "Custom"


# ========================
# ASSET MODELS
# ========================
class AssetBase(BaseModel):
    """Base asset model"""
    name: str = Field(..., min_length=1, description="Asset name")
    type: AssetType = Field(..., description="Asset type")
    criticality: Criticality = Field(..., description="Business criticality (1-3)")
    location: str = Field(..., description="Network location/department")
    owner: str = Field(..., description="Asset owner")


class AssetCreate(AssetBase):
    """Create asset model"""
    has_personal_data: bool = Field(False, description="Contains GDPR personal data")
    has_financial_data: bool = Field(False, description="Contains financial data")
    monitoring_active: bool = Field(False, description="Active security monitoring")
    compensating_controls: List[str] = Field([], description="WAF, IDS, MFA, etc.")


class Asset(AssetBase):
    """Asset response model"""
    id: str = Field(..., description="Unique asset ID")
    has_personal_data: bool
    has_financial_data: bool
    monitoring_active: bool
    compensating_controls: List[str]
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        orm_mode = True


# ========================
# VULNERABILITY MODELS
# ========================
class VulnerabilityBase(BaseModel):
    """Base vulnerability model"""
    cve_id: str = Field(..., description="CVE or MAL ID")
    title: str = Field(..., description="Vulnerability title")
    description: str = Field(..., description="Vulnerability description")
    cvss_score: Optional[float] = Field(None, ge=0, le=10, description="CVSS base score (0-10)")
    cvss_vector: Optional[str] = Field(None, description="CVSS vector string")
    source: VulnerabilitySource = Field(..., description="Data source")


class VulnerabilityCreate(VulnerabilityBase):
    """Create vulnerability model"""
    severity: Optional[SeverityLevel] = None
    published_date: Optional[datetime] = None
    is_malware: bool = Field(False, description="Malware or embedded code")
    is_exploited_active: bool = Field(False, description="Active exploitation (CISA KEV)")
    cwe_ids: List[str] = Field([], description="CWE identifiers")
    affected_packages: List[Dict[str, str]] = Field([], description="npm, pip, etc.")
    epss_score: Optional[float] = Field(None, ge=0, le=1, description="EPSS probability (0-1)")


class Vulnerability(VulnerabilityBase):
    """Vulnerability response model"""
    id: str
    severity: Optional[SeverityLevel] = None
    published_date: Optional[datetime] = None
    is_malware: bool = False
    is_exploited_active: bool = False
    cwe_ids: List[str] = []
    affected_packages: List[Dict[str, str]] = []
    epss_score: Optional[float] = None
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        orm_mode = True


# ========================
# THREAT INTELLIGENCE MODELS
# ========================
class ThreatIntelligence(BaseModel):
    """Threat intelligence data"""
    vulnerability_id: str = Field(..., description="CVE or MAL ID")
    is_exploited: bool = Field(False, description="CISA Known Exploited Vulnerabilities")
    epss_score: Optional[float] = Field(None, ge=0, le=1, description="EPSS probability")
    trend: str = Field("stable", description="Trend: trending_up, trending_down, stable")
    last_updated: datetime = Field(default_factory=datetime.now)


# ========================
# RISK CALCULATION MODELS
# ========================
class RiskFactors(BaseModel):
    """Input factors for risk calculation (Fiche Technique Section 2.2)"""
    # Technical severity
    cvss_score: Optional[float] = Field(None, ge=0, le=10, description="CVSS base score")
    
    # Exploitation probability
    epss_score: Optional[float] = Field(None, ge=0, le=1, description="EPSS (0-1)")
    
    # Context factors
    asset_criticality: Criticality = Field(..., description="Asset value (1-3)")
    asset_exposure: Exposure = Field(..., description="Network exposure (1-3)")
    vulnerability_age_days: int = Field(ge=0, description="Days since CVE publication")
    
    # Additional factors
    is_exploited_active: bool = Field(False, description="Actively exploited (CISA KEV)")
    has_personal_data: bool = Field(False, description="GDPR protected data")
    has_compensating_control: bool = Field(False, description="WAF/IDS/patch")
    is_patched: bool = Field(False, description="Patch available and tested")
    monitoring_active: bool = Field(False, description="Active security monitoring")


class RiskScore(BaseModel):
    """Risk score calculation result (0-100 per Fiche Technique)"""
    cve_id: str
    asset_id: str
    
    # Raw components (before normalization)
    raw_score: float = Field(ge=0, le=100, description="Base score before rules")
    adjusted_score: float = Field(ge=0, le=100, description="Final score after adaptive rules")
    
    # Severity mapping
    severity_level: SeverityLevel
    
    # Breakdown
    components: Dict[str, float] = Field(..., description="Score components {cvss, epss, criticality, exposure, age}")
    applied_rules: List[str] = Field([], description="Adaptive rules applied (1.5x, 1.4x, etc.)")
    
    # Action guidance
    rationale: str = Field(..., description="Why this score?")
    sla_hours: Optional[int] = Field(None, description="SLA for treatment")
    recommended_action: str = Field(..., description="Recommended action")
    
    calculated_at: datetime
    
    @field_validator('raw_score', 'adjusted_score')
    @classmethod
    def validate_scores(cls, v):
        if not (0 <= v <= 100):
            raise ValueError('Score must be between 0 and 100')
        return round(v, 2)


class RiskScoreHistory(BaseModel):
    """Historical risk score evolution"""
    cve_id: str
    asset_id: str
    score: float
    severity: SeverityLevel
    calculated_at: datetime


# ========================
# PRIORITIZATION MODELS
# ========================
class PrioritizedVulnerability(BaseModel):
    """Ranked vulnerability for action"""
    rank: int = Field(ge=1)
    cve_id: str
    asset_id: str
    asset_name: str
    risk_score: float = Field(ge=0, le=100)
    severity: SeverityLevel
    days_to_sla: float
    exploited_in_wild: bool
    title: str
    action: str


class PrioritizationReport(BaseModel):
    """Prioritization report"""
    generated_at: datetime
    total_vulnerabilities: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    immediate_action_needed: List[PrioritizedVulnerability]
    trending_risks: List[PrioritizedVulnerability]


# ========================
# API REQUEST/RESPONSE MODELS
# ========================
class HealthCheck(BaseModel):
    """System health status"""
    status: str = "healthy"
    version: str
    timestamp: datetime


class PrioritizationRequest(BaseModel):
    """Request for prioritization"""
    asset_id: Optional[str] = None
    severity_filter: Optional[SeverityLevel] = None
    limit: int = Field(50, ge=1, le=1000)


class ExplanationRequest(BaseModel):
    """Request for risk explanation"""
    cve_id: str
    asset_id: str


class ExplanationResponse(BaseModel):
    """Detailed explanation of risk score"""
    cve_id: str
    asset_id: str
    total_score: float
    components: Dict[str, Dict[str, Any]]
    applied_rules: List[Dict[str, str]]
    rationale: str
    top_risk_factors: List[str]
    recommended_mitigation: List[str]
