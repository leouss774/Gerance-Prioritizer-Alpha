"""
RiskScorer - Composite risk calculation per Fiche Technique Section 2.2
Week 2 - Risk Calculation Engine

Formula: S = [(α·CVSS + β·EPSS) × γ·CA × δ·EXP × ε·AGE] × 10
Where:
- α (CVSS) = 0.35
- β (EPSS) = 0.25
- γ (Criticality) = 0.20
- δ (Exposure) = 0.15
- ε (Age) = 0.05
Sum = 1.0 (guarantees [0, 100] after ×10)
"""

import json
import os
from datetime import datetime
from typing import Dict, Optional, Tuple
from app.engine.normalizer import ScoreNormalizer
from app.models.schemas import RiskScore, RiskFactors, SeverityLevel


class RiskScorer:
    """Calculate composite risk score per Fiche Technique formula"""
    
    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize with configuration
        
        Args:
            config_path: Path to config.json (defaults to app root)
        """
        self.config = self._load_config(config_path)
        self.weights = self.config.get('weights', {})
        self.thresholds = self.config.get('severity_thresholds', {})
        self.normalizer = ScoreNormalizer()
    
    
    def _load_config(self, config_path: Optional[str]) -> dict:
        """Load configuration from JSON file"""
        if config_path is None:
            # Default: look in project root /config/config.json
            config_path = os.path.join(
                os.path.dirname(__file__), 
                '..', '..', 
                'config', 'config.json'
            )
        
        if not os.path.exists(config_path):
            print(f" Config not found at {config_path}, using defaults")
            return self._default_config()
        
        with open(config_path, 'r') as f:
            return json.load(f)
    
    
    def _default_config(self) -> dict:
        """Default configuration if file not found"""
        return {
            'weights': {
                'cvss': 0.35,
                'epss': 0.25,
                'criticality': 0.20,
                'exposure': 0.15,
                'age': 0.05
            },
            'severity_thresholds': {
                'CRITICAL': {'score_range': [85, 100], 'sla_hours': 24},
                'HIGH': {'score_range': [65, 84], 'sla_hours': 72},
                'MEDIUM': {'score_range': [40, 64], 'sla_hours': 336},
                'LOW': {'score_range': [20, 39], 'sla_hours': 720},
                'INFORMATIONAL': {'score_range': [0, 19], 'sla_hours': None}
            }
        }
    
    
    def calculate_raw_score(self, factors: RiskFactors) -> float:
        """
        Calculate raw composite score per Fiche Technique formula
        
        S = [(α·CVSS + β·EPSS) × γ·CA × δ·EXP × ε·AGE] × 10
        
        Args:
            factors: RiskFactors with all input parameters
            
        Returns:
            Raw composite score (0-100)
        """
        # Normalize all factors to [0, 1]
        cvss_norm = self.normalizer.normalize_cvss(factors.cvss_score)
        epss_norm = self.normalizer.normalize_epss(factors.epss_score)
        crit_norm = self.normalizer.normalize_criticality(factors.asset_criticality)
        exp_norm = self.normalizer.normalize_exposure(factors.asset_exposure)
        age_norm = self.normalizer.normalize_age(factors.vulnerability_age_days)
        
        # Get weights from config
        w_cvss = self.weights.get('cvss', 0.35)
        w_epss = self.weights.get('epss', 0.25)
        w_crit = self.weights.get('criticality', 0.20)
        w_exp = self.weights.get('exposure', 0.15)
        w_age = self.weights.get('age', 0.05)
        
        # Apply formula: Additive combination of weighted factors
        composite = (
            (w_cvss * cvss_norm) +
            (w_epss * epss_norm) +
            (w_crit * crit_norm) +
            (w_exp * exp_norm) +
            (w_age * age_norm)
        )
        
        # Scale to 0-100
        raw_score = composite * 100
        
        # Ensure within bounds
        raw_score = max(0, min(100, raw_score))
        
        return round(raw_score, 2)
    
    
    def get_severity_level(self, score: float) -> SeverityLevel:
        """
        Map score to severity level per Fiche Technique 4.1
        
        Args:
            score: Composite score (0-100)
            
        Returns:
            SeverityLevel enum
        """
        if score >= 85:
            return SeverityLevel.CRITICAL
        elif score >= 65:
            return SeverityLevel.HIGH
        elif score >= 40:
            return SeverityLevel.MEDIUM
        elif score >= 20:
            return SeverityLevel.LOW
        else:
            return SeverityLevel.INFORMATIONAL
    
    
    def get_sla_hours(self, severity: SeverityLevel) -> Optional[int]:
        """Get SLA hours for a severity level"""
        thresholds = self.thresholds.get(severity.value, {})
        return thresholds.get('sla_hours')
    
    
    def get_recommended_action(self, severity: SeverityLevel) -> str:
        """Get recommended action for severity level"""
        actions = {
            'CRITICAL': 'Emergency patch or asset isolation (< 24h)',
            'HIGH': 'Prioritize patch in next maintenance window (< 72h)',
            'MEDIUM': 'Integrate into standard patch cycle (< 2 weeks)',
            'LOW': 'Monitor and plan without urgency (< 1 month)',
            'INFORMATIONAL': 'Log and review in periodic reports'
        }
        return actions.get(severity.value, 'Review and prioritize')
    
    
    def calculate_score(self, 
                       cve_id: str,
                       asset_id: str,
                       factors: RiskFactors) -> RiskScore:
        """
        Full risk score calculation
        
        Args:
            cve_id: CVE identifier
            asset_id: Asset identifier
            factors: Risk calculation factors
            
        Returns:
            RiskScore object with detailed breakdown
        """
        # Calculate raw score
        raw_score = self.calculate_raw_score(factors)
        
        # Determine severity
        severity = self.get_severity_level(raw_score)
        
        # Get action guidance
        sla_hours = self.get_sla_hours(severity)
        action = self.get_recommended_action(severity)
        
        # Build components breakdown
        components = {
            'cvss': round(self.normalizer.normalize_cvss(factors.cvss_score) * self.weights.get('cvss', 0.35) * 10, 2),
            'epss': round(self.normalizer.normalize_epss(factors.epss_score) * self.weights.get('epss', 0.25) * 10, 2),
            'criticality': round(self.normalizer.normalize_criticality(factors.asset_criticality) * self.weights.get('criticality', 0.20) * 10, 2),
            'exposure': round(self.normalizer.normalize_exposure(factors.asset_exposure) * self.weights.get('exposure', 0.15) * 10, 2),
            'age': round(self.normalizer.normalize_age(factors.vulnerability_age_days) * self.weights.get('age', 0.05) * 10, 2),
        }
        
        # Build rationale
        rationale = self._build_rationale(factors, raw_score, severity)
        
        return RiskScore(
            cve_id=cve_id,
            asset_id=asset_id,
            raw_score=raw_score,
            adjusted_score=raw_score,  # Will be updated by rules_engine
            severity_level=severity,
            components=components,
            applied_rules=[],  # Will be updated by rules_engine
            rationale=rationale,
            sla_hours=sla_hours,
            recommended_action=action,
            calculated_at=datetime.now()
        )
    
    
    def _build_rationale(self, factors: RiskFactors, score: float, severity: SeverityLevel) -> str:
        """Build human-readable rationale for the score"""
        parts = []
        
        if factors.cvss_score and factors.cvss_score > 7:
            parts.append(f"High CVSS ({factors.cvss_score})")
        
        if factors.epss_score and factors.epss_score > 0.5:
            parts.append(f"High exploitation probability ({factors.epss_score:.0%})")
        
        if factors.is_exploited_active:
            parts.append("Actively exploited in the wild")
        
        if factors.asset_criticality == 3:
            parts.append("Critical asset")
        
        if factors.asset_exposure == 3:
            parts.append("Internet-exposed")
        
        if factors.vulnerability_age_days > 90:
            parts.append(f"Unpatched for {factors.vulnerability_age_days} days")
        
        if factors.has_personal_data:
            parts.append("Contains GDPR-protected data")
        
        rationale = f"Score: {score:.0f} ({severity.value}) — " + ", ".join(parts) if parts else f"Score: {score:.0f} ({severity.value})"
        
        return rationale
