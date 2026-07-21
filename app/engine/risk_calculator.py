"""
Risk Calculation Engine
Week 2 - Risk Scoring Formula

Formula: Risk = (CVSS × 0.3) + (EPSS × Exploitation × 0.2) + (Impact × 0.5)

Where:
- CVSS (0-10) × 0.3: Technical severity (30% weight)
- EPSS (0-1) × IsExploited × 0.2: Exploitation likelihood (20% weight)
- Impact (0-1) × AssetCriticality × VulnAge × 0.5: Business impact (50% weight)

Final score: 0-100
Priority mapping:
  - CRITICAL: 80-100
  - HIGH: 60-79
  - MEDIUM: 40-59
  - LOW: 0-39
"""

import math
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Dict, Optional, Tuple
from app.models.schemas import Vulnerability, Asset, ThreatIntelligence


class RiskCalculationEngine:
    """Calculate and prioritize vulnerability risks"""
    
    def __init__(self):
        """Initialize with default weights"""
        self.weights = {
            'cvss_weight': 0.30,
            'epss_weight': 0.20,
            'impact_weight': 0.50,
        }
        
        # Thresholds for priority levels
        self.priority_thresholds = {
            'CRITICAL': 80,
            'HIGH': 60,
            'MEDIUM': 40,
            'LOW': 0
        }
    
    def calculate_cvss_component(self, cvss_score: Optional[float]) -> float:
        """
        Normalize CVSS score to 0-1 range
        CVSS is 0-10, so divide by 10
        """
        if cvss_score is None:
            return 0.0
        return min(1.0, max(0.0, cvss_score / 10.0))
    
    def calculate_epss_component(self, epss_score: Optional[float], is_exploited: bool) -> float:
        """
        Calculate exploitation likelihood
        EPSS is already 0-1, multiply by exploitation factor
        """
        if epss_score is None:
            epss_score = 0.0
        
        # If actively exploited, boost the score
        exploitation_boost = 1.5 if is_exploited else 1.0
        return min(1.0, epss_score * exploitation_boost)
    
    def calculate_vulnerability_age_factor(self, published_date: Optional[datetime]) -> float:
        """
        Calculate age factor
        Newer vulnerabilities are more dangerous
        Days formula: (1 - min(days/365, 1)) = newer = higher score
        """
        if published_date is None:
            return 0.5  # Default to neutral
        
        days_old = (datetime.now() - published_date).days
        
        # Vulnerability becomes less critical over time (patches available)
        # But very new vulnerabilities (0-7 days) are highest risk
        if days_old <= 7:
            return 1.0  # Maximum factor for 0-7 days
        elif days_old <= 30:
            return 0.9
        elif days_old <= 90:
            return 0.7
        elif days_old <= 180:
            return 0.5
        else:
            return 0.3  # Old vulnerabilities are lower priority
    
    def calculate_trend_factor(self, trend: str) -> float:
        """Calculate trend factor from threat intelligence"""
        factors = {
            'trending_up': 1.0,      # Rising threat trend
            'stable': 0.7,           # No change
            'trending_down': 0.4     # Decreasing threat
        }
        return factors.get(trend, 0.7)
    
    def calculate_impact_score(
        self,
        asset_criticality: int,
        vulnerability_age_factor: float,
        trend_factor: float
    ) -> float:
        """
        Calculate business impact
        Normalized: asset_criticality (1-5) / 5 + weights from age and trend
        """
        criticality_normalized = asset_criticality / 5.0  # 0.2 to 1.0
        combined = (criticality_normalized * 0.6) + (vulnerability_age_factor * 0.2) + (trend_factor * 0.2)
        return min(1.0, combined)
    
    def calculate_risk_score(
        self,
        vulnerability: Vulnerability,
        asset: Asset,
        threat_intel: Optional[ThreatIntelligence] = None
    ) -> SimpleNamespace:
        """
        Calculate composite risk score for vulnerability-asset pair.

        Returns a SimpleNamespace (dict-like object) to avoid Pydantic
        field-name conflicts between the engine and the schema.

        Accessible fields:
          vulnerability_id, asset_id, composite_score, priority_level,
          base_score, probability_score, impact_score,
          asset_criticality_weight, vulnerability_age_factor, trend_factor
        """

        if threat_intel is None:
            threat_intel = ThreatIntelligence(
                vulnerability_id=vulnerability.id,
                is_exploited=False,
                epss_score=None
            )

        base_score = self.calculate_cvss_component(vulnerability.cvss_score)
        probability_score = self.calculate_epss_component(
            threat_intel.epss_score,
            threat_intel.is_exploited
        )

        asset_criticality_weight = asset.criticality / 5.0
        vulnerability_age_factor = self.calculate_vulnerability_age_factor(vulnerability.published_date)
        trend_factor = self.calculate_trend_factor(threat_intel.trend)

        impact_score = self.calculate_impact_score(
            asset.criticality,
            vulnerability_age_factor,
            trend_factor
        )

        composite_normalized = (
            (base_score * self.weights['cvss_weight']) +
            (probability_score * self.weights['epss_weight']) +
            (impact_score * self.weights['impact_weight'])
        )

        composite_score = composite_normalized * 100
        priority_level = self._get_priority_level(composite_score)

        return SimpleNamespace(
            vulnerability_id=vulnerability.id,
            asset_id=asset.id,
            base_score=base_score * 10,
            probability_score=probability_score,
            impact_score=impact_score,
            asset_criticality_weight=asset_criticality_weight,
            vulnerability_age_factor=vulnerability_age_factor,
            trend_factor=trend_factor,
            composite_score=round(composite_score, 2),
            priority_level=priority_level
        )
    
    def _get_priority_level(self, score: float) -> str:
        """Get priority level from composite score"""
        if score >= self.priority_thresholds['CRITICAL']:
            return 'CRITICAL'
        elif score >= self.priority_thresholds['HIGH']:
            return 'HIGH'
        elif score >= self.priority_thresholds['MEDIUM']:
            return 'MEDIUM'
        else:
            return 'LOW'
    
    def batch_calculate(
        self,
        vulnerabilities: Dict[str, Vulnerability],
        assets: Dict[str, Asset],
        threat_intel: Dict[str, ThreatIntelligence]
    ) -> Tuple[list, float]:
        """
        Calculate risk scores for all vulnerability-asset combinations
        
        Returns:
            Tuple of (risk_scores_list, calculation_time_ms)
        """
        start_time = datetime.now()
        risk_scores = []
        
        for vuln_id, vulnerability in vulnerabilities.items():
            threat_data = threat_intel.get(vuln_id)
            
            for asset_id, asset in assets.items():
                try:
                    risk_score = self.calculate_risk_score(
                        vulnerability,
                        asset,
                        threat_data
                    )
                    risk_scores.append(risk_score)
                except Exception as e:
                    print(f"Error calculating risk for {vuln_id} x {asset_id}: {e}")
        
        calculation_time = (datetime.now() - start_time).total_seconds() * 1000
        return risk_scores, calculation_time


def get_risk_engine() -> RiskCalculationEngine:
    """Factory function for engine"""
    return RiskCalculationEngine()
