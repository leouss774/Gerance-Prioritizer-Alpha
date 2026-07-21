"""
Unit Tests for Risk Calculation Engine
Week 2 - Technical Architecture

Tests validate:
1. Normalization functions
2. Composite risk formula
3. Adaptive rules
4. Severity level mapping
"""

import pytest
import sys
import os
from datetime import datetime

# Add app to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from app.engine.normalizer import ScoreNormalizer
from app.engine.scorer import RiskScorer
from app.engine.rules_engine import RulesEngine
from app.models.schemas import RiskFactors, Criticality, Exposure, SeverityLevel


class TestScoreNormalizer:
    """Test normalization functions"""
    
    def test_normalize_cvss(self):
        """Test CVSS normalization (0-10 → 0-1)"""
        normalizer = ScoreNormalizer()
        
        assert normalizer.normalize_cvss(0) == 0.0
        assert normalizer.normalize_cvss(5.0) == 0.5
        assert normalizer.normalize_cvss(10.0) == 1.0
        assert normalizer.normalize_cvss(None) == 0.0
    
    
    def test_normalize_epss(self):
        """Test EPSS normalization (already 0-1)"""
        normalizer = ScoreNormalizer()
        
        assert normalizer.normalize_epss(0.0) == 0.0
        assert normalizer.normalize_epss(0.5) == 0.5
        assert normalizer.normalize_epss(1.0) == 1.0
        assert normalizer.normalize_epss(None) == 0.0
    
    
    def test_normalize_criticality(self):
        """Test criticality normalization (1-3 → 0-1)"""
        normalizer = ScoreNormalizer()
        
        assert normalizer.normalize_criticality(1) == pytest.approx(0.3333, 0.001)
        assert normalizer.normalize_criticality(2) == pytest.approx(0.6667, 0.001)
        assert normalizer.normalize_criticality(3) == 1.0
    
    
    def test_normalize_exposure(self):
        """Test exposure normalization (1-3 → 0-1)"""
        normalizer = ScoreNormalizer()
        
        assert normalizer.normalize_exposure(1) == pytest.approx(0.3333, 0.001)
        assert normalizer.normalize_exposure(2) == pytest.approx(0.6667, 0.001)
        assert normalizer.normalize_exposure(3) == 1.0
    
    
    def test_normalize_age(self):
        """Test age normalization (days → 0-1)"""
        normalizer = ScoreNormalizer()
        
        assert normalizer.normalize_age(0) == 0.0
        assert normalizer.normalize_age(90) == pytest.approx(0.2466, 0.001)
        assert normalizer.normalize_age(365) == 1.0
        assert normalizer.normalize_age(730) == 1.0  # Capped at 1


class TestRiskScorer:
    """Test risk score calculation"""
    
    def test_calculate_raw_score_minimal_inputs(self):
        """Test score when all inputs are minimal"""
        scorer = RiskScorer()
        
        factors = RiskFactors(
            cvss_score=0,
            epss_score=0.0,
            asset_criticality=Criticality.LOW,
            asset_exposure=Exposure.INTERNAL,
            vulnerability_age_days=0
        )
        
        score = scorer.calculate_raw_score(factors)
        assert 10.0 < score < 20.0
    
    
    def test_calculate_raw_score_all_max(self):
        """Test score when all inputs are maximal"""
        scorer = RiskScorer()
        
        factors = RiskFactors(
            cvss_score=10.0,
            epss_score=1.0,
            asset_criticality=Criticality.CRITICAL,
            asset_exposure=Exposure.INTERNET,
            vulnerability_age_days=365
        )
        
        score = scorer.calculate_raw_score(factors)
        assert score == 100.0
    
    
    def test_calculate_raw_score_log4shell_example(self):
        """
        Test with Log4Shell parameters from Fiche Technique 4.2
        CVSS=10, EPSS=0.97, Criticality=3, Exposure=3, Age=180
        Expected: 96.7 before rules
        """
        scorer = RiskScorer()
        
        factors = RiskFactors(
            cvss_score=10.0,
            epss_score=0.97,
            asset_criticality=Criticality.CRITICAL,
            asset_exposure=Exposure.INTERNET,
            vulnerability_age_days=180
        )
        
        score = scorer.calculate_raw_score(factors)
        # Score should be around 96.7
        assert 94 < score < 98
    
    
    def test_severity_level_critical(self):
        """Test severity level mapping for CRITICAL"""
        scorer = RiskScorer()
        
        severity = scorer.get_severity_level(90)
        assert severity == SeverityLevel.CRITICAL
    
    
    def test_severity_level_high(self):
        """Test severity level mapping for HIGH"""
        scorer = RiskScorer()
        
        severity = scorer.get_severity_level(70)
        assert severity == SeverityLevel.HIGH
    
    
    def test_severity_level_medium(self):
        """Test severity level mapping for MEDIUM"""
        scorer = RiskScorer()
        
        severity = scorer.get_severity_level(50)
        assert severity == SeverityLevel.MEDIUM
    
    
    def test_severity_level_low(self):
        """Test severity level mapping for LOW"""
        scorer = RiskScorer()
        
        severity = scorer.get_severity_level(25)
        assert severity == SeverityLevel.LOW
    
    
    def test_severity_level_informational(self):
        """Test severity level mapping for INFORMATIONAL"""
        scorer = RiskScorer()
        
        severity = scorer.get_severity_level(10)
        assert severity == SeverityLevel.INFORMATIONAL
    
    
    def test_calculate_score_full(self):
        """Test full RiskScore object creation"""
        scorer = RiskScorer()
        
        factors = RiskFactors(
            cvss_score=7.5,
            epss_score=0.6,
            asset_criticality=Criticality.CRITICAL,
            asset_exposure=Exposure.DMZ,
            vulnerability_age_days=30,
            is_exploited_active=False,
            has_personal_data=False
        )
        
        risk_score = scorer.calculate_score(
            cve_id="CVE-2021-12345",
            asset_id="asset-001",
            factors=factors
        )
        
        assert risk_score.cve_id == "CVE-2021-12345"
        assert risk_score.asset_id == "asset-001"
        assert 0 <= risk_score.raw_score <= 100
        assert risk_score.severity_level in SeverityLevel
        assert len(risk_score.components) > 0


class TestRulesEngine:
    """Test adaptive rules"""
    
    def test_rule_critical_asset_internet(self):
        """Test critical asset + internet exposure rule"""
        rules_engine = RulesEngine()
        
        factors = RiskFactors(
            cvss_score=7.0,
            epss_score=0.5,
            asset_criticality=Criticality.CRITICAL,
            asset_exposure=Exposure.INTERNET,
            vulnerability_age_days=30
        )
        
        adjusted, applied = rules_engine.apply_rules(80.0, factors)
        
        assert 'critical_asset_internet' in str(applied)
        assert adjusted > 80.0  # Should be multiplied by 1.5
        assert adjusted <= 100.0  # Capped at 100
    
    
    def test_rule_cisa_kev_listed(self):
        """Test CISA KEV active exploitation rule"""
        rules_engine = RulesEngine()
        
        factors = RiskFactors(
            cvss_score=6.0,
            epss_score=0.4,
            asset_criticality=Criticality.MEDIUM,
            asset_exposure=Exposure.INTERNAL,
            vulnerability_age_days=10,
            is_exploited_active=True
        )
        
        adjusted, applied = rules_engine.apply_rules(60.0, factors)
        
        assert 'cisa_kev_listed' in str(applied)
        assert adjusted > 60.0  # Should be multiplied by 1.4
    
    
    def test_rule_age_over_90_days(self):
        """Test age > 90 days rule"""
        rules_engine = RulesEngine()
        
        factors = RiskFactors(
            cvss_score=6.0,
            epss_score=0.3,
            asset_criticality=Criticality.MEDIUM,
            asset_exposure=Exposure.DMZ,
            vulnerability_age_days=100,
            is_patched=False
        )
        
        adjusted, applied = rules_engine.apply_rules(50.0, factors)
        
        assert 'age_over_90_days' in str(applied)
        assert adjusted > 50.0  # Should be multiplied by 1.2
    
    
    def test_rule_gdpr_asset(self):
        """Test GDPR protected data rule"""
        rules_engine = RulesEngine()
        
        factors = RiskFactors(
            cvss_score=5.0,
            epss_score=0.2,
            asset_criticality=Criticality.MEDIUM,
            asset_exposure=Exposure.INTERNAL,
            vulnerability_age_days=20,
            has_personal_data=True
        )
        
        adjusted, applied = rules_engine.apply_rules(45.0, factors)
        
        assert 'gdpr_asset' in str(applied)
        assert adjusted > 45.0  # Should be multiplied by 1.2
    
    
    def test_rule_partial_mitigation(self):
        """Test partial mitigation rule (reduction)"""
        rules_engine = RulesEngine()
        
        factors = RiskFactors(
            cvss_score=8.0,
            epss_score=0.7,
            asset_criticality=Criticality.MEDIUM,
            asset_exposure=Exposure.DMZ,
            vulnerability_age_days=50,
            has_compensating_control=True
        )
        
        adjusted, applied = rules_engine.apply_rules(85.0, factors)
        
        assert 'partial_mitigation' in str(applied)
        assert adjusted < 85.0  # Should be multiplied by 0.7
    
    
    def test_rule_dmz_monitoring(self):
        """Test DMZ + monitoring rule (reduction)"""
        rules_engine = RulesEngine()
        
        factors = RiskFactors(
            cvss_score=7.0,
            epss_score=0.6,
            asset_criticality=Criticality.MEDIUM,
            asset_exposure=Exposure.DMZ,
            vulnerability_age_days=30,
            monitoring_active=True
        )
        
        adjusted, applied = rules_engine.apply_rules(70.0, factors)
        
        assert 'dmz_isolated_monitoring' in str(applied)
        assert adjusted < 70.0  # Should be multiplied by 0.85
    
    
    def test_multiple_rules(self):
        """Test multiple rules applied together"""
        rules_engine = RulesEngine()
        
        # Critical asset + internet + exploited + old
        factors = RiskFactors(
            cvss_score=9.0,
            epss_score=0.8,
            asset_criticality=Criticality.CRITICAL,
            asset_exposure=Exposure.INTERNET,
            vulnerability_age_days=100,
            is_exploited_active=True,
            is_patched=False
        )
        
        adjusted, applied = rules_engine.apply_rules(80.0, factors)
        
        # Should have multiple rules
        assert len(applied) > 1
        # Score should be capped at 100
        assert adjusted <= 100.0


class TestIntegration:
    """Integration tests combining scorer and rules"""
    
    def test_end_to_end_low_risk(self):
        """Test complete low-risk scenario"""
        scorer = RiskScorer()
        rules_engine = RulesEngine()
        
        factors = RiskFactors(
            cvss_score=3.0,
            epss_score=0.1,
            asset_criticality=Criticality.LOW,
            asset_exposure=Exposure.INTERNAL,
            vulnerability_age_days=5,
            is_exploited_active=False,
            has_personal_data=False
        )
        
        risk_score = scorer.calculate_score("CVE-2024-00001", "asset-001", factors)
        adjusted, rules = rules_engine.apply_rules(risk_score.raw_score, factors)
        
        assert risk_score.severity_level == SeverityLevel.LOW
        assert adjusted <= 39  # Should be in LOW range
    
    
    def test_end_to_end_critical_risk(self):
        """Test complete critical-risk scenario"""
        scorer = RiskScorer()
        rules_engine = RulesEngine()
        
        factors = RiskFactors(
            cvss_score=9.8,
            epss_score=0.95,
            asset_criticality=Criticality.CRITICAL,
            asset_exposure=Exposure.INTERNET,
            vulnerability_age_days=200,
            is_exploited_active=True,
            has_personal_data=True,
            is_patched=False
        )
        
        risk_score = scorer.calculate_score("CVE-2021-44228", "payment-server", factors)
        adjusted, rules = rules_engine.apply_rules(risk_score.raw_score, factors)
        
        assert risk_score.severity_level == SeverityLevel.CRITICAL or SeverityLevel.HIGH
        assert adjusted >= 80  # Should be in CRITICAL+ range


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
