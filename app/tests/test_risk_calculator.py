"""
Unit Tests for Risk Calculation Engine
Week 2 - Testing
"""

import unittest
from datetime import datetime, timedelta
from app.models.schemas import Vulnerability, Asset, ThreatIntelligence, RiskScore
from app.engine.risk_calculator import RiskCalculationEngine


class TestRiskCalculator(unittest.TestCase):
    """Test suite for RiskCalculationEngine"""
    
    def setUp(self):
        """Set up test fixtures"""
        self.engine = RiskCalculationEngine()
        
        # Test vulnerability
        self.vuln = Vulnerability(
            id="CVE-2024-1234",
            title="Test CVE",
            description="Test vulnerability",
            cvss_score=7.5,
            published_date=datetime.now() - timedelta(days=5),
            source="NVD"
        )
        
        # Test asset
        self.asset = Asset(
            id="ASSET-001",
            name="Production Server",
            type="server",
            criticality=5,
            location="Data Center 1",
            owner="IT Team"
        )
        
        # Test threat intelligence
        self.threat = ThreatIntelligence(
            vulnerability_id="CVE-2024-1234",
            is_exploited=True,
            epss_score=0.75,
            trend="trending_up"
        )
    
    # ========================
    # CVSS COMPONENT TESTS
    # ========================
    def test_cvss_component_valid(self):
        """Test CVSS normalization"""
        # CVSS 7.5 -> 0.75
        self.assertAlmostEqual(self.engine.calculate_cvss_component(7.5), 0.75)
        
        # CVSS 10 -> 1.0
        self.assertAlmostEqual(self.engine.calculate_cvss_component(10.0), 1.0)
        
        # CVSS 0 -> 0.0
        self.assertAlmostEqual(self.engine.calculate_cvss_component(0.0), 0.0)
    
    def test_cvss_component_none(self):
        """Test CVSS with None value"""
        self.assertAlmostEqual(self.engine.calculate_cvss_component(None), 0.0)
    
    def test_cvss_component_clamping(self):
        """Test CVSS clamping to valid range"""
        # Should clamp to max 1.0
        self.assertAlmostEqual(self.engine.calculate_cvss_component(15.0), 1.0)
        
        # Should clamp to min 0.0
        self.assertAlmostEqual(self.engine.calculate_cvss_component(-5.0), 0.0)
    
    # ========================
    # EPSS COMPONENT TESTS
    # ========================
    def test_epss_component_not_exploited(self):
        """Test EPSS when vulnerability is not exploited"""
        # EPSS 0.75, not exploited -> 0.75
        result = self.engine.calculate_epss_component(0.75, is_exploited=False)
        self.assertAlmostEqual(result, 0.75)
    
    def test_epss_component_exploited(self):
        """Test EPSS when vulnerability is actively exploited"""
        # EPSS 0.75, exploited -> 0.75 * 1.5 = 1.125 (clamped to 1.0)
        result = self.engine.calculate_epss_component(0.75, is_exploited=True)
        self.assertAlmostEqual(result, 1.0)
    
    def test_epss_component_none(self):
        """Test EPSS with None value"""
        result = self.engine.calculate_epss_component(None, is_exploited=False)
        self.assertAlmostEqual(result, 0.0)
    
    # ========================
    # AGE FACTOR TESTS
    # ========================
    def test_age_factor_very_new(self):
        """Test age factor for newly published CVEs"""
        # Less than 7 days -> 1.0
        recent_date = datetime.now() - timedelta(days=2)
        self.assertAlmostEqual(
            self.engine.calculate_vulnerability_age_factor(recent_date),
            1.0
        )
    
    def test_age_factor_one_week(self):
        """Test age factor for 1-week-old CVE"""
        week_old = datetime.now() - timedelta(days=8)
        self.assertAlmostEqual(
            self.engine.calculate_vulnerability_age_factor(week_old),
            0.9
        )
    
    def test_age_factor_one_month(self):
        """Test age factor for 1-month-old CVE"""
        month_old = datetime.now() - timedelta(days=30)
        self.assertAlmostEqual(
            self.engine.calculate_vulnerability_age_factor(month_old),
            0.7
        )
    
    def test_age_factor_old(self):
        """Test age factor for old CVE"""
        old = datetime.now() - timedelta(days=200)
        self.assertAlmostEqual(
            self.engine.calculate_vulnerability_age_factor(old),
            0.3
        )
    
    def test_age_factor_none(self):
        """Test age factor with None date"""
        self.assertAlmostEqual(
            self.engine.calculate_vulnerability_age_factor(None),
            0.5
        )
    
    # ========================
    # TREND FACTOR TESTS
    # ========================
    def test_trend_factor_trending_up(self):
        """Test trend factor for trending up"""
        self.assertAlmostEqual(
            self.engine.calculate_trend_factor("trending_up"),
            1.0
        )
    
    def test_trend_factor_stable(self):
        """Test trend factor for stable"""
        self.assertAlmostEqual(
            self.engine.calculate_trend_factor("stable"),
            0.7
        )
    
    def test_trend_factor_trending_down(self):
        """Test trend factor for trending down"""
        self.assertAlmostEqual(
            self.engine.calculate_trend_factor("trending_down"),
            0.4
        )
    
    # ========================
    # IMPACT SCORE TESTS
    # ========================
    def test_impact_score_critical_asset(self):
        """Test impact score for critical asset"""
        # Criticality 5, age 1.0, trend 1.0
        result = self.engine.calculate_impact_score(5, 1.0, 1.0)
        # (5/5 * 0.6) + (1.0 * 0.2) + (1.0 * 0.2) = 0.6 + 0.2 + 0.2 = 1.0
        self.assertAlmostEqual(result, 1.0)
    
    def test_impact_score_low_asset(self):
        """Test impact score for low criticality asset"""
        # Criticality 1, age 0.3, trend 0.4
        result = self.engine.calculate_impact_score(1, 0.3, 0.4)
        # (1/5 * 0.6) + (0.3 * 0.2) + (0.4 * 0.2) = 0.12 + 0.06 + 0.08 = 0.26
        self.assertAlmostEqual(result, 0.26)
    
    # ========================
    # PRIORITY LEVEL TESTS
    # ========================
    def test_priority_critical(self):
        """Test priority level for critical scores"""
        self.assertEqual(self.engine._get_priority_level(85.0), "CRITICAL")
        self.assertEqual(self.engine._get_priority_level(100.0), "CRITICAL")
    
    def test_priority_high(self):
        """Test priority level for high scores"""
        self.assertEqual(self.engine._get_priority_level(70.0), "HIGH")
        self.assertEqual(self.engine._get_priority_level(79.9), "HIGH")
    
    def test_priority_medium(self):
        """Test priority level for medium scores"""
        self.assertEqual(self.engine._get_priority_level(50.0), "MEDIUM")
        self.assertEqual(self.engine._get_priority_level(59.9), "MEDIUM")
    
    def test_priority_low(self):
        """Test priority level for low scores"""
        self.assertEqual(self.engine._get_priority_level(20.0), "LOW")
        self.assertEqual(self.engine._get_priority_level(39.9), "LOW")
    
    # ========================
    # FULL CALCULATION TESTS
    # ========================
    def test_full_calculation_exploited_critical(self):
        """Test full risk calculation for actively exploited critical vulnerability"""
        risk_score = self.engine.calculate_risk_score(self.vuln, self.asset, self.threat)
        
        # Should be HIGH or CRITICAL
        self.assertIn(risk_score.priority_level, ["CRITICAL", "HIGH"])
        
        # Score should be 0-100
        self.assertGreaterEqual(risk_score.composite_score, 0)
        self.assertLessEqual(risk_score.composite_score, 100)
        
        # Probabilities should be 0-1
        self.assertGreaterEqual(risk_score.base_score, 0)
        self.assertLessEqual(risk_score.base_score, 10)
    
    def test_full_calculation_not_exploited_low_score(self):
        """Test full risk calculation for non-exploited low-severity vulnerability"""
        vuln = Vulnerability(
            id="CVE-2024-5678",
            title="Low severity CVE",
            description="Not a big deal",
            cvss_score=2.5,
            published_date=datetime.now() - timedelta(days=300),
            source="NVD"
        )
        
        asset = Asset(
            id="ASSET-002",
            name="Non-critical system",
            type="workstation",
            criticality=1,
            location="Office",
            owner="User"
        )
        
        threat = ThreatIntelligence(
            vulnerability_id="CVE-2024-5678",
            is_exploited=False,
            epss_score=0.05,
            trend="trending_down"
        )
        
        risk_score = self.engine.calculate_risk_score(vuln, asset, threat)
        
        # Should be LOW
        self.assertEqual(risk_score.priority_level, "LOW")
        
        # Score should be low
        self.assertLess(risk_score.composite_score, 40)
    
    def test_full_calculation_consistency(self):
        """Test that same inputs produce same outputs"""
        risk1 = self.engine.calculate_risk_score(self.vuln, self.asset, self.threat)
        risk2 = self.engine.calculate_risk_score(self.vuln, self.asset, self.threat)
        
        self.assertEqual(risk1.composite_score, risk2.composite_score)
        self.assertEqual(risk1.priority_level, risk2.priority_level)


class TestEdgeCases(unittest.TestCase):
    """Test edge cases and boundary conditions"""
    
    def setUp(self):
        self.engine = RiskCalculationEngine()
    
    def test_all_none_values(self):
        """Test calculation with all None/empty values"""
        vuln = Vulnerability(
            id="CVE-2024-9999",
            title="Unknown",
            description="",
            cvss_score=None,
            published_date=None,
            source="Unknown"
        )
        
        asset = Asset(
            id="ASSET-999",
            name="Unknown",
            type="unknown",
            criticality=1,
            location="Unknown",
            owner="Unknown"
        )
        
        threat = ThreatIntelligence(
            vulnerability_id="CVE-2024-9999",
            is_exploited=False,
            epss_score=None
        )
        
        # Should not crash
        risk_score = self.engine.calculate_risk_score(vuln, asset, threat)
        self.assertIsNotNone(risk_score)
        self.assertGreaterEqual(risk_score.composite_score, 0)


if __name__ == "__main__":
    unittest.main()
