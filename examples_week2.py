"""
Example Usage - Risk Calculation System
Week 2 - Technical Architecture Demonstration
"""

import sys
import os
from datetime import datetime

# Add app to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from app.engine.scorer import RiskScorer
from app.engine.rules_engine import RulesEngine
from app.models.schemas import RiskFactors, Criticality, Exposure, SeverityLevel


def example_log4shell():
    """
    Example 1: Log4Shell vulnerability on critical payment server
    CVE-2021-44228 — CVSS 10.0, EPSS 0.97, Critical asset, Internet-exposed, 180 days old
    """
    print("=" * 80)
    print("EXAMPLE 1: Log4Shell (CVE-2021-44228)")
    print("=" * 80)
    print()
    
    # Initialize components
    scorer = RiskScorer()
    rules_engine = RulesEngine()
    
    # Define risk factors
    factors = RiskFactors(
        cvss_score=10.0,
        epss_score=0.97,
        asset_criticality=Criticality.CRITICAL,
        asset_exposure=Exposure.INTERNET,
        vulnerability_age_days=180,
        is_exploited_active=True,  # CISA KEV
        has_personal_data=True,  # Payment data = PCI-DSS
        is_patched=False
    )
    
    # Calculate raw score
    risk_score = scorer.calculate_score(
        cve_id="CVE-2021-44228",
        asset_id="payment-server-01",
        factors=factors
    )
    
    print(f"CVE:                     {risk_score.cve_id}")
    print(f"Asset:                   {risk_score.asset_id}")
    print(f"Raw Score:               {risk_score.raw_score}/100")
    print(f"Severity:                {risk_score.severity_level.value}")
    print(f"SLA:                     {risk_score.sla_hours} hours")
    print(f"Recommended Action:      {risk_score.recommended_action}")
    print()
    
    # Apply adaptive rules
    adjusted_score, applied_rules = rules_engine.apply_rules(risk_score.raw_score, factors)
    
    print("Adaptive Rules Applied:")
    for rule in applied_rules:
        print(f"  • {rule}")
    print()
    
    print(f"Adjusted Score (after rules): {adjusted_score}/100")
    print()
    
    # Component breakdown
    print("Score Component Breakdown:")
    for component, value in risk_score.components.items():
        print(f"  {component:20s}: {value:6.2f}")
    print()
    
    print(f"Rationale: {risk_score.rationale}")
    print()


def example_npm_malware():
    """
    Example 2: Malware in npm package
    MAL-2026-5643 — parket-slot, no CVSS, internal asset, but malware
    """
    print("=" * 80)
    print("EXAMPLE 2: Malware in npm package (MAL-2026-5643)")
    print("=" * 80)
    print()
    
    scorer = RiskScorer()
    rules_engine = RulesEngine()
    
    # Malware typically has no CVSS but should still be scored high
    factors = RiskFactors(
        cvss_score=None,  # Malware, no CVSS
        epss_score=0.3,   # Moderate exploitation potential
        asset_criticality=Criticality.MEDIUM,
        asset_exposure=Exposure.INTERNAL,  # Internal development
        vulnerability_age_days=7,  # Recently discovered
        is_exploited_active=False,
        has_personal_data=False
    )
    
    risk_score = scorer.calculate_score(
        cve_id="MAL-2026-5643",
        asset_id="dev-workstation-05",
        factors=factors
    )
    
    print(f"Malware:                 {risk_score.cve_id}")
    print(f"Asset:                   {risk_score.asset_id}")
    print(f"Raw Score:               {risk_score.raw_score}/100")
    print(f"Severity:                {risk_score.severity_level.value}")
    print(f"Recommended Action:      {risk_score.recommended_action}")
    print()
    print(f"Rationale: {risk_score.rationale}")
    print()


def example_low_risk():
    """
    Example 3: Low-risk XSS in test environment
    CVSS 3.7, internal only, low criticality
    """
    print("=" * 80)
    print("EXAMPLE 3: Low-Risk XSS (Test Environment)")
    print("=" * 80)
    print()
    
    scorer = RiskScorer()
    
    factors = RiskFactors(
        cvss_score=3.7,
        epss_score=0.05,
        asset_criticality=Criticality.LOW,
        asset_exposure=Exposure.INTERNAL,
        vulnerability_age_days=15,
        is_exploited_active=False,
        has_personal_data=False,
        has_compensating_control=True,  # WAF enabled
        monitoring_active=True
    )
    
    risk_score = scorer.calculate_score(
        cve_id="CVE-2024-00001",
        asset_id="test-app-01",
        factors=factors
    )
    
    print(f"CVE:                     {risk_score.cve_id}")
    print(f"Asset:                   {risk_score.asset_id}")
    print(f"Raw Score:               {risk_score.raw_score}/100")
    print(f"Severity:                {risk_score.severity_level.value}")
    print(f"SLA:                     {risk_score.sla_hours} hours")
    print()
    print(f"Rationale: {risk_score.rationale}")
    print()


def example_configuration():
    """
    Example 4: Show current configuration
    """
    print("=" * 80)
    print("EXAMPLE 4: Current Configuration")
    print("=" * 80)
    print()
    
    scorer = RiskScorer()
    print("Weights (from config.json):")
    for weight_name, weight_value in scorer.weights.items():
        print(f"  {weight_name:20s}: {weight_value:.2f}")
    print(f"  {'TOTAL':20s}: {sum(scorer.weights.values()):.2f}")
    print()
    
    rules_engine = RulesEngine()
    print("Adaptive Rules:")
    print(rules_engine.explain_rules())


def main():
    """Run all examples"""
    print("\n")
    print("╔" + "=" * 78 + "╗")
    print("║" + " " * 78 + "║")
    print("║" + "  GERANCE INFORMATIQUE - RISK PRIORITIZATION SYSTEM  ".center(78) + "║")
    print("║" + "  Week 2 - Technical Architecture Examples  ".center(78) + "║")
    print("║" + " " * 78 + "║")
    print("╚" + "=" * 78 + "╝")
    print("\n")
    
    example_log4shell()
    print("\n")
    
    example_npm_malware()
    print("\n")
    
    example_low_risk()
    print("\n")
    
    example_configuration()
    
    print("=" * 80)
    print("All examples completed successfully! ✅")
    print("=" * 80)


if __name__ == "__main__":
    main()
