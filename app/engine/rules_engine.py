"""
RulesEngine - Adaptive rules per Fiche Technique Section 2.3
Week 2 - Risk Calculation Engine

Applies multiplicative adjustments to raw scores based on contextual conditions:
- Critical asset + Internet → ×1.5
- CISA KEV (actively exploited) → ×1.4
- Age > 90 days → ×1.2
- GDPR protected data → ×1.2
- Partial mitigation → ×0.7
- DMZ + monitoring → ×0.85

Final score capped at 100.
"""

import json
import os
from typing import Dict, List, Optional, Tuple
from app.models.schemas import RiskFactors, RiskScore, SeverityLevel


class RulesEngine:
    """Apply adaptive rules to adjust risk scores"""
    
    def __init__(self, config_path: Optional[str] = None):
        """
        Initialize with configuration
        
        Args:
            config_path: Path to config.json
        """
        self.config = self._load_config(config_path)
        self.rules = self.config.get('adaptive_rules', {})
    
    
    def _load_config(self, config_path: Optional[str]) -> dict:
        """Load configuration from JSON file"""
        if config_path is None:
            config_path = os.path.join(
                os.path.dirname(__file__), 
                '..', '..', 
                'config', 'config.json'
            )
        
        if not os.path.exists(config_path):
            print(f"  Config not found at {config_path}, using defaults")
            return self._default_config()
        
        with open(config_path, 'r') as f:
            return json.load(f)
    
    
    def _default_config(self) -> dict:
        """Default configuration"""
        return {
            'adaptive_rules': {
                'critical_asset_internet': {'multiplier': 1.5},
                'cisa_kev_listed': {'multiplier': 1.4},
                'age_over_90_days': {'multiplier': 1.2},
                'gdpr_asset': {'multiplier': 1.2},
                'partial_mitigation': {'multiplier': 0.7},
                'dmz_isolated_monitoring': {'multiplier': 0.85}
            }
        }
    
    
    def apply_rules(self, 
                   raw_score: float, 
                   factors: RiskFactors) -> Tuple[float, List[str]]:
        """
        Apply all applicable adaptive rules
        
        Multipliers are accumulated: if 2 rules apply (1.5 and 1.2), 
        result is score × 1.5 × 1.2
        
        Final score capped at 100.
        
        Args:
            raw_score: Base composite score (0-100)
            factors: Risk factors used to determine applicable rules
            
        Returns:
            Tuple of (adjusted_score, applied_rules_list)
        """
        applied_rules = []
        adjusted_score = raw_score
        multiplier_total = 1.0
        
        # Rule 1: Critical asset + Internet exposure
        if self._check_critical_asset_internet(factors):
            rule_name = 'critical_asset_internet'
            multiplier = self.rules.get(rule_name, {}).get('multiplier', 1.5)
            multiplier_total *= multiplier
            applied_rules.append(f"{rule_name}(×{multiplier})")
        
        # Rule 2: CISA KEV (actively exploited)
        if self._check_cisa_kev_listed(factors):
            rule_name = 'cisa_kev_listed'
            multiplier = self.rules.get(rule_name, {}).get('multiplier', 1.4)
            multiplier_total *= multiplier
            applied_rules.append(f"{rule_name}(×{multiplier})")
        
        # Rule 3: Age > 90 days without patch
        if self._check_age_over_90_days(factors):
            rule_name = 'age_over_90_days'
            multiplier = self.rules.get(rule_name, {}).get('multiplier', 1.2)
            multiplier_total *= multiplier
            applied_rules.append(f"{rule_name}(×{multiplier})")
        
        # Rule 4: GDPR protected data
        if self._check_gdpr_asset(factors):
            rule_name = 'gdpr_asset'
            multiplier = self.rules.get(rule_name, {}).get('multiplier', 1.2)
            multiplier_total *= multiplier
            applied_rules.append(f"{rule_name}(×{multiplier})")
        
        # Rule 5: Partial mitigation (reduce risk)
        if self._check_partial_mitigation(factors):
            rule_name = 'partial_mitigation'
            multiplier = self.rules.get(rule_name, {}).get('multiplier', 0.7)
            multiplier_total *= multiplier
            applied_rules.append(f"{rule_name}(×{multiplier})")
        
        # Rule 6: DMZ with active monitoring (reduce risk)
        if self._check_dmz_isolated_monitoring(factors):
            rule_name = 'dmz_isolated_monitoring'
            multiplier = self.rules.get(rule_name, {}).get('multiplier', 0.85)
            multiplier_total *= multiplier
            applied_rules.append(f"{rule_name}(×{multiplier})")
        
        # Apply total multiplier
        adjusted_score = raw_score * multiplier_total
        
        # Cap at 100
        adjusted_score = min(adjusted_score, 100.0)
        adjusted_score = round(adjusted_score, 2)
        
        return adjusted_score, applied_rules
    
    
    # ========================
    # RULE CONDITION CHECKS
    # ========================
    
    def _check_critical_asset_internet(self, factors: RiskFactors) -> bool:
        """
        Condition: Criticality = 3 (Critical) AND Exposure = 3 (Internet)
        Justification: Maximum vulnerability + maximum exposure = immediate business risk
        """
        return factors.asset_criticality == 3 and factors.asset_exposure == 3
    
    
    def _check_cisa_kev_listed(self, factors: RiskFactors) -> bool:
        """
        Condition: is_exploited_active = True (from CISA KEV)
        Justification: Active exploitation confirmed in the wild — maximum urgency
        """
        return factors.is_exploited_active
    
    
    def _check_age_over_90_days(self, factors: RiskFactors) -> bool:
        """
        Condition: vulnerability_age_days > 90 AND not patched
        Justification: Critical delay — exploitation window widens over time
        """
        return factors.vulnerability_age_days > 90 and not factors.is_patched
    
    
    def _check_gdpr_asset(self, factors: RiskFactors) -> bool:
        """
        Condition: has_personal_data = True
        Justification: Legal obligation of enhanced protection — regulatory risk
        """
        return factors.has_personal_data
    
    
    def _check_partial_mitigation(self, factors: RiskFactors) -> bool:
        """
        Condition: has_compensating_control = True
        Justification: Compensating control (WAF, IDS, patch) in place — risk reduction
        """
        return factors.has_compensating_control
    
    
    def _check_dmz_isolated_monitoring(self, factors: RiskFactors) -> bool:
        """
        Condition: exposure = 2 (DMZ) AND monitoring_active = True
        Justification: Controlled environment — detection more probable, impact reduced
        """
        return factors.asset_exposure == 2 and factors.monitoring_active
    
    
    def explain_rules(self) -> str:
        """Return human-readable explanation of all rules"""
        explanation = "=== ADAPTIVE RULES (Fiche Technique 2.3) ===\n\n"
        
        for rule_name, rule_config in self.rules.items():
            multiplier = rule_config.get('multiplier', 1.0)
            description = rule_config.get('description', 'No description')
            explanation += f"• {rule_name}: ×{multiplier}\n  → {description}\n\n"
        
        return explanation
