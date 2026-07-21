"""
Normalizer - Score normalization to [0, 1] range
Week 2 - Risk Calculation Engine
Per Fiche Technique: "Tous les paramètres sont normalisés entre 0 et 1 avant application"
"""

import math
from typing import Optional


class ScoreNormalizer:
    """Normalize various score types to [0, 1] range"""
    
    @staticmethod
    def normalize_cvss(cvss_score: Optional[float], max_cvss: float = 10.0) -> float:
        """
        Normalize CVSS score (0-10) to [0, 1]
        
        Formula: cvss_norm = cvss_score / 10
        
        Args:
            cvss_score: Raw CVSS score (0-10) or None
            max_cvss: Maximum CVSS value (default 10)
            
        Returns:
            Normalized score [0, 1]
        """
        if cvss_score is None:
            return 0.0
        
        normalized = min(cvss_score / max_cvss, 1.0)
        return round(normalized, 4)
    
    
    @staticmethod
    def normalize_epss(epss_score: Optional[float], max_epss: float = 1.0) -> float:
        """
        Normalize EPSS score (0-1) - already normalized
        
        EPSS from FIRST.org is already in [0, 1] range
        
        Args:
            epss_score: Raw EPSS score (0-1) or None
            max_epss: Maximum EPSS value (default 1.0)
            
        Returns:
            Normalized score [0, 1]
        """
        if epss_score is None:
            return 0.0
        
        normalized = min(epss_score / max_epss, 1.0)
        return round(normalized, 4)
    
    
    @staticmethod
    def normalize_criticality(criticality: int, max_criticality: int = 3) -> float:
        """
        Normalize asset criticality (1-3) to [0, 1]
        
        Formula: crit_norm = criticality / 3
        - 1 (Low) → 0.333
        - 2 (Medium) → 0.667
        - 3 (Critical) → 1.0
        
        Args:
            criticality: Asset criticality level (1-3)
            max_criticality: Maximum criticality value (default 3)
            
        Returns:
            Normalized score [0, 1]
        """
        if criticality < 1:
            criticality = 1
        if criticality > max_criticality:
            criticality = max_criticality
            
        normalized = criticality / max_criticality
        return round(normalized, 4)
    
    
    @staticmethod
    def normalize_exposure(exposure: int, max_exposure: int = 3) -> float:
        """
        Normalize network exposure (1-3) to [0, 1]
        
        - 1 (Internal) → 0.333
        - 2 (DMZ) → 0.667
        - 3 (Internet) → 1.0
        
        Args:
            exposure: Network exposure level (1-3)
            max_exposure: Maximum exposure value (default 3)
            
        Returns:
            Normalized score [0, 1]
        """
        if exposure < 1:
            exposure = 1
        if exposure > max_exposure:
            exposure = max_exposure
            
        normalized = exposure / max_exposure
        return round(normalized, 4)
    
    
    @staticmethod
    def normalize_age(age_days: int, normalization_period: int = 365) -> float:
        """
        Normalize vulnerability age to [0, 1]
        
        Formula: age_norm = min(age_days / 365, 1.0)
        - Newer vulnerabilities (0 days) → 0.0 (BONUS: penalizes old vulns)
        - 90 days old → 0.246
        - 365 days old → 1.0 (no change factor)
        
        Rationale: Older unpatched vulnerabilities are MORE dangerous
        
        Args:
            age_days: Days since CVE publication
            normalization_period: Period for normalization (default 365 days)
            
        Returns:
            Normalized score [0, 1]
        """
        if age_days < 0:
            age_days = 0
            
        normalized = min(age_days / normalization_period, 1.0)
        return round(normalized, 4)
    
    
    @staticmethod
    def normalize_exploitation_status(is_exploited: bool, epss_score: Optional[float] = None) -> float:
        """
        Normalize exploitation status to [0, 1]
        
        If actively exploited (CISA KEV): max value
        Otherwise: use EPSS score if available
        
        Args:
            is_exploited: Is vulnerability actively exploited (CISA KEV)
            epss_score: EPSS probability score (optional)
            
        Returns:
            Normalized score [0, 1]
        """
        if is_exploited:
            return 1.0  # Maximum exploitation risk
        
        if epss_score is not None:
            return min(epss_score, 1.0)
        
        return 0.0
    
    
    @classmethod
    def normalize_all(cls, 
                     cvss_score: Optional[float] = None,
                     epss_score: Optional[float] = None,
                     criticality: int = 1,
                     exposure: int = 1,
                     age_days: int = 0,
                     is_exploited: bool = False) -> dict:
        """
        Normalize all scores at once
        
        Returns:
            Dictionary with all normalized values
        """
        return {
            'cvss_normalized': cls.normalize_cvss(cvss_score),
            'epss_normalized': cls.normalize_epss(epss_score),
            'criticality_normalized': cls.normalize_criticality(criticality),
            'exposure_normalized': cls.normalize_exposure(exposure),
            'age_normalized': cls.normalize_age(age_days),
            'exploitation_normalized': cls.normalize_exploitation_status(is_exploited, epss_score)
        }
