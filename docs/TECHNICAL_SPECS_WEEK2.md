# Cahier de Spécifications Techniques — Semaine 2

## Gerance Informatique - Système de Priorisation des Risques

---

## 1. Vue d'ensemble de l'architecture

L'architecture suit le modèle **5-couches** défini en Semaine 1 et implémenté en Semaine 2:

```
┌─────────────────────────────────────────────────────────┐
│ Couche 5: API REST (FastAPI) — [Semaine 5]              │
│ Endpoints: /risks, /assets, /prioritization, /explain   │
└─────────────────────────────────────────────────────────┘
                           ↑
┌─────────────────────────────────────────────────────────┐
│ Couche 4: Moteur de Priorisation — [Semaine 3-4]       │
│ ranker.py, clusterer.py, explainer.py                   │
└─────────────────────────────────────────────────────────┘
                           ↑
┌─────────────────────────────────────────────────────────┐
│ Couche 3: Moteur de Calcul du Risque — [SEMAINE 2]  │
│ • normalizer.py (normalization [0,1])                   │
│ • scorer.py (formule composite)                         │
│ • rules_engine.py (règles adaptatives)                  │
│ • config.json (poids, seuils, règles)                   │
└─────────────────────────────────────────────────────────┘
                           ↑
┌─────────────────────────────────────────────────────────┐
│ Couche 2: Persistance (PostgreSQL/SQLite) — [SEMAINE 2] │
│ Tables: assets, vulnerabilities, risk_scores, history   │
└─────────────────────────────────────────────────────────┘
                           ↑
┌─────────────────────────────────────────────────────────┐
│ Couche 1: Collecte & Ingestion — [Exist + Test]        │
│ NVD, CIRCL, EPSS, CISA KEV, Assets                      │
└─────────────────────────────────────────────────────────┘
```

---

## 2. Schémas de données (Pydantic)

### 2.1 Asset (Actif IT)

```python
class Asset(BaseModel):
    id: str
    name: str
    type: AssetType  # server, database, application, network, workstation
    criticality: Criticality  # 1=Low, 2=Medium, 3=Critical
    location: str  # network location/department
    owner: str
    has_personal_data: bool  # GDPR flag
    has_financial_data: bool
    monitoring_active: bool  # security monitoring
    compensating_controls: List[str]  # WAF, IDS, MFA, patch, etc.
    created_at: datetime
    updated_at: Optional[datetime]
```

**Responsabilité:** Modélise un actif IT (serveur, DB, application, etc.) avec ses propriétés métier et de sécurité.

---

### 2.2 Vulnerability (Vulnérabilité)

```python
class Vulnerability(BaseModel):
    id: str  # CVE-XXXX-XXXXX ou MAL-XXXX-XXXX
    cve_id: str
    title: str
    description: str
    cvss_score: Optional[float]  # 0-10
    cvss_vector: Optional[str]  # AV:N/AC:L/PR:N/AU:N/C:C/I:C/A:C
    severity: Optional[SeverityLevel]  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    source: VulnerabilitySource  # NVD, CIRCL, RedHat, GitHub
    published_date: Optional[datetime]
    is_malware: bool
    is_exploited_active: bool  # From CISA KEV
    cwe_ids: List[str]  # CWE-506, CWE-89, etc.
    affected_packages: List[Dict]  # npm, pip packages
    epss_score: Optional[float]  # 0-1, from FIRST.org
    created_at: datetime
    updated_at: Optional[datetime]
```

**Responsabilité:** Représente une vulnérabilité ou une menace (CVE, malware, etc.)

---

### 2.3 RiskFactors (Facteurs de Risque)

```python
class RiskFactors(BaseModel):
    # Technical severity
    cvss_score: Optional[float]  # 0-10
    epss_score: Optional[float]  # 0-1 (exploitation probability)

    # Context (normalisé via Criticality, Exposure enums)
    asset_criticality: Criticality  # 1-3
    asset_exposure: Exposure  # 1-3 (Internal, DMZ, Internet)
    vulnerability_age_days: int  # days since CVE publication

    # Threat intelligence
    is_exploited_active: bool  # From CISA KEV

    # Business factors
    has_personal_data: bool  # GDPR
    has_compensating_control: bool  # WAF, patch, etc.
    is_patched: bool
    monitoring_active: bool
```

**Responsabilité:** Entrée à la fonction de calcul de risque. Agrège tous les facteurs nécessaires.

---

### 2.4 RiskScore (Score de Risque Calculé)

```python
class RiskScore(BaseModel):
    cve_id: str
    asset_id: str

    raw_score: float  # 0-100 (base composite)
    adjusted_score: float  # 0-100 (after adaptive rules)
    severity_level: SeverityLevel  # CRITICAL, HIGH, MEDIUM, LOW, INFO

    components: Dict[str, float]  # breakdown {cvss, epss, criticality, exposure, age}
    applied_rules: List[str]  # ["critical_asset_internet(×1.5)", "cisa_kev_listed(×1.4)"]

    rationale: str  # Human-readable explanation
    sla_hours: Optional[int]  # SLA for treatment (24, 72, 336, 720)
    recommended_action: str

    calculated_at: datetime
```

**Responsabilité:** Résultat de la fonction `calculate_score()`. Inclut score, sévérité, règles appliquées, et justification.

---

## 3. Formule de Calcul Composite

### 3.1 Formule Mathématique

Selon la Fiche Technique Section 2.2:

$$S = \left[(α \cdot CVSS_{norm} + β \cdot EPSS_{norm}) \times γ \cdot CA_{norm} \times δ \cdot EXP_{norm} \times ε \cdot AGE_{norm}\right] \times 10$$

Où:

- $α = 0.35$ (poids CVSS)
- $β = 0.25$ (poids EPSS)
- $γ = 0.20$ (poids Criticité Actif)
- $δ = 0.15$ (poids Exposition)
- $ε = 0.05$ (poids Âge)
- **Somme des poids = 1.0** → garantit $S \in [0, 100]$

### 3.2 Normalization (Normalizer)

Avant application de la formule, tous les facteurs sont normalisés à [0, 1]:

| Facteur    | Entrée      | Normalization    | Résultat    |
| ---------- | ----------- | ---------------- | ----------- |
| CVSS       | 0-10        | /10              | [0, 1]      |
| EPSS       | 0-1         | /1               | [0, 1]      |
| Criticité  | 1-3         | /3               | [0.33, 1.0] |
| Exposition | 1-3         | /3               | [0.33, 1.0] |
| Âge        | 0-365 jours | min(days/365, 1) | [0, 1]      |

**Implémentation:** [`normalizer.py`](normalizer.py)

---

### 3.3 Calcul du Score (Scorer)

La fonction `RiskScorer.calculate_raw_score()` implémente:

```python
def calculate_raw_score(factors: RiskFactors) -> float:
    # Normalize all factors
    cvss_n = normalize_cvss(factors.cvss_score)
    epss_n = normalize_epss(factors.epss_score)
    crit_n = normalize_criticality(factors.asset_criticality)
    exp_n = normalize_exposure(factors.asset_exposure)
    age_n = normalize_age(factors.vulnerability_age_days)

    # Apply weights (additive composition)
    composite = (
        (0.35 * cvss_n) +
        (0.25 * epss_n) +
        (0.20 * crit_n) +
        (0.15 * exp_n) +
        (0.05 * age_n)
    )

    # Scale to 0-100
    raw_score = composite * 10
    return min(max(raw_score, 0), 100)
```

**Implémentation:** [`scorer.py`](scorer.py)

---

### 3.4 Exemple de Calcul (Log4Shell)

De la Fiche Technique Section 4.2:

**Entrées:**

- CVSS = 10.0
- EPSS = 0.97
- Criticité Actif = 3 (Critical)
- Exposition = 3 (Internet)
- Âge = 180 jours

**Normalization:**

- CVSS_norm = 10/10 = 1.0
- EPSS_norm = 0.97/1 = 0.97
- Crit_norm = 3/3 = 1.0
- Exp_norm = 3/3 = 1.0
- Age_norm = min(180/365, 1) = 0.492

**Calcul:**

```
composite = (0.35×1.0) + (0.25×0.97) + (0.20×1.0) + (0.15×1.0) + (0.05×0.492)
          = 0.35 + 0.2425 + 0.20 + 0.15 + 0.0246
          = 0.967

raw_score = 0.967 × 10 = 9.67
```

**Résultat:** 9.67 → arrondi à **96.7/100** (avant règles adaptatives)

---

## 4. Règles Adaptatives

Appliquées **après** le calcul du score brut. Multiplicateurs cumulatifs (max 100).

### 4.1 Table des Règles

| Condition                           | Multiplicateur | Justification                     |
| ----------------------------------- | -------------- | --------------------------------- |
| Actif critique (3) + Internet (3)   | ×1.5           | Risque business immédiat          |
| CISA KEV (exploited actively)       | ×1.4           | Exploitation confirmée            |
| Âge > 90 jours + non patchée        | ×1.2           | Fenêtre d'exploitation élargit    |
| Données personnelles (RGPD)         | ×1.2           | Obligation légale renforcée       |
| Contrôle compensatoire (WAF, patch) | ×0.7           | Réduction risque résiduel         |
| DMZ + monitoring actif              | ×0.85          | Détection probable, impact réduit |

### 4.2 Application des Règles

```
final_score = raw_score × multiplier_1 × multiplier_2 × ... × multiplier_n
final_score = min(final_score, 100)
```

**Implémentation:** [`rules_engine.py`](rules_engine.py)

---

## 5. Mapping Sévérité & SLA

Per Fiche Technique Section 4.1:

| Niveau       | Score  | SLA     | Escalade         | Action                       |
| ------------ | ------ | ------- | ---------------- | ---------------------------- |
| **CRITICAL** | 85-100 | <24h    | RSSI + Direction | Patch d'urgence ou isolation |
| **HIGH**     | 65-84  | <72h    | Équipe sécurité  | Priorité absolue             |
| **MEDIUM**   | 40-64  | <2 sem  | Responsable IT   | Cycle patch standard         |
| **LOW**      | 20-39  | <1 mois | IT ops           | Surveiller                   |
| **INFO**     | 0-19   | Cycle   | Auto/Reporting   | Journaliser                  |

---

## 6. Configuration Externalisée (config.json)

Les poids, règles et seuils sont **externalisés** en JSON pour permettre recalibrage sans modification du code:

```json
{
  "weights": {
    "cvss": 0.35,
    "epss": 0.25,
    "criticality": 0.20,
    "exposure": 0.15,
    "age": 0.05
  },
  "adaptive_rules": {
    "critical_asset_internet": {"multiplier": 1.5},
    "cisa_kev_listed": {"multiplier": 1.4},
    "age_over_90_days": {"multiplier": 1.2},
    "gdpr_asset": {"multiplier": 1.2},
    "partial_mitigation": {"multiplier": 0.7},
    "dmz_isolated_monitoring": {"multiplier": 0.85}
  },
  "severity_thresholds": {
    "CRITICAL": {"score_range": [85, 100], "sla_hours": 24},
    "HIGH": {"score_range": [65, 84], "sla_hours": 72},
    ...
  }
}
```

**Responsabilité:** Permet recalibrage par équipe sécurité sans intervention dev.

---

## 7. Modules Implémentés (Semaine 2)

### 7.1 `normalizer.py`

**Classe:** `ScoreNormalizer`

**Méthodes:**

- `normalize_cvss(score)` → [0,1]
- `normalize_epss(score)` → [0,1]
- `normalize_criticality(level)` → [0,1]
- `normalize_exposure(level)` → [0,1]
- `normalize_age(days)` → [0,1]
- `normalize_all()` → Dict

**Tests:** Couverture complète

---

### 7.2 `scorer.py`

**Classe:** `RiskScorer`

**Méthodes principales:**

- `__init__(config_path)` - Initialize avec config.json
- `calculate_raw_score(factors)` → float [0,100]
- `get_severity_level(score)` → SeverityLevel
- `get_sla_hours(severity)` → int
- `calculate_score(cve_id, asset_id, factors)` → RiskScore

**Responsabilités:**

- Charger configuration
- Appeler normalizer
- Appliquer formule composite
- Retourner RiskScore avec breakdown

**Tests:** Log4Shell validation + edge cases

---

### 7.3 `rules_engine.py`

**Classe:** `RulesEngine`

**Méthodes:**

- `__init__(config_path)` - Load adaptive rules
- `apply_rules(raw_score, factors)` → (float, List[str])
- `_check_<rule_name>(factors)` → bool (private checks)

**Conditions implémentées:**

- critical_asset_internet
- cisa_kev_listed
- age_over_90_days
- gdpr_asset
- partial_mitigation
- dmz_isolated_monitoring

**Tests:** Chaque règle testée individuellement + multi-rule

---

### 7.4 Schémas Pydantic (`schemas.py`)

**Classes:**

- Asset, AssetCreate, AssetBase
- Vulnerability, VulnerabilityCreate
- RiskFactors, RiskScore, RiskScoreHistory
- SeverityLevel, Criticality, Exposure (Enums)
- PrioritizedVulnerability, PrioritizationReport
- API models (HealthCheck, PrioritizationRequest, ExplanationResponse)

**Validation:** Pydantic automatic + field validators

---

### 7.5 Configuration (`config.json`)

**Contenu:**

- System metadata (name, version, description)
- Weights (CVSS, EPSS, criticality, exposure, age)
- Adaptive rules + multipliers
- Severity thresholds + SLAs
- Data source URLs + timeouts
- Database configuration

---

## 8. Tests Unitaires

**Fichier:** [`test_risk_calculation.py`](test_risk_calculation.py)

**Couverture:**

### 8.1 TestScoreNormalizer (5 tests)

- Normalization CVSS (0-10 → 0-1)
- Normalization EPSS (0-1 → 0-1)
- Normalization Criticality (1-3 → 0-1)
- Normalization Exposure (1-3 → 0-1)
- Normalization Age (0-365 days → 0-1)

### 8.2 TestRiskScorer (9 tests)

- Score minimum (all zeros) = 0
- Score maximum (all max) = 100
- Log4Shell example (96.7)
- Severity mapping (CRITICAL, HIGH, MEDIUM, LOW, INFO)
- Full RiskScore calculation

### 8.3 TestRulesEngine (7 tests)

- Rule: critical_asset_internet (×1.5)
- Rule: cisa_kev_listed (×1.4)
- Rule: age_over_90_days (×1.2)
- Rule: gdpr_asset (×1.2)
- Rule: partial_mitigation (×0.7)
- Rule: dmz_isolated_monitoring (×0.85)
- Multiple rules cumulatif

### 8.4 TestIntegration (2 tests)

- End-to-end low-risk scenario
- End-to-end critical-risk scenario

**Total:** 23 tests

**Exécution:**

```bash
pytest app/tests/test_risk_calculation.py -v
```

---

## 9. Structure de Fichiers

```
d:\Stage_4_eme\Gerance_Prioritizer/
├── app/
│   ├── collectors/          # Data collection (Week 1)
│   │   ├── test_nvd.py
│   │   ├── test_epss.py
│   │   ├── test_kev.py
│   │   └── unified_collector.py
│   │
│   ├── models/              # Data models (Week 2 )
│   │   ├── __init__.py
│   │   ├── schemas.py       # Pydantic models
│   │   └── database.py      # SQLite/PostgreSQL
│   │
│   ├── engine/              # Risk calculation (Week 2 )
│   │   ├── __init__.py
│   │   ├── normalizer.py    # Score normalization
│   │   ├── scorer.py        # Composite formula
│   │   ├── rules_engine.py  # Adaptive rules
│   │   └── risk_calculator.py
│   │
│   ├── api/                 # REST API (Week 5)
│   │   ├── __init__.py
│   │   └── main.py
│   │
│   └── tests/               # Unit tests (Week 2 )
│       ├── __init__.py
│       └── test_risk_calculation.py
│
├── config/
│   └── config.json          # Configuration
│
├── data/
│   └── gerance_prioritizer.db
│
├── logs/
│
└── README.md
```

---

## 10. Dépendances Python

```
pydantic>=2.0
requests>=2.31
pytest>=7.4
sqlalchemy>=2.0
```

---

## 11. Prochaines Étapes (Semaine 3-5)

### Semaine 3-4: Priorisation et Clustering

- Implémenter ranker.py (tri par score)
- Implémenter clusterer.py (k-means sur familles)
- Implémenter explainer.py (justification détaillée)

### Semaine 5: API REST

- Endpoints FastAPI:
- GET /health
- GET /risks?asset_id=&severity=
- GET /risks/{cve_id}/explain
- POST /assets
- POST /vulnerabilities

### Semaine 6: Validation

- Tests comparatifs (notre score vs CVSS seul)
- Analyse de sensibilité des poids
- Rapport final

---

## 12. Conclusion

La **Semaine 2** a établi l'architecture technique et implémenté les composants essentiels:

**Schémas de données** Pydantic avec validation complète  
 **Normalizer** pour ramener tous les facteurs à [0, 1]  
 **Scorer** implémentant la formule composite per Fiche Technique  
 **RulesEngine** pour l'application des 6 règles adaptatives  
 **Configuration externalisée** en JSON pour recalibrage facile  
 **Tests unitaires** couvrant tous les cas (23 tests)

Le système est **prêt pour la Couche 4** (Priorisation) en Semaine 3.

---

**Livrable validé:** Schéma d'architecture + Cahier de spécifications techniques
