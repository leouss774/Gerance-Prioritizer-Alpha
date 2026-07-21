"""
Gerance Prioritizer - MLSECOPS Risk Dashboard
=============================================
Minimalist Streamlit dashboard for vulnerability exploration,
risk prioritization with rules engine, and AI-powered explanations.
"""

import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import sys, os
from datetime import datetime
from typing import Dict, List, Optional, Tuple

# Path setup
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.models.schemas import (
    Asset, Vulnerability, ThreatIntelligence, RiskFactors,
    Criticality, Exposure, SeverityLevel
)
from app.collectors.csv_collector import CSVVulnerabilityCollector
from app.engine.risk_calculator import RiskCalculationEngine
from app.engine.rules_engine import RulesEngine
from app.engine.scorer import RiskScorer
from app.models.database import get_db_connection

# ── PAGE CONFIG ─────────────────────────────────────────────────────
st.set_page_config(
    page_title="Gerance Prioritizer",
    page_icon=None,
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── THEME ────────────────────────────────────────────────────────────
st.markdown("""
<style>
    .stApp { background: #0a0e17; }
    div[data-testid="metric-container"] {
        background: linear-gradient(135deg, #121926 0%, #1a2332 100%);
        border: 1px solid #1e2d45;
        border-radius: 12px;
        padding: 16px 20px;
        box-shadow: 0 4px 20px rgba(0,0,0,0.3);
    }
    div[data-testid="metric-container"] label { color: #8899b4 !important; font-size: 0.8rem !important; }
    div[data-testid="metric-container"] div[data-testid="metric-value"] {
        color: #e0e7f0 !important; font-size: 2rem !important; font-weight: 700;
    }
    div[data-testid="stDataFrame"] { border: 1px solid #1e2d45; border-radius: 8px; }
    .stDataFrame { background: #0d1520; }
    section[data-testid="stSidebar"] { background: #0d1520; border-right: 1px solid #1e2d45; }
    section[data-testid="stSidebar"] .stSelectbox label { color: #8899b4; }
    .stTabs [data-baseweb="tab-list"] { gap: 0; border-bottom: 2px solid #1e2d45; }
    .stTabs [data-baseweb="tab"] {
        color: #8899b4; font-weight: 600; font-size: 0.9rem;
        padding: 12px 24px; border-radius: 0;
    }
    .stTabs [aria-selected="true"] { color: #00d4aa !important; border-bottom: 2px solid #00d4aa; }
    .stButton button {
        background: linear-gradient(135deg, #00d4aa 0%, #00b894 100%);
        color: #0a0e17; font-weight: 700; border: none; border-radius: 8px;
        transition: all 0.2s;
    }
    .stButton button:hover { transform: translateY(-1px); box-shadow: 0 6px 20px rgba(0,212,170,0.3); }
    .streamlit-expanderHeader { background: #121926; border: 1px solid #1e2d45; border-radius: 8px; }
    h1, h2, h3 { color: #e0e7f0 !important; }
    p, li { color: #8899b4; }
</style>
""", unsafe_allow_html=True)

# ── SESSION STATE ───────────────────────────────────────────────────
for key, default in [
    ("data_loaded", False),
    ("vulnerabilities", []),
    ("threat_intel", {}),
    ("assets", []),
    ("risk_scores", []),
    ("risk_df", pd.DataFrame()),
    ("vuln_df", pd.DataFrame()),
]:
    if key not in st.session_state:
        st.session_state[key] = default


# ====================================================================
# DATA LOADING
# ====================================================================
@st.cache_data(ttl=300)
def load_vulnerabilities_from_csv() -> Tuple[List[Vulnerability], Dict[str, ThreatIntelligence]]:
    """Load vulnerabilities + threat intel from CSV files."""
    base = os.path.join(os.path.dirname(__file__), "..", "data")
    collector = CSVVulnerabilityCollector(
        vulnerabilities_path=os.path.join(base, "vulnerabilities_sample.csv"),
        threat_intelligence_path=os.path.join(base, "threat_intelligence_sample.csv"),
    )
    return collector.collect_all()


def _safe_row_get(row, key, default=None):
    """Safely get a column from sqlite3.Row (no .get() before Python 3.12)."""
    try:
        return row[key]
    except (KeyError, IndexError):
        return default


def _build_asset_from_row(row) -> Asset:
    """Build an Asset Pydantic model from a DB row, filling in defaults for missing fields."""
    return Asset(
        id=row["id"],
        name=row["name"],
        type=row["type"],
        criticality=row["criticality"],
        location=row["location"],
        owner=row["owner"],
        has_personal_data=bool(_safe_row_get(row, "has_personal_data", False)),
        has_financial_data=bool(_safe_row_get(row, "has_financial_data", False)),
        monitoring_active=bool(_safe_row_get(row, "monitoring_active", False)),
        compensating_controls=[],
        created_at=_safe_row_get(row, "created_at", datetime.now()),
        updated_at=_safe_row_get(row, "updated_at"),
    )


def _make_default_asset(id: str, name: str, type_: str, criticality: int,
                         location: str, owner: str) -> Asset:
    """Create an Asset with sensible defaults."""
    return Asset(
        id=id,
        name=name,
        type=type_,
        criticality=criticality,
        location=location,
        owner=owner,
        has_personal_data=(name == "Payment Database"),
        has_financial_data=(name == "Payment Database"),
        monitoring_active=(location == "DMZ"),
        compensating_controls=[],
        created_at=datetime.now(),
    )


@st.cache_data(ttl=300)
def load_assets_from_db() -> List[Asset]:
    """Load assets from SQLite database."""
    assets = []
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM assets")
        for row in cursor.fetchall():
            assets.append(_build_asset_from_row(row))
        conn.close()
    except Exception as e:
        st.warning(f"Could not load assets from DB: {e}")
    return assets


def load_data():
    """Load all data sources with error handling."""
    try:
        with st.spinner("Loading vulnerability data..."):
            vulns, ti = load_vulnerabilities_from_csv()
            st.session_state.vulnerabilities = vulns
            st.session_state.threat_intel = ti
    except Exception as e:
        st.error(f"Failed to load vulnerability data: {e}")
        st.info("Ensure CSV files exist at data/vulnerabilities_sample.csv and data/threat_intelligence_sample.csv")
        return

    with st.spinner("Loading assets..."):
        assets = load_assets_from_db()
        if not assets:
            assets = [
                _make_default_asset("web-server-01", "Production Web Server", "server", 3, "DMZ", "Infrastructure Team"),
                _make_default_asset("db-server-01", "Payment Database", "database", 3, "Internal", "Database Team"),
                _make_default_asset("app-server-01", "API Application Server", "application", 2, "Internal", "Development Team"),
                _make_default_asset("test-server-01", "Test Environment", "server", 1, "Internal", "QA Team"),
            ]
        st.session_state.assets = assets

    build_dataframes(vulns, ti, assets)
    st.session_state.data_loaded = True
    st.rerun()


def calculate_all_risks(vulns: List[Vulnerability], ti: Dict[str, ThreatIntelligence],
                         assets: List[Asset]) -> list:
    """Run risk calculation for all vulnerability-asset pairs."""
    engine = RiskCalculationEngine()
    all_scores = []
    for v in vulns:
        threat_data = ti.get(v.id)
        for asset in assets:
            try:
                all_scores.append(engine.calculate_risk_score(v, asset, threat_data))
            except Exception:
                pass
    return all_scores


def build_dataframes(vulns: List[Vulnerability], ti: Dict[str, ThreatIntelligence],
                     assets: List[Asset]):
    """Build pandas DataFrames and run risk calculations."""
    # Vulnerability DataFrame
    vuln_rows = []
    for v in vulns:
        ti_data = ti.get(v.id)
        exploited = "Yes" if (ti_data and ti_data.is_exploited) else "No"
        malware = "Yes" if v.is_malware else "-"
        vuln_rows.append({
            "CVE ID": v.id,
            "Title": v.title,
            "Severity": v.severity.value if v.severity else "N/A",
            "CVSS": v.cvss_score if v.cvss_score else 0,
            "EPSS": ti_data.epss_score if ti_data and ti_data.epss_score else 0,
            "Source": v.source.value if hasattr(v.source, 'value') else str(v.source),
            "Published": v.published_date.strftime("%Y-%m-%d") if v.published_date else "Unknown",
            "Exploited (KEV)": exploited,
            "Malware": malware,
            "CWE": ", ".join(v.cwe_ids[:3]) if v.cwe_ids else "-",
            "Description": (v.description or "")[:120] + "..." if v.description else "",
        })
    df_vulns = pd.DataFrame(vuln_rows)
    df_vulns["CVSS"] = pd.to_numeric(df_vulns["CVSS"], errors="coerce").fillna(0)
    df_vulns["EPSS"] = pd.to_numeric(df_vulns["EPSS"], errors="coerce").fillna(0)
    st.session_state.vuln_df = df_vulns

    # Risk scores (RiskCalculationEngine for overview chart)
    risk_scores = calculate_all_risks(vulns, ti, assets)
    st.session_state.risk_scores = risk_scores

    risk_rows = []
    for rs in risk_scores:
        risk_rows.append({
            "Rank": 0,
            "CVE ID": rs.vulnerability_id,
            "Asset": rs.asset_id,
            "Composite Score": rs.composite_score,
            "Priority": rs.priority_level,
            "Base (CVSS)": round(rs.base_score, 2),
            "Probability": round(rs.probability_score, 2),
            "Impact": round(rs.impact_score, 2),
            "Criticality Wt": round(rs.asset_criticality_weight, 2),
            "Age Factor": round(rs.vulnerability_age_factor, 2),
            "Trend Factor": round(rs.trend_factor, 2),
        })
    df_risks = pd.DataFrame(risk_rows)
    if not df_risks.empty:
        df_risks = df_risks.sort_values("Composite Score", ascending=False).reset_index(drop=True)
        df_risks["Rank"] = range(1, len(df_risks) + 1)
    st.session_state.risk_df = df_risks

    # Pre-compute prioritized data (RiskScorer + RulesEngine)
    st.session_state["prioritized_df"] = get_prioritized_vulns(risk_scores)


def _map_exposure(location: str) -> Exposure:
    """Map asset location string to Exposure enum."""
    loc = location.strip().lower()
    if loc == "internet":
        return Exposure.INTERNET
    elif loc == "dmz":
        return Exposure.DMZ
    return Exposure.INTERNAL


def get_prioritized_vulns(risk_scores: list) -> pd.DataFrame:
    """Calculate prioritized risks using RiskScorer + RulesEngine (Fiche Technique)."""
    rules_engine = RulesEngine()
    scorer = RiskScorer()
    rows = []

    for rs in risk_scores:
        vuln = next((v for v in st.session_state.vulnerabilities if v.id == rs.vulnerability_id), None)
        asset = next((a for a in st.session_state.assets if a.id == rs.asset_id), None)
        if not vuln or not asset:
            continue

        threat = st.session_state.threat_intel.get(rs.vulnerability_id)
        age_days = (datetime.now() - vuln.published_date).days if vuln.published_date else 0
        exposure = _map_exposure(asset.location)

        factors = RiskFactors(
            cvss_score=vuln.cvss_score or 0,
            epss_score=threat.epss_score if threat else None,
            asset_criticality=Criticality(asset.criticality),
            asset_exposure=exposure,
            vulnerability_age_days=age_days,
            is_exploited_active=threat.is_exploited if threat else False,
            has_personal_data=asset.has_personal_data,
            has_compensating_control=bool(len(asset.compensating_controls) > 0),
            is_patched=False,
            monitoring_active=asset.monitoring_active,
        )

        raw_score = scorer.calculate_raw_score(factors)
        adjusted_score, applied_rules = rules_engine.apply_rules(raw_score, factors)
        severity = scorer.get_severity_level(adjusted_score)

        rows.append({
            "cve_id": rs.vulnerability_id,
            "asset_id": rs.asset_id,
            "asset_name": asset.name,
            "asset_criticality": asset.criticality,
            "asset_exposure": exposure.value,
            "asset_location": asset.location,
            "cvss": vuln.cvss_score or 0,
            "epss": threat.epss_score if threat and threat.epss_score else 0,
            "age_days": age_days,
            "is_exploited": threat.is_exploited if threat else False,
            "raw_score": round(raw_score, 2),
            "adjusted_score": round(adjusted_score, 2),
            "severity": severity.value,
            "sla_hours": scorer.get_sla_hours(severity) or "N/A",
            "action": scorer.get_recommended_action(severity),
            "rules_applied": "; ".join(applied_rules) if applied_rules else "None",
            "rule_count": len(applied_rules),
            "multiplier": round(adjusted_score / raw_score, 2) if raw_score > 0 else 1.0,
        })

    df = pd.DataFrame(rows)
    if not df.empty:
        df = df.sort_values("adjusted_score", ascending=False).reset_index(drop=True)
    return df


# ====================================================================
# LLM EXPLANATION GENERATOR
# ====================================================================
def generate_llm_explanation(row: pd.Series) -> str:
    """Generate an AI-style explanation for a prioritized risk."""
    cve = row["cve_id"]
    asset = row["asset_name"]
    cvss = row["cvss"]
    epss = row["epss"]
    age = row["age_days"]
    exploited = row["is_exploited"]
    raw = row["raw_score"]
    adjusted = row["adjusted_score"]
    severity = row["severity"]
    rules = row["rules_applied"]
    sla = row["sla_hours"]
    action = row["action"]

    # Contributing factors
    factors = []
    if cvss >= 7:
        factors.append(f"High CVSS ({cvss:.1f}/10) -- indicates severe technical impact potential.")
    elif cvss >= 4:
        factors.append(f"Medium CVSS ({cvss:.1f}/10) -- moderate technical severity.")
    else:
        factors.append(f"Low CVSS ({cvss:.1f}/10) -- limited technical severity.")

    if epss >= 0.5:
        factors.append(f"High EPSS ({epss:.3f}) -- >50% probability of exploitation in the wild.")
    elif epss >= 0.1:
        factors.append(f"Notable EPSS ({epss:.3f}) -- above-average exploitation probability.")
    elif epss > 0:
        factors.append(f"Low EPSS ({epss:.3f}) -- low exploitation probability per EPSS.")
    else:
        factors.append("No EPSS -- no exploitation probability data available.")

    if exploited:
        factors.append("CISA KEV Listed -- confirmed active exploitation in the wild.")

    if age <= 7:
        factors.append(f"Very recent ({age} days) -- maximum urgency: no patch likely available.")
    elif age <= 30:
        factors.append(f"Recent ({age} days) -- high urgency: patch may be in development.")
    elif age <= 90:
        factors.append(f"Moderate age ({age} days) -- patch likely available.")
    elif age > 90:
        factors.append(f"Aged ({age} days) -- extended exposure window increases risk.")

    score_diff = adjusted - raw
    if score_diff > 10:
        factors.append(f"Rules boosted score by +{score_diff:.0f} pts -- adaptive rules applied: {rules}.")
    elif score_diff > 0:
        factors.append(f"Rules increased score by +{score_diff:.0f} pts -- {rules}.")

    # Rules explanation
    rules_explanation = ""
    if "critical_asset_internet" in str(rules):
        rules_explanation += (
            f"- Critical Asset x Internet Exposure (x1.5): "
            f"'{asset}' is a critical asset exposed to the internet -- maximum business risk.\n"
        )
    if "cisa_kev_listed" in str(rules):
        rules_explanation += (
            "- CISA KEV (x1.4): Actively exploited vulnerability -- "
            "urgency multiplier applied due to confirmed in-the-wild attacks.\n"
        )
    if "age_over_90_days" in str(rules):
        rules_explanation += (
            f"- Age > 90 days (x1.2): Vulnerability unpatched for {age} days -- "
            "exploitation window continues to widen.\n"
        )
    if "gdpr_asset" in str(rules):
        rules_explanation += (
            "- GDPR Data (x1.2): Asset processes personal data -- "
            "regulatory risk added.\n"
        )

    # Ranking context
    ranking_context = ""
    df = st.session_state.get("prioritized_df", pd.DataFrame())
    if not df.empty:
        if cve in df["cve_id"].values:
            rank = df[df["cve_id"] == cve].index[0] + 1
            total = len(df)
            pct = rank / total
            if rank == 1:
                ranking_context = "#1 Priority -- highest-ranked risk in the portfolio."
            elif pct <= 0.1:
                ranking_context = f"Top 10% (Rank #{rank}/{total}) -- critical priority in the upper decile."
            elif pct <= 0.25:
                ranking_context = f"Top 25% (Rank #{rank}/{total}) -- high priority."
            elif pct <= 0.5:
                ranking_context = f"Above median (Rank #{rank}/{total}) -- above-average risk level."
            else:
                ranking_context = f"Lower half (Rank #{rank}/{total}) -- monitor but lower urgency."

    explanation = f"""
## Risk Analysis: {cve}

### Overview
**{asset}** -- Severity: **{severity}** | Score: **{adjusted:.1f}/100**
SLA: **{sla} hours** | Recommended: **{action}**

### Score Breakdown
| Component | Value |
|---|---|
| Raw Score | {raw:.1f} |
| Adjusted Score | {adjusted:.1f} |
| Rules Applied | {rules} |

### Contributing Factors
{chr(10).join(factors)}

### Adaptive Rules Analysis
{rules_explanation if rules_explanation else "No adaptive rules were triggered for this vulnerability-asset pair."}

### Prioritization Context
{ranking_context}

### Recommended Next Steps
1. Immediate ({sla}h SLA): {action}
2. Verify: Check if patches or mitigations are available for {cve}
3. Monitor: Track exploitation chatter and patch availability.
"""
    return explanation


# ====================================================================
# SIDEBAR NAVIGATION
# ====================================================================
st.sidebar.markdown("""
<div style="text-align: center; padding: 1rem 0;">
    <h1 style="color: #00d4aa; font-size: 1.6rem; margin: 0;">Gerance</h1>
    <p style="color: #556677; font-size: 0.75rem; letter-spacing: 2px;">MLSECOPS DASHBOARD</p>
</div>
""", unsafe_allow_html=True)

st.sidebar.markdown("---")

page = st.sidebar.radio(
    "Navigation",
    ["Overview", "Vulnerability Explorer", "Risk Prioritization", "LLM Analysis"],
    label_visibility="collapsed",
)

st.sidebar.markdown("---")
st.sidebar.markdown("### Data Actions")
col1, col2 = st.sidebar.columns(2)
with col1:
    if st.button("Load Data", use_container_width=True):
        load_data()
with col2:
    if st.button("Re-Calculate", use_container_width=True):
        if st.session_state.data_loaded:
            build_dataframes(
                st.session_state.vulnerabilities,
                st.session_state.threat_intel,
                st.session_state.assets,
            )
            st.rerun()

st.sidebar.markdown("---")
st.sidebar.markdown(
    f"<div style='color: #556677; font-size: 0.7rem;'>"
    f"Last update: {datetime.now().strftime('%Y-%m-%d %H:%M')}<br>"
    f"Vulns: {len(st.session_state.vulnerabilities)} | "
    f"Assets: {len(st.session_state.assets)} | "
    f"Risks: {len(st.session_state.risk_scores)}"
    f"</div>",
    unsafe_allow_html=True,
)

st.sidebar.markdown(
    "<div style='color: #334455; font-size: 0.65rem; margin-top: 2rem; text-align: center;'>"
    "Powered by Buffy AI - Gerance Informatique</div>",
    unsafe_allow_html=True,
)

# Auto-load on first visit
if not st.session_state.data_loaded:
    load_data()


# ====================================================================
# PAGE: OVERVIEW
# ====================================================================
if page == "Overview":
    st.markdown("# Security Risk Overview")
    st.markdown(f"<p style='color: #8899b4;'>Vulnerability Risk Prioritization -- {datetime.now().strftime('%B %d, %Y')}</p>",
                unsafe_allow_html=True)

    df_v = st.session_state.vuln_df
    df_r = st.session_state.risk_df

    # KPI Row
    kcols = st.columns(5)
    with kcols[0]:
        st.metric("Total Vulnerabilities", len(df_v))
    with kcols[1]:
        sev_counts = df_v["Severity"].value_counts() if not df_v.empty else pd.Series()
        critical = sev_counts.get("CRITICAL", 0)
        high = sev_counts.get("HIGH", 0)
        st.metric("CRITICAL + HIGH", critical + high, delta=f"{critical} critical", delta_color="inverse")
    with kcols[2]:
        st.metric("Assets Monitored", len(st.session_state.assets))
    with kcols[3]:
        if not df_r.empty:
            top_risk = df_r.iloc[0]["Composite Score"]
            st.metric("Top Risk Score", f"{top_risk:.1f}/100")
        else:
            st.metric("Top Risk Score", "-")
    with kcols[4]:
        exploited = len(df_v[df_v["Exploited (KEV)"] == "Yes"])
        st.metric("Actively Exploited", exploited, delta="CISA KEV")

    col_left, col_right = st.columns([3, 2])

    with col_left:
        st.markdown("### Severity Distribution")
        if not df_v.empty:
            sev_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "N/A"]
            sev_data = df_v["Severity"].value_counts().reindex(sev_order, fill_value=0)
            colors = {"CRITICAL": "#ff4444", "HIGH": "#ff8800",
                      "MEDIUM": "#ffcc00", "LOW": "#44cc44", "N/A": "#556677"}
            fig = go.Figure()
            for sev in sev_order:
                if sev in sev_data.index and sev_data[sev] > 0:
                    fig.add_trace(go.Bar(
                        x=[sev], y=[sev_data[sev]],
                        marker_color=colors.get(sev, "#556677"),
                        text=str(sev_data[sev]), textposition="outside",
                        hovertemplate=f"{sev}: %{{y}}<extra></extra>",
                    ))
            fig.update_layout(
                height=300, margin=dict(l=20, r=20, t=20, b=20),
                plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(showgrid=False, title=""),
                yaxis=dict(showgrid=True, gridcolor="#1e2d45", title="Count"),
                showlegend=False, font=dict(color="#8899b4"),
            )
            st.plotly_chart(fig, use_container_width=True)

    with col_right:
        st.markdown("### Risk Score Distribution")
        if not df_r.empty:
            fig = px.histogram(
                df_r, x="Composite Score", nbins=20,
                color_discrete_sequence=["#00d4aa"],
                labels={"Composite Score": "Score (0-100)"},
            )
            for thr, color, name in [(80, "#ff4444", "Critical"), (60, "#ff8800", "High"), (40, "#ffcc00", "Medium")]:
                fig.add_vline(x=thr, line_dash="dash", line_color=color,
                              annotation_text=name, annotation_position="top left")
            fig.update_layout(
                height=300, margin=dict(l=20, r=20, t=20, b=20),
                plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(showgrid=False), yaxis=dict(showgrid=True, gridcolor="#1e2d45"),
                showlegend=False, font=dict(color="#8899b4"),
            )
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No risk scores calculated yet.")

    # CVSS vs EPSS Scatter
    st.markdown("### CVSS vs EPSS -- Risk Landscape")
    if not df_v.empty:
        df_scatter = df_v[df_v["Severity"] != "N/A"].copy()
        if not df_scatter.empty:
            fig = px.scatter(
                df_scatter, x="CVSS", y="EPSS", color="Severity",
                hover_data=["CVE ID", "Source"],
                color_discrete_map={
                    "CRITICAL": "#ff4444", "HIGH": "#ff8800",
                    "MEDIUM": "#ffcc00", "LOW": "#44cc44",
                },
                labels={"CVSS": "CVSS Score (0-10)", "EPSS": "EPSS Probability (0-1)"},
            )
        fig.update_layout(
            height=400, margin=dict(l=20, r=20, t=20, b=20),
            plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
            xaxis=dict(showgrid=True, gridcolor="#1e2d45"),
            yaxis=dict(showgrid=True, gridcolor="#1e2d45"),
            font=dict(color="#8899b4"), legend=dict(bgcolor="rgba(0,0,0,0)"),
        )
        st.plotly_chart(fig, use_container_width=True)

    # Age Distribution
    st.markdown("### Vulnerability Age Distribution")
    if not df_v.empty:
        today = datetime.now()
        df_v_age = df_v.copy()
        df_v_age["Age (days)"] = df_v_age["Published"].apply(
            lambda x: (today - datetime.strptime(x, "%Y-%m-%d")).days if x != "Unknown" else 0
        )
        fig = px.histogram(
            df_v_age, x="Age (days)", nbins=30,
            color_discrete_sequence=["#4488ff"],
            labels={"Age (days)": "Days Since Publication"},
        )
        fig.update_layout(
            height=250, margin=dict(l=20, r=20, t=20, b=20),
            plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
            xaxis=dict(showgrid=True, gridcolor="#1e2d45"),
            yaxis=dict(showgrid=True, gridcolor="#1e2d45"),
            showlegend=False, font=dict(color="#8899b4"),
        )
        st.plotly_chart(fig, use_container_width=True)


# ====================================================================
# PAGE: VULNERABILITY EXPLORER
# ====================================================================
elif page == "Vulnerability Explorer":
    st.markdown("# Vulnerability Explorer")
    st.markdown(f"<p style='color: #8899b4;'>{len(st.session_state.vuln_df)} vulnerabilities -- filter, sort, explore</p>",
                unsafe_allow_html=True)

    df_v = st.session_state.vuln_df.copy()

    if df_v.empty:
        st.warning("No vulnerability data loaded.")
    else:
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            sev_filter = st.selectbox("Severity", ["All"] + sorted(df_v["Severity"].unique().tolist()))
        with col2:
            src_filter = st.selectbox("Source", ["All"] + sorted(df_v["Source"].unique().tolist()))
        with col3:
            min_cvss = st.slider("Min CVSS", 0.0, 10.0, 0.0, 0.5)
        with col4:
            search = st.text_input("Search CVE", placeholder="e.g. CVE-2024")

        if sev_filter != "All":
            df_v = df_v[df_v["Severity"] == sev_filter]
        if src_filter != "All":
            df_v = df_v[df_v["Source"] == src_filter]
        df_v = df_v[df_v["CVSS"] >= min_cvss]
        if search:
            df_v = df_v[df_v["CVE ID"].str.contains(search.upper(), na=False)]

        st.markdown(f"<p style='color: #556677;'>Showing {len(df_v)} vulnerabilities</p>", unsafe_allow_html=True)

        display_cols = ["CVE ID", "Severity", "CVSS", "EPSS", "Source",
                        "Published", "Exploited (KEV)", "Malware", "CWE", "Title"]
        df_display = df_v[display_cols].copy()

        def color_sev(val):
            colors = {"CRITICAL": "background: #ff444422; color: #ff4444",
                      "HIGH": "background: #ff880022; color: #ff8800",
                      "MEDIUM": "background: #ffcc0022; color: #ffcc00",
                      "LOW": "background: #44cc4422; color: #44cc44"}
            return colors.get(val, "")

        st.dataframe(
            df_display.style.applymap(color_sev, subset=["Severity"]),
            use_container_width=True, height=500,
            column_config={
                "CVE ID": st.column_config.TextColumn("CVE ID", width="small"),
                "Severity": st.column_config.TextColumn("Severity", width="small"),
                "CVSS": st.column_config.NumberColumn("CVSS", format="%.1f", width="small"),
                "EPSS": st.column_config.NumberColumn("EPSS", format="%.4f", width="small"),
                "Source": st.column_config.TextColumn("Source", width="small"),
                "Published": st.column_config.TextColumn("Published", width="small"),
                "Exploited (KEV)": st.column_config.TextColumn("KEV", width="small"),
                "CWE": st.column_config.TextColumn("CWE", width="medium"),
                "Title": st.column_config.TextColumn("Title", width="large"),
            }, hide_index=True,
        )

        csv_data = df_display.to_csv(index=False).encode("utf-8")
        st.download_button(
            "Export Filtered CSV",
            data=csv_data,
            file_name=f"vulnerabilities_export_{datetime.now().strftime('%Y%m%d_%H%M')}.csv",
            mime="text/csv",
        )


# ====================================================================
# PAGE: RISK PRIORITIZATION
# ====================================================================
elif page == "Risk Prioritization":
    st.markdown("# Risk Prioritization Engine")
    st.markdown("<p style='color: #8899b4;'>Adaptive rules per Fiche Technique sec.2.3 -- scoring: CVSS (35%) + EPSS (25%) + Criticality (20%) + Exposure (15%) + Age (5%)</p>",
                unsafe_allow_html=True)

    if st.session_state.risk_df.empty:
        st.warning("No risk scores calculated.")
    else:
        prioritized = st.session_state.get("prioritized_df", pd.DataFrame())
        if prioritized.empty:
            with st.spinner("Running risk calculation with rules engine..."):
                prioritized = get_prioritized_vulns(st.session_state.risk_scores)
                st.session_state["prioritized_df"] = prioritized

        if prioritized.empty:
            st.warning("No prioritized risks to display.")
        else:
            total = len(prioritized)
            critical = len(prioritized[prioritized["severity"] == "CRITICAL"])
            high = len(prioritized[prioritized["severity"] == "HIGH"])
            medium = len(prioritized[prioritized["severity"] == "MEDIUM"])
            low = len(prioritized[prioritized["severity"] == "LOW"])

            kcols = st.columns(6)
            kcols[0].metric("Total Risks", total)
            kcols[1].metric("Critical", critical)
            kcols[2].metric("High", high)
            kcols[3].metric("Medium", medium)
            kcols[4].metric("Low", low)
            kcols[5].metric("Avg Score", f"{prioritized['adjusted_score'].mean():.1f}")

            st.markdown("---")

            col1, col2, col3 = st.columns(3)
            with col1:
                sev_f = st.selectbox("Severity", ["All", "CRITICAL", "HIGH", "MEDIUM", "LOW"], key="prior_sev")
            with col2:
                rule_f = st.selectbox("Rules Applied", ["All", "With Rules", "No Rules"], key="prior_rule")
            with col3:
                asset_f = st.selectbox("Asset", ["All"] + sorted(prioritized["asset_name"].unique()), key="prior_asset")

            top_n = st.slider("Show Top N", 10, min(100, total), min(50, total), key="prior_topn")

            pdf = prioritized.copy()
            if sev_f != "All":
                pdf = pdf[pdf["severity"] == sev_f]
            if rule_f == "With Rules":
                pdf = pdf[pdf["rule_count"] > 0]
            elif rule_f == "No Rules":
                pdf = pdf[pdf["rule_count"] == 0]
            if asset_f != "All":
                pdf = pdf[pdf["asset_name"] == asset_f]
            pdf = pdf.head(top_n)

            display_cols = ["cve_id", "asset_name", "cvss", "epss", "age_days",
                            "raw_score", "adjusted_score", "severity", "rules_applied",
                            "sla_hours", "action"]

            def highlight_severity(val):
                colors = {
                    "CRITICAL": "background: #ff444433; color: #ff4444; font-weight: 700",
                    "HIGH": "background: #ff880033; color: #ff8800; font-weight: 600",
                    "MEDIUM": "background: #ffcc0033; color: #ffcc00",
                    "LOW": "background: #44cc4433; color: #44cc44",
                }
                return colors.get(val, "")

            st.dataframe(
                pdf[display_cols].style.applymap(highlight_severity, subset=["severity"]),
                use_container_width=True, height=500,
                column_config={
                    "cve_id": st.column_config.TextColumn("CVE ID", width="small"),
                    "asset_name": st.column_config.TextColumn("Asset", width="medium"),
                    "cvss": st.column_config.NumberColumn("CVSS", format="%.1f", width="small"),
                    "epss": st.column_config.NumberColumn("EPSS", format="%.4f", width="small"),
                    "age_days": st.column_config.NumberColumn("Age (d)", format="%d", width="small"),
                    "raw_score": st.column_config.NumberColumn("Raw", format="%.1f", width="small"),
                    "adjusted_score": st.column_config.NumberColumn("Adjusted", format="%.1f", width="small"),
                    "severity": st.column_config.TextColumn("Level", width="small"),
                    "rules_applied": st.column_config.TextColumn("Rules", width="large"),
                    "sla_hours": st.column_config.TextColumn("SLA (h)", width="small"),
                    "action": st.column_config.TextColumn("Action", width="large"),
                }, hide_index=True,
            )

            # Raw vs Adjusted chart
            st.markdown("### Raw vs Adjusted Score Comparison")
            chart_df = pdf.head(20).copy()
            fig = go.Figure()
            fig.add_trace(go.Bar(name="Raw Score", x=chart_df["cve_id"], y=chart_df["raw_score"], marker_color="#556677"))
            fig.add_trace(go.Bar(name="Adjusted Score", x=chart_df["cve_id"], y=chart_df["adjusted_score"], marker_color="#00d4aa"))
            fig.update_layout(
                barmode="group", height=400,
                plot_bgcolor="rgba(0,0,0,0)", paper_bgcolor="rgba(0,0,0,0)",
                xaxis=dict(showgrid=False, tickangle=45),
                yaxis=dict(showgrid=True, gridcolor="#1e2d45", title="Score (0-100)"),
                legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(color="#8899b4")),
                font=dict(color="#8899b4"), margin=dict(b=100),
            )
            st.plotly_chart(fig, use_container_width=True)


# ====================================================================
# PAGE: LLM ANALYSIS
# ====================================================================
elif page == "LLM Analysis":
    st.markdown("# AI-Powered Risk Explanation")
    st.markdown(
        "<p style='color: #8899b4;'>"
        "Each risk is analyzed by Buffy AI to explain why certain vulnerabilities "
        "are prioritized over others. Select a risk below for a detailed breakdown."
        "</p>", unsafe_allow_html=True,
    )

    pdf = st.session_state["prioritized_df"]

    if pdf.empty:
        st.warning("No risk data available. Please load data first.")
        st.stop()

    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("Total Analyzed Risks", len(pdf))
    with col2:
        with_rules = len(pdf[pdf["rule_count"] > 0])
        st.metric("Rules Triggered", f"{with_rules}/{len(pdf)}", f"{with_rules/len(pdf)*100:.0f}%")
    with col3:
        avg_boost = pdf[pdf["multiplier"] > 1]["multiplier"].mean() if len(pdf[pdf["multiplier"] > 1]) > 0 else 0
        st.metric("Avg Score Boost", f"x{avg_boost:.2f}" if avg_boost else "-")

    st.markdown("---")
    st.markdown("### Select a Risk to Analyze")

    pdf = pdf.reset_index(drop=True)
    pdf["label"] = pdf.apply(
        lambda r: f"#{r.name + 1} {r['cve_id']} -- {r['asset_name']} [{r['severity']}] {r['adjusted_score']:.1f}/100",
        axis=1
    )

    selected_idx = st.selectbox(
        "Choose a vulnerability-asset pair:",
        options=range(len(pdf)),
        format_func=lambda i: pdf.iloc[i]["label"],
        key="llm_select",
    )

    selected = pdf.iloc[selected_idx]
    explanation = generate_llm_explanation(selected)

    st.markdown("---")
    st.markdown(explanation)

    # Score Component Radar
    st.markdown("### Score Component Radar")
    categories = ["CVSS", "EPSS", "Criticality", "Exposure", "Age"]
    values = [
        min(selected["cvss"] / 10 * 100, 100),
        min(selected["epss"] * 100, 100),
        min(selected.get("asset_criticality", 2) / 3 * 100, 100),
        min(selected.get("asset_exposure", 1) / 3 * 100, 100),
        min(selected["age_days"] / 365 * 100, 100),
    ]

    fig = go.Figure()
    fig.add_trace(go.Scatterpolar(
        r=values, theta=categories,
        fill="toself", fillcolor="rgba(0, 212, 170, 0.15)",
        line=dict(color="#00d4aa", width=2), name="Risk Profile",
    ))
    fig.update_layout(
        polar=dict(
            radialaxis=dict(visible=True, range=[0, 100], gridcolor="#1e2d45", gridwidth=1),
            bgcolor="rgba(0,0,0,0)",
        ),
        height=400, paper_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#8899b4"), margin=dict(l=80, r=80, t=20, b=20),
        showlegend=False,
    )
    st.plotly_chart(fig, use_container_width=True)

    # Rules impact breakdown
    if selected["rules_applied"] and selected["rules_applied"] != "None":
        st.markdown("### Adaptive Rules Impact")
        rules_list = selected["rules_applied"].split("; ")
        for rule in rules_list:
            if "critical_asset_internet" in rule:
                st.error(f"Critical Asset x Internet (x1.5) -- '{selected['asset_name']}' exposed to internet, maximum business risk.")
            elif "cisa_kev_listed" in rule:
                st.error(f"CISA KEV Active Exploitation (x1.4) -- actively exploited in the wild.")
            elif "age_over_90_days" in rule:
                st.warning(f"Age > 90 days (x1.2) -- unpatched for {selected['age_days']} days.")
            elif "gdpr_asset" in rule:
                st.warning(f"GDPR Data (x1.2) -- asset processes personal data.")
            elif "partial_mitigation" in rule:
                st.success(f"Partial Mitigation (x0.7) -- compensating controls reduce risk.")
            elif "dmz_isolated_monitoring" in rule:
                st.success(f"DMZ + Monitoring (x0.85) -- controlled environment reduces impact.")

    # Comparison with similar risks
    st.markdown("### How This Risk Compares")
    similar = pdf[
        (pdf["severity"] == selected["severity"]) &
        (pdf["cve_id"] != selected["cve_id"])
    ].head(5)

    if not similar.empty:
        st.markdown(f"Other {selected['severity']} risks in the same severity class:")
        for _, s in similar.iterrows():
            st.markdown(
                f"- {s['cve_id']} on **{s['asset_name']}** -- Score: {s['adjusted_score']:.1f}"
                f" (rules: {s['rules_applied']})"
            )

    # Action plan
    st.markdown("### Recommended Action Plan")
    st.info(
        f"SLA: {selected['sla_hours']} hours  \n"
        f"Action: {selected['action']}  \n"
        f"Justification: This risk ranks in the top tier due to "
        f"{'active exploitation' if selected['is_exploited'] else 'its CVSS/EPSS combination'}"
        f"{' and the adaptive rules applied' if selected['rule_count'] > 0 else ''}."
    )
