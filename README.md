# 🛡️ MedAudit-GRC — Healthcare Information Security & Compliance Assessment Engine

> **Risk-quantified HIPAA, NIST CSF 2.0 & ISO/IEC 27001:2022 assessment engine for clinical & dental healthcare networks**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Standard%20Library%20Only-10B981?style=for-the-badge)
![Frameworks](https://img.shields.io/badge/Frameworks-HIPAA%20%7C%20NIST%20CSF%202.0%20%7C%20ISO%2027001-00A9E0?style=for-the-badge)
![Domain](https://img.shields.io/badge/Domain-Healthcare%20GRC%20%7C%20ePHI%20%7C%20TPRM-8A2BE2?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-Complete%20(Synthetic%20Benchmark)-F59E0B?style=for-the-badge)

* **Author:** Dr. Kainat Zahra Khalil, BDS · EduQual Level 6 Diploma in AI Operations (Al Nafi — Enterprise Cyber Defense track)
* **Repository:** [github.com/k-z33/MedAudit-GRC](https://github.com/k-z33/MedAudit-GRC)
* **Built:** December 2026 · **Status:** Complete (synthetic sample data & scoring assumptions documented openly)

---

## 🎯 What This Project Is

An automated **Governance, Risk, and Compliance (GRC) assessment engine** built for clinical and dental healthcare environments (**Meridian Clinical and Dental Network**), evaluating technical infrastructure controls, administrative safeguards, and third-party Business Associates against **HIPAA Security Rule (45 CFR Part 164)**, **NIST CSF 2.0**, and **ISO/IEC 27001:2022**.

> *"What happens to clinical operations and patient data when a control is missing or a vendor lacks a BAA?"*

Rather than treating compliance as a static checklist, this engine translates asset configurations, policy attestations, and vendor risk attributes into **inherent vs. residual risk scores**, **SLA-backed remediation actions**, and **executive visual reports** (HTML dashboard + Markdown remediation roadmap) with zero external third-party Python packages.

---

## 👩‍💻 Skills Demonstrated

| Domain | What Was Actually Built |
| :--- | :--- |
| **Healthcare GRC & Compliance** | Cross-mapped 10 security controls across HIPAA Security Rule (45 CFR Part 164), NIST CSF 2.0, and ISO/IEC 27001:2022 |
| **Risk Quantification** | Automated calculation of inherent risk vs. residual risk (0–25 scale), compliance scoring, and SLA assignment (7 / 30 / 60 days) |
| **Third-Party Risk (TPRM)** | Vendor risk evaluation checking Business Associate Agreement (BAA) execution, SOC 2 Type II status, breach notice windows, and data residency |
| **Clinical & IoMT Context** | Scenarios modeled around clinical imaging/PACS servers, chairside intraoral scanner workstations, patient portals, EHR hosting, and AI triage vendors |
| **Reporting & Visualization** | Automated generation of an executive HTML dashboard (KPIs, risk heatmap, residual risk chart, CAPA table, vendor table) and Markdown remediation roadmap |
| **Quality Assurance & Testing** | Unit test suite (`tests/test_assessment.py`) runnable via `unittest` with zero third-party dependencies |

---

## 🏗️ Architecture & Assessment Pipeline

```text
Inputs (data/)
 ├── assets.json      → ePHI systems, encryption, TLS, MFA, logging, backup age, EDR status
 ├── controls.csv     → 10 technical & administrative controls + HIPAA / NIST / ISO mappings
 └── vendors.json     → Third-party vendors, BAA status, SOC 2 Type II, breach SLA, residency
        │
        ▼
run_assessment.py (Core GRC Engine)
   → Evaluates automated asset checks + administrative control statuses
   → Computes inherent & residual risk scores and finding severities
   → Flags vendor BAA / SOC 2 / SLA / residency risks
   → Calculates overall compliance score
        │
        ▼
Outputs (reports/)
 ├── executive_dashboard.html   → Visual KPIs, heatmap, residual chart, CAPA & vendor tables
 └── remediation_roadmap.md     → Prioritized remediation plan with owners, due SLAs & actions
```

---

## 🩺 Healthcare & Clinical Focus

Security gaps in healthcare carry direct operational and privacy consequences:

| Concern | How the Assessment Models It |
| :--- | :--- |
| **ePHI Data Protection** | Flags unencrypted clinical imaging storage (`164.312(a)(2)(iv)`) and legacy TLS 1.0/1.1 transport (`164.312(e)(1)`) |
| **Access & Audit Visibility** | Checks MFA enforcement and centralized SIEM audit logging across portals, servers, and clinical workstations |
| **Backup & Continuity** | Flags backup restore testing older than 90 days (`164.308(a)(7)(ii)(D)`) to highlight recovery readiness gaps |
| **Vendor / BAA Risk** | Highlights third-party services handling PHI without a signed BAA, SOC 2 Type II report, or timely breach notification |
| **Governance & Training** | Tracks security risk analysis (`164.308(a)(1)(ii)(A)`), workforce awareness training, incident response exercises, and auto-logoff |

---

## 📊 Sample Assessment & Dashboard Highlights

Running the engine against the included synthetic dataset produces a **25.0% compliance score** across 10 controls (2 compliant, 1 partial, 7 gaps), **8 open findings** (4 Critical, 3 High, 1 Medium), and **1 critical-risk vendor** (`QuickSmile AI` due to missing BAA, missing SOC 2 Type II, and >48h breach notice policy):

* **Executive Dashboard Preview (`docs/screenshots/dashboard.png`):** Displays KPI summary cards, a control status bar, an inherent-risk heatmap, a residual-risk chart, the prioritized remediation table, and the vendor risk table.
* **Heatmap vs. Residual Chart Note:** The risk heatmap reflects **inherent risk** prior to control/mitigation effects, whereas the residual risk chart and findings table reflect **residual risk** after control status—so items like `C02` (Audit logging) can appear in a higher heatmap cell than their residual severity.

![Executive Dashboard](docs/screenshots/dashboard.png)

---

## 📁 Repository Layout

```text
MedAudit-GRC/
├── README.md
├── .gitignore
├── requirements.txt
├── run_assessment.py                  # Core compliance, risk & report generation engine
├── data/
│   ├── assets.json                    # Sample clinical & IT asset configurations
│   ├── controls.csv                   # Control matrix with HIPAA, NIST CSF 2.0 & ISO 27001 mappings
│   └── vendors.json                   # Third-party vendor & BAA assessment records
├── reports/
│   ├── executive_dashboard.html       # Generated interactive HTML dashboard
│   └── remediation_roadmap.md         # Generated Markdown CAPA & vendor summary
├── tests/
│   └── test_assessment.py             # Unit tests for scoring, findings & report generation
└── docs/
    └── screenshots/
        └── dashboard.png              # Dashboard screenshot for README
```

---

## ▶️ Run & Test Locally (macOS / Linux)

```bash
cd ~/Downloads && \
unzip -o MedAudit-GRC-v3.zip -d medaudit-v2 && \
cd medaudit-v2/MedAudit-GRC && \
python3 run_assessment.py && \
python3 -m unittest discover -s tests && \
open reports/executive_dashboard.html
```

---

## ⚠️ Known Limitations & Scope Notes

* **Synthetic sample data:** Asset, control, and vendor records are fictional benchmark data—not a live network vulnerability scanner or a formal legal/HIPAA audit.
* **Scoring & weighting model:** Compliance percentages, inherent/residual risk numbers, and SLA windows follow deterministic rules defined in `run_assessment.py` and should be tailored to an organization's formal risk appetite.
* **Regulatory currency:** Current HIPAA Security Rule provisions remain in force while proposed regulatory updates remain pending/delayed (with final action timelines extending into at least July 2027).

---

## 📜 License / Use

Portfolio and educational GRC project. Not legal advice, a certified compliance attestation, or a production hospital risk management system.

---

## 👤 Author

**Dr. Kainat Zahra Khalil** — BDS · PMDC-registered Dental Surgeon · EduQual Level 6 Diploma in AI Operations

Combining clinical healthcare background with hands-on cybersecurity, GRC, and AI operations—focused on **Healthcare Security / GRC / SOC & AI Governance** roles and long-term healthcare cybersecurity innovation.

* **GitHub:** [@k-z33](https://github.com/k-z33)
