# CISO Assistant Automation & Orchestration Platform

An enterprise-grade automation and orchestration platform for **CISO Assistant**, bridging compliance audits, dynamic risk modeling, applied control remediation, design-phase Security by Design (SbD) checklists, audit findings, and third-party risk management (TPRM).

---

## 📌 Executive Features & Demonstration Guide

👉 **For a full executive presentation and feature breakdown for leadership and management, see [FEATURES_OVERVIEW.md](FEATURES_OVERVIEW.md).**

It includes:
- **Executive Summary & Business ROI**
- **Core Architecture & Flowchart**
- **Detailed Feature Breakdown** (including Design-Phase Controls, Multi-Step IG Delegation, Entity vs. Solution TPRM, NIS2-ReCyF Domain Provisioning, and Framework Answers Snapshots)
- **28 Pre-Configured Reference Applications & Vendor Profiles** across `newDPP.yml`, `vendor-due-diligence.yaml`, and self-contained `appsec.yml`
- **Live Demonstration Script for Leadership**
- **Complete CLI, Interactive Menu (Options 0–16), and Web UI REST API Reference**
- **Architecture File Map**

---

## 🚀 Quick Start

### 1. Modern Web UI & Orchestration Dashboard
Launch the web interface (mirroring all CLI features with a real-time SSE execution drawer and task queue):
```bash
python3 main.py --web
# or standalone:
python3 web_app.py
```
Visit **`http://127.0.0.1:5000`** in your browser.  
Options: `--web-port 8080`, `--web-host 0.0.0.0`, `--web-open` (automatically opens browser).

### 2. Interactive Terminal Menu
Launch the interactive terminal manager (options `0`–`16`; select option `11` to launch the Web UI):
```bash
python3 main.py
```
*(or via the alias `python3 manage_examples.py`)*

### 3. Check Deployment Status
```bash
python3 main.py --status
```

### 4. Provision Example Applications & Vendor Profiles
```bash
# Provision all 28 reference profiles (DPP, VDD, and AppSec including Design-Phase)
python3 main.py --create all

# Or provision a specific application or vendor profile
python3 main.py --create app_secure_core
python3 main.py --create app_appsec_new_design
python3 main.py --create vendor_cloud_crm
```

### 5. Interactive Audit Demo & Multi-Step Implementation Groups
```bash
# Create an unanswered audit assigned to a respondent (with strict Actor resolution)
python3 main.py --create-audit App-Demo-Auditor --user auditor@example.com --framework appsec

# Select / add implementation groups or dispatch delegated tracks to specialists
python3 main.py --select-groups App-Demo-Auditor --groups info,baseline,custom_app
python3 main.py --add-groups App-Demo-Auditor --groups infra,internet_facing
python3 main.py --assign-groups App-Demo-Auditor --groups infra --user infra.lead@example.com
```

### 6. Generate Controls, Findings & Dynamic Risk Scenarios
```bash
python3 main.py --generate-risks App-Demo-Auditor
```

### 7. Design-Phase Controls (Security by Design vs. Existing Apps)
For new applications (`To be built` in `application_description:q3`), provision all applicable framework controls in `to_do` status as a pre-Go-Live checklist and track declined (`deprecated`) controls as explicit design-time Risk Scenarios:
```bash
# Provision applicable design-phase controls in 'to_do' status (with optional Go-Live ETA)
python3 main.py --design-controls App-AppSec-New-Design --eta 2027-06-30

# Evaluate control decisions: controls marked 'deprecated' raise max-likelihood Risk Scenarios
python3 main.py --evaluate-design App-AppSec-New-Design
```
*(Also available via Interactive Menu Option `16` and Web UI endpoints `/api/design-controls` and `/api/evaluate-design`.)*

### 8. Backup, Framework Answers Snapshots & Disaster Recovery
```bash
# Create portable JSON workspace snapshot
python3 main.py --backup snapshot

# Create full server database dump
python3 main.py --backup dump

# Create a pre-update framework & questionnaire answers snapshot
python3 main.py --backup framework --framework appsec --notes "Pre-update snapshot"

# Diff a framework snapshot against live state or simulate cross-version answer restoration
python3 manage_framework_snapshots.py diff backups/framework_snapshots/<snapshot>.json live
python3 manage_framework_snapshots.py restore backups/framework_snapshots/<snapshot>.json --dry-run

# List discovered backups & SHA-256 checksums
python3 main.py --list-backups
```

### 9. Framework Loading & Catalog Management (with Automated Pre-Operation Backup)
```bash
# List built-in stored library catalog (375+ frameworks available in CISO Assistant)
python3 main.py --list-stored-libraries
python3 main.py --list-stored-libraries --query "27001:2022"

# Load a framework from built-in library (with automated pre-load workspace backup)
python3 main.py --load-framework "ISO/IEC 27001:2022" --backup-before-load snapshot

# Load custom local YAML frameworks (self-contained AppSec, Vendor Entity Assessment, ReCyF)
python3 main.py --load-framework YML/appsec.yml --backup-before-load snapshot
python3 main.py --load-framework YML/vendor-entity-assessment.yaml --backup-before-load snapshot

# Force reload an updated framework
python3 main.py --load-framework "Controlli-Minimi-AGID" --force-reload

# Unload an active framework safely (with automated pre-operation backup)
python3 main.py --unload-framework "Controlli-Minimi-AGID" --backup-before-load snapshot
```

---

## 📚 Documentation Index

| Document | Scope |
| :--- | :--- |
| [FEATURES_OVERVIEW.md](FEATURES_OVERVIEW.md) | Executive overview, ROI, architecture, CLI/Menu/Web API reference, and 28-profile portfolio. |
| [docs/design_phase_controls_guide.md](docs/design_phase_controls_guide.md) | Split between Design-Phase (`To be built`) and Existing Apps, `to_do` checklists, `c_planned` choices, and `deprecated` risk raising. |
| [docs/appsec_policy_applicability_matrix.md](docs/appsec_policy_applicability_matrix.md) | AppSec (`YML/appsec.yml` v65) policy rules, chapter breakdown, and requirements applicability matrix. |
| [docs/appsec_manual_conditional_ig_graph.md](docs/appsec_manual_conditional_ig_graph.md) | Conditional Implementation Group (IG) decision graph, 10 IG dependency rules, track delegation, and 6-case matrix. |
| [docs/appsec_questions_cases.md](docs/appsec_questions_cases.md) | Complete catalog of all 115 questions across 48 assessable requirement nodes in `YML/appsec.yml`. |
| [docs/appsec_framework_improvement_plan.md](docs/appsec_framework_improvement_plan.md) | AppSec framework evolution history, scoring mathematics, and completed improvement phases. |
| [docs/data_classification_policy_guide.md](docs/data_classification_policy_guide.md) | Multi-dimensional data classification policy, 2D retail/enterprise matrix, and GDPR volume scaling. |
| [docs/risk_assessment_and_scenarios_logic.md](docs/risk_assessment_and_scenarios_logic.md) | Multi-framework risk scenario engine, inverse likelihood math, GDPR impact derivation, and declined-control risk raising. |
| [docs/control_priority_logic.md](docs/control_priority_logic.md) | Applied control 3-state classification (`active` / `planned` / `deprecated`) and P1–P4 risk-driven priority logic. |
| [docs/framework_snapshots_guide.md](docs/framework_snapshots_guide.md) | Framework versioning, pre-update answers snapshots, diffing, and semantic cross-version restoration. |
| [YML/vendor-entity-assessment.md](YML/vendor-entity-assessment.md) | Simplified Entity-level TPRM framework (`vendor-entity-assessment.yaml`) de-duplicated against `appsec.yml`. |
| [YML/vendor-due-diligence.md](YML/vendor-due-diligence.md) | Comprehensive Vendor Due Diligence (VDD) framework specification (12 domains, 80 requirements). |
| [LOGGING_GUIDE.md](LOGGING_GUIDE.md) | Centralized logging architecture, levels, and runtime configuration. |

---

## 🧪 Testing & Verification

Run the automated test suite across all 17 test modules (347 tests):
```bash
python3 -m unittest discover tests
```
*Comprehensive coverage across API, Web UI, orchestration, design-phase controls, implementation groups, NIS2-ReCyF domain provisioning, backup & framework snapshots, framework loading, findings, and risk simulation modules.*
