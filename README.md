# CISO Assistant Automation & Orchestration Platform

An enterprise-grade automation and orchestration platform for **CISO Assistant**, bridging compliance audits, dynamic risk modeling, applied control remediation, end-to-end Security by Design (SbD) lifecycle workflows (from pre-Go-Live checklists to Go-Live gates and zero-data-loss production promotion), audit findings, and third-party risk management (TPRM).

---

## 📌 Executive Features & Demonstration Guide

👉 **For a full executive presentation and feature breakdown for leadership and management, see [FEATURES_OVERVIEW.md](FEATURES_OVERVIEW.md).**

It includes:
- **Executive Summary & Business ROI**
- **Core Architecture & Flowchart**
- **Detailed Feature Breakdown** (including Full Security by Design Lifecycle & Go-Live Promotion, Asset Lifecycle Stage Materialization, Multi-Step IG Delegation, TPRM, NIS2-ReCyF Domain Provisioning, and Framework Answers Snapshots)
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
Visit **`http://127.0.0.1:5000`** (or **`https://localhost:8443/orchestrator/`** when proxied behind CISO Assistant's Caddy instance — see [docs/caddy_reverse_proxy_guide.md](docs/caddy_reverse_proxy_guide.md)).  
When accessed behind Caddy (`/orchestrator/`), the orchestrator automatically authenticates each user using their **CISO Assistant browser session** (supporting both **local accounts** and **Microsoft Entra ID SSO**) and executes all actions under that user's exact CISO Assistant RBAC permissions.  
Options: `--web-port 8080`, `--web-host 127.0.0.1`, `--web-auth-mode auto|session|api_key` (or `ORCHESTRATOR_AUTH_MODE=session` in prod), `--web-open` (automatically opens browser).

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

### 7. Security by Design Lifecycle, Native Control Commitments (Gate 1) & Go-Live Gate (Gate 2)
For new applications (`To be built` in `application_description:q3`), provision all applicable framework controls in `to_do` / `in_negotiation` state (pre-prioritized `P1`–`P4` from Confidentiality & Availability impact), triage commitments natively (`in_negotiation` → `committed` / `declined` / `fulfilled` with locked `committed_eta` drift tracking), evaluate declined (`deprecated` / `declined`) controls into full or partial-decline Risk Scenarios, run the read-only Go-Live readiness gate, and promote to production (`Existing app`) with zero data loss and automatic Asset `lifecycle_stage` transitions (`planned` → `implementing` → `active`):
```bash
# 1. Provision applicable design-phase controls ('to_do' + commitment_state='in_negotiation')
python3 main.py --design-controls App-AppSec-New-Design --eta 2027-06-30

# 2. Gate 1 — Inspect native control commitments, pending negotiations & ETA slippage
python3 main.py --check-design-gate App-AppSec-New-Design

# 3. Commit pending controls (or decline specific controls with written rationale)
python3 main.py --commit-controls App-AppSec-New-Design --commitment-state committed --eta 2027-06-30

# 4. Evaluate control decisions: controls marked 'deprecated' or 'declined' raise quantified Risk Scenarios
python3 main.py --evaluate-design App-AppSec-New-Design

# 5. Gate 2 — Run read-only tiered Go-Live readiness gate (uncommitted & P1/P2 hard blockers; committed P3/P4 with ETA <= 90d -> Conditional Go-Live)
python3 main.py --check-go-live App-AppSec-New-Design [--strict-gate] [--conditional-max-eta-days 90]

# 6. Preview or execute zero-data-loss promotion to Production ('Existing app')
python3 main.py --promote-to-production App-AppSec-New-Design --dry-run
python3 main.py --promote-to-production App-AppSec-New-Design [--activate-tracks] [--strict-gate] [--conditional-max-eta-days 90] [--force]
```
*(Also available via Interactive Menu Option `16`, the dedicated Web UI **Security by Design (New Apps)** workspace tab with its inline **Control Commitment Matrix**, and REST endpoints `/api/design-controls`, `GET/POST /api/design-commitments`, `/api/evaluate-design`, `GET/POST /api/go-live-readiness`, and `/api/promote-to-production`.)*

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

# Load custom local YAML frameworks (self-contained AppSec, ReCyF, etc.)
python3 main.py --load-framework YML/appsec.yml --backup-before-load snapshot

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
| [docs/design_phase_controls_guide.md](docs/design_phase_controls_guide.md) | End-to-end Security by Design (`To be built`) vs. Existing Apps workflow, pre-prioritized `to_do` checklists, full/partial `deprecated` risk raising, Asset `lifecycle_stage` sync, Go-Live gate, and production promotion. |
| [docs/appsec_policy_applicability_matrix.md](docs/appsec_policy_applicability_matrix.md) | AppSec (`YML/appsec.yml` v72) policy rules, `availability_classification` RTO/MTD tiers, 3-way network exposure (`internet_facing` Cloudflare WAF & `internal_internet_exposed` Azure App Proxy/VPN), and 51-node applicability matrix. |
| [docs/appsec_manual_conditional_ig_graph.md](docs/appsec_manual_conditional_ig_graph.md) | Conditional Implementation Group (IG) decision graph, `new_app`/`existing_app` split, 11 IGs, 11 IG dependency rules, and full case matrix. |
| [docs/appsec_questions_cases.md](docs/appsec_questions_cases.md) | Complete catalog of all 121 questions across 51 assessable requirement nodes in `YML/appsec.yml` (v72). |
| [docs/appsec_framework_improvement_plan.md](docs/appsec_framework_improvement_plan.md) | AppSec framework evolution history, scoring mathematics, and completed improvement phases. |
| [docs/data_classification_policy_guide.md](docs/data_classification_policy_guide.md) | Multi-dimensional data classification policy, 2D retail/enterprise matrix, and GDPR volume scaling. |
| [docs/risk_assessment_and_scenarios_logic.md](docs/risk_assessment_and_scenarios_logic.md) | Multi-framework risk scenario engine, inverse likelihood math, GDPR impact derivation, and declined-control risk raising. |
| [docs/control_priority_logic.md](docs/control_priority_logic.md) | Applied control 3-state classification (`active` / `planned` / `deprecated`) and P1–P4 risk-driven priority logic. |
| [docs/framework_snapshots_guide.md](docs/framework_snapshots_guide.md) | Framework versioning, pre-update answers snapshots, diffing, and semantic cross-version restoration. |
| [docs/caddy_reverse_proxy_guide.md](docs/caddy_reverse_proxy_guide.md) | Exposing the orchestrator on the same hostname and port as live CISO Assistant (`/orchestrator/` via Caddy), plus reapply instructions after CISO Assistant upgrades. |
| [YML/vendor-due-diligence.md](YML/vendor-due-diligence.md) | Comprehensive Vendor Due Diligence (VDD) framework specification (12 domains, 80 requirements). |
| [LOGGING_GUIDE.md](LOGGING_GUIDE.md) | Centralized logging architecture, levels, and runtime configuration. |

---

## 🧪 Testing & Verification

Run the automated test suite across all 17 test modules (373 tests):
```bash
python3 -m unittest discover tests
```
*Comprehensive coverage across API, Web UI, orchestration, design-phase controls, implementation groups, NIS2-ReCyF domain provisioning, backup & framework snapshots, framework loading, findings, and risk simulation modules.*
