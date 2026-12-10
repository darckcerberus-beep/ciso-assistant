# CISO Assistant Automation & Orchestration Platform
## Comprehensive Feature Guide & Executive Overview

> **Target Audience:** Leadership & Management (CISO, Head of Information Security, VP of Engineering, Audit Directors)  
> **Author:** Romain (`darckcerberus`)  
> **Platform Version:** 2.4 (December 2026)  
> **Test Suite Coverage:** 347 Automated Tests across 17 Test Suites

---

## Executive Summary

The **CISO Assistant Automation & Orchestration Platform** is an enterprise-grade Governance, Risk, and Compliance (GRC) automation engine. It bridges the gap between static compliance audits and operational risk management by establishing a **continuous, automated, and mathematically rigorous workflow**:

1. **Intake & Contextual Assessment:** Ingests audit questionnaires, third-party vendor reviews, and compliance answers via REST API, YAML application profiles, and self-contained library frameworks (`YML/appsec.yml`, `YML/vendor-entity-assessment.yaml`, `YML/vendor-due-diligence.yaml`, `YML/newDPP.yml`, `YML/recyf.yml`, `YML/nist-cst-2.0.yaml`).
2. **Design-Phase Security by Design vs. Existing Applications:** Distinguishes greenfield applications (`To be built`) from existing production systems (`Existing app`) in `application_description:q3`, provisioning pre-Go-Live `to_do` control checklists, suppressing false-positive audit findings for `Designed / Planned for Go-Live` controls, and automatically raising Risk Scenarios whenever a control is explicitly declined (`deprecated`).
3. **Multi-Step Implementation Groups & Specialist Delegation:** Dynamically triggers technical tracks via `select_implementation_groups` while letting initial respondents delegate specialist tracks (`infra`, `custom_app`, `cots_app`, `internet_facing`, `saas_app`, `saas_uncertified`) with contact capture and orchestrator dispatch.
4. **Dynamic Risk Derivation:** Automatically calculates **Likelihood** and **Impact** scores from compliance answers (including multi-dimensional Data Classification and GDPR data-subject volume scaling), generating risk scenarios across a standardized $4 \times 4$ Risk Matrix.
5. **Remediation & Priority Synchronization:** Dynamically provisions applied security controls (`active`, `planned`, `deprecated`) and calculates urgent action priorities ($P1$ Urgent to $P4$ Low) directly tied to risk levels.
6. **Vulnerability & Finding Provisioning:** Automatically identifies compliance gaps, generating formal audit findings linked to threats and asset-scoped vulnerabilities.
7. **Entity vs. Solution TPRM:** Cleanly separates organization-level vendor assessments (`vendor-entity-assessment.yaml`, 19 requirements) from solution-level assessments (`appsec.yml`, 48 assessable requirements) and comprehensive vendor due diligence (`vendor-due-diligence.yaml`, 80 requirements), backed by strict Actor resolution and third-party respondent access management.
8. **NIS2 / ANSSI ReCyF Domain Provisioning:** Idempotently provisions a dedicated `NIS2 - ReCyF` domain with 10 specialized perimeters and primary/supporting assets mapped to ANSSI ReCyF v2.5 (152 assessable requirements across 20 objectives).
9. **Modern Web UI & Real-Time Orchestration:** Browser-based orchestration console mirroring all CLI features with a live Server-Sent Events (SSE) execution drawer and background task queue.
10. **Disaster Recovery & Framework Version Snapshots:** Triple-tier backup facilities including server-side database dumps, portable JSON workspace snapshots with SHA-256 cryptographic verification, and cross-version framework & questionnaire answers snapshots with semantic remapping and live diffing.

```mermaid
flowchart TD
    subgraph INTAKE ["1. Intake, Profiling & TPRM"]
        Q["Self-Contained Frameworks (AppSec v65, VEA, VDD, DPP, ReCyF)"] --> CA["Compliance Assessment & IG Tracks"]
        TPRM["Third-Party Risk (Entities & Solutions)"] --> EA["Entity Assessment (Strict Actor Binding)"]
        SBD["Lifecycle Stage: To Be Built vs Existing App"] --> CA
        YML["YAML Profile Importer (28 Profiles)"] --> CA
    end

    subgraph ENGINE ["2. Dynamic Modeling Engine"]
        CA --> LIKELIHOOD["Inverse Likelihood Engine (Score 0-100% -> Level 1-4)"]
        CA --> IMPACT["Data Classification 2D Matrix + GDPR Volume Scaling"]
        SBD --> DECLINED["Declined Design Controls ('deprecated' -> Max Likelihood 4)"]
        LIKELIHOOD & IMPACT & DECLINED --> MATRIX["4x4 Risk Matrix"]
        MATRIX --> SCENARIOS["Risk Scenarios (Active, Quantified & Threat/Vuln Linked)"]
    end

    subgraph REMEDIATION ["3. Remediation, Design Checklists & Action Plan"]
        SCENARIOS --> PRIORITY["Dynamic Priority Calculator (P1 Urgent -> P4 Low)"]
        CA --> CONTROLS["Applied Controls (active / planned / deprecated)"]
        SBD --> CHECKLIST["Design-Phase 'to_do' Control Checklist (--design-controls)"]
        PRIORITY --> CONTROLS
        CA --> FINDINGS["Audit Findings & Vulnerability Engine (Planned-Gap Suppression)"]
    end

    subgraph GOVERNANCE ["4. Multi-Interface Governance & Resilience"]
        CONTROLS & SCENARIOS & FINDINGS --> CLI["Interactive Terminal Menu (main.py, Options 0-16)"]
        CONTROLS & SCENARIOS & FINDINGS --> WEB["Modern Web UI & SSE Execution Drawer (web_app.py)"]
        CLI & WEB --> BACKUP["Triple-Tier Backup (DB Dumps, Workspace & Framework Snapshots)"]
        YML --> INTEGRITY["Framework Integrity & Design-Phase Test Suite (17 Suites)"]
    end
```

---

## Core Business Value & ROI

| Business Challenge | Traditional / Manual Process | With Our Automation Platform | Business Impact & ROI |
| :--- | :--- | :--- | :--- |
| **Greenfield / Design-Phase Security** | New projects fail production-style audits with dozens of false-positive non-compliance findings before launch. | **Lifecycle-Aware Design Checklists**: `To be built` apps get a `to_do` control checklist; planned controls suppress false findings while `deprecated` controls automatically raise tracked Risk Scenarios. | Seamless shift-left Security by Design with auditable risk acceptance. |
| **Audit-to-Risk Translation** | Weeks of manual spreadsheet mapping between audit questions and risk registers. | **Instant & Automated**: Real-time evaluation of risk scenarios as soon as an audit is answered. | **95% reduction** in risk assessment turnaround time. |
| **Multi-Team Questionnaire Silos** | One respondent stuck answering out-of-domain questions (e.g., business owner asked about OS patching or WAFs). | **Multi-Step IG Delegation**: Respondents self-answer known tracks and delegate specialist tracks (`infra`, `custom_app`, `saas_uncertified`) with contact capture for orchestrator dispatch. | Higher answer accuracy and faster assessment turnaround. |
| **Entity vs. Solution TPRM Redundancy** | Vendors asked the same questions repeatedly for corporate governance and every SaaS product. | **De-Duplicated Entity/Solution Split**: `vendor-entity-assessment.yaml` evaluates corporate hygiene once per vendor while `appsec.yml` assesses each product/SaaS solution. | Zero duplicate questions; clean CISO Assistant Entity/Solution alignment. |
| **Control Prioritization** | Arbitrary or subjective prioritization; teams struggle to know what to fix first. | **Dynamic Risk-Driven Prioritization**: Controls inherit P1–P4 priorities directly from scenario severity, excluding `deprecated` controls from planned mitigations. | Engineers focus on highest-impact security gaps first. |
| **Framework Upgrades & Answer Drift** | Updating a framework YAML wipes or orphans respondent answers when question URNs evolve. | **Framework Answers Snapshots**: Pre-update JSON snapshots, live diffing, dry-run validation, and semantic cross-version answer remapping. | Safe, zero-data-loss framework iteration in production. |
| **Multi-Interface Orchestration** | CLI-only tools inaccessible to compliance directors and management. | **Modern Web UI & Live Drawer**: Browser dashboard with real-time SSE execution logs, status cards, task queue, and 37 REST API endpoints. | Democratized access across technical and non-technical stakeholders. |

---

## Detailed Platform Capabilities & Feature Breakdown

### 1. Design-Phase Security by Design vs. Existing Applications (`To be built` vs. `Existing app`)
- **Lifecycle Detection (`application_description:q3`):** Distinguishes greenfield projects (`To be built`) from live production systems (`Existing app`).
- **77 `Designed / Planned for Go-Live` Choices (`c_planned`):** Technical and SaaS requirements in `YML/appsec.yml` provide intermediate pre-production choices (*"Designed / Planned for Go-Live"* / *"In Negotiation"*) so teams can record planned controls before deployment.
- **Pre-Production Audit Findings Suppression (`_is_planned_only_gap`):** For `To be built` applications, controls answered as `"Designed / Planned for Go-Live"` are tracked as `to_do` Applied Controls rather than generating false-positive Audit Findings; explicit `"No"` / `0%` rejections still generate Audit Findings.
- **Automated Design-Phase Control Checklist (`--design-controls`, Menu Option 16, `/api/design-controls`):**
  - Resolves applicable Implementation Groups from profiling answers or explicit `--groups`, extracts deduplicated reference controls (`extract_design_controls_for_groups`), and provisions them in `to_do` status with optional target Go-Live `--eta YYYY-MM-DD` and owner `--user`.
  - Preserves existing control statuses (`in_progress`, `active`, `deprecated`) idempotently and auto-syncs during pipeline execution via `provision_design_phase_controls_for_pre_production`.
- **Declined Control Risk Evaluation (`--evaluate-design`, Menu Option 16, `/api/evaluate-design`):**
  - Applied controls are classified into three buckets: `existing` (`active`), `planned` (`to_do`, `in_progress`, `on_hold`), and `deprecated` (`DECLINED_CONTROL_STATUSES` — *"will not be done"*).
  - Any control marked `deprecated` is excluded from planned mitigations and automatically raises its linked Risk Scenario at **maximum likelihood (Level 4)** with empty mitigating control lists, while pruning stale scenarios if the control is later accepted.
- *Full guide: [docs/design_phase_controls_guide.md](docs/design_phase_controls_guide.md).*

### 2. Self-Contained AppSec Framework (`YML/appsec.yml`, v65) & Multi-Step IG Delegation
- **Single Self-Contained Library:** Consolidated all requirement nodes, questions, risk matrix, 45 risk scenarios, 27 reference controls, 9 threats, and 19 vulnerabilities into `YML/appsec.yml` (removing legacy split files `appsec_manual.yml` and `appsec_objects.yml`).
- **61 Requirement Nodes / 48 Assessable Nodes / 115 Questions across 8 Implementation Groups:** `info`, `baseline`, `custom_app`, `cots_app`, `infra`, `internet_facing`, `saas_app`, and `saas_uncertified`.
- **10 Conditional IG Dependency Rules & Track Delegation:** Profiling questions (`hosting:q1`–`q2`, `saas_contract_compliance:q2`) determine applicable tracks, while readiness/delegation questions (`hosting:q4`–`q9` + `_delegate` fields, `saas_contract_compliance:q3` + `q3_delegate`) either activate the IG immediately for the current respondent or queue it for specialist assignment via `--select-groups`, `--add-groups`, `--assign-groups`, Menu Options `13`/`14`, and Web UI endpoints.
- **Software Patchability & Obsolescence + AI Governance:** Includes `software_patchability_and_obsolescence` (4 questions across self-hosted Custom & COTS apps), `saas_subcontractor_management:q2` (prohibition of using customer data for AI model training), consolidated edge WAF/reverse proxy in `api_security_and_rate_limiting`, and comprehensive GDPR Art. 28 residency & DPA controls.

### 3. Modern Web UI & Real-Time Orchestration Dashboard
- **Dedicated Web Management Console:** Run standalone via `python3 web_app.py`, CLI flag `python3 main.py --web`, or menu option `11`.
- **Real-Time SSE Execution Drawer & Task Queue:** Asynchronous background tasks stream live terminal logs directly into a responsive browser drawer using Server-Sent Events (`/api/tasks/<task_id>/stream`), with queue inspection (`/api/queue`) and clearing (`/api/queue/clear`).
- **37 REST API Endpoints with Complete CLI Parity:**
  - Deployment status (`/api/status`), domains (`/api/domains`), catalog (`/api/catalog`), and offline simulation (`/api/offline-simulation`).
  - Batch & individual provisioning (`/api/provision/all`, `/api/provision/app`), unanswered audit demos (`/api/audit-demo`), risk & control generation (`/api/generate-risks`), control linking (`/api/link-controls`), and safe teardown (`/api/remove`).
  - Design-phase control provisioning (`/api/design-controls`) and decision evaluation (`/api/evaluate-design`).
  - Multi-step implementation group inspection, modification, and specialist assignment (`/api/frameworks/<ref>/implementation-groups`, `/api/audits/<app>/implementation-groups`, `/api/audits/<app>/assign-implementation-groups`).
  - Framework catalog browsing, loading, and unloading (`/api/frameworks`, `/api/frameworks/stored`, `/api/frameworks/load`, `/api/frameworks/unload`).
  - Backup & Framework Snapshot lifecycle (`/api/backups/*`, `/api/framework-snapshots/*`), legacy pipeline (`/api/pipeline`), and TPRM model import (`/api/model-import`).
- **Configurable Networking:** Custom listening host (`--web-host`), port (`--web-port`), and browser auto-open flag (`--web-open`).

### 4. Dynamic Risk Scenario Engine & Multi-Dimensional Data Classification
- **Inverse Likelihood Modeling:** Compliance maturity directly reduces risk:
  $$\text{scaled\_likelihood} = \min\left(4, \max\left(1, 4 - \left\lfloor\frac{\text{score} - 1}{25}\right\rfloor\right)\right)$$
- **Multi-Dimensional Classification & GDPR Impact (`derive_confidentiality_impact`):** Evaluates a deterministic 2D matrix combining primary data category (`q1`) and adverse disclosure impact (`q2`), reconciled with GDPR personal data category (`q3`) and data-subject volume multiplier (`q4`, $1.0\times$ or $1.5\times$ for $>100{,}000$ individuals) to produce final Impact levels ($1$–$4$).
- **Declined Control Override:** For design-phase requirements where all linked controls are marked `deprecated`, automatically generates the risk scenario at `scaled_likelihood = 4` with empty existing/planned control sets.
- **$4 \times 4$ Risk Matrix Evaluation & Contextual Resource Binding:** Automatically attaches perimeter assets, asset owners, threats, asset-scoped vulnerabilities, existing (`active`) controls, and planned (`to_do`/`in_progress`/`on_hold`) controls to each scenario, while pruning obsolete scenarios.

### 5. Intelligent Applied Control Management
- **3-State Control Classification (`classes/controls/applied.py`):**
  - `existing` (`active`): Implemented and operational controls ($100\%$ compliance).
  - `planned` (`to_do`, `in_progress`, `on_hold`): Remediation or pre-Go-Live controls assigned to perimeter owners.
  - `deprecated` (`DECLINED_CONTROL_STATUSES`): Explicitly declined (*"will not be done"*) controls excluded from planned mitigations.
- **Dynamic Priority Engine:** Applied controls inherit priority from associated risk scenarios:
  - **Critical Risk (Level 4):** $\rightarrow$ **Priority 1 (Urgent)**
  - **High Risk (Level 3):** $\rightarrow$ **Priority 2 (High)**
  - **Medium Risk (Level 2):** $\rightarrow$ **Priority 3 (Medium)**
  - **Low Risk (Level 1):** $\rightarrow$ **Priority 4 (Low)**
- **Asset Relationship Integrity & Recurrent Tasks:** Ensures applied controls are bound to perimeter assets (`ensure_assets_for_control`) and generates recurring task templates (`create_tasks_for_applied_controls`) for periodic verification cadences.

### 6. Audit Findings & Vulnerability Provisioning
- **Dedicated Findings Assessments:** Automatically creates and associates `FindingsAssessment` containers for each internal perimeter or TPRM entity audit scope.
- **Lifecycle-Aware Finding Generation:** Creates standardized audit findings for compliance gaps (`non_compliant`, `partially_compliant`, or score $<100\%$), while suppressing false-positive findings for `Designed / Planned for Go-Live` gaps on `To be built` applications.
- **Threat & Asset-Scoped Vulnerability Linking:** Idempotently provisions library threats and asset-scoped vulnerabilities before linking them to risk scenarios and audit findings.

### 7. Third-Party Risk Management (TPRM), Entity vs. Solution Split & Strict Actor Safeguards
- **Entity vs. Solution Architecture:**
  - **Entity Level (`YML/vendor-entity-assessment.yaml`, v2):** 6 domains (`PROF`, `GOV`, `LEGAL`, `SEC`, `INC`, `SCM`), 19 assessable requirements, 6 risk scenarios, and 3 dynamic IGs (`info`, `critical_entity`, `subprocessors_used`), de-duplicated against `appsec.yml`.
  - **Solution Level (`YML/appsec.yml`, v65):** Application and SaaS product security controls (48 assessable requirements, 45 risk scenarios).
  - **Comprehensive VDD (`YML/vendor-due-diligence.yaml`, v5):** 12 domains, 80 assessable requirements, 10 risk scenarios, and 8 dynamic IGs.
- **Strict Actor Resolution & Third-Party Respondent Provisioning (`classes/core/user.py`, `classes/audits/entity_assessment.py`):**
  - `UserDict.ensure_user_is_assignable_actor(...)` guarantees that internal and third-party users have an `/api/actors/` record and appropriate respondent group access in the target folder.
  - Refuses to silently fall back to an unrelated/default user when an Actor cannot be resolved (`RuntimeError` in `ExamplesManager` / explicit `ERROR` skip in `EntityAssessment`).

### 8. NIS2 - ReCyF Dedicated Domain & Asset Provisioning
- **Dedicated ANSSI ReCyF v2.5 Integration (`classes/integrations/recyf_domain_manager.py`, `YML/recyf.yml`, `YML/nis2_recyf_assets_model.yml`):**
  - Idempotently provisions the `NIS2 - ReCyF` organizational domain along with **10 specialized perimeters and assets** (3 Primary + 7 Supporting assets) covering all 20 ReCyF security objectives (186 nodes / 152 assessable requirements).
  - Accessible via Interactive Menu Option `12` (*"Provision / Check NIS2 - ReCyF Dedicated Domain & Assets"*).

### 9. Reference Application & Vendor Portfolio (28 Pre-Configured Profiles)
The platform includes **28 ready-to-deploy profiles** in `test_data/` across 3 frameworks:

#### A. Multi-level DPP Framework (`mls` / `YML/newDPP.yml` — 8 Applications)
| # | Application | Data Classification | Compliance Target | Expected Risk | Business Scenario |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **1** | `App-Secure-Core` | **Secret** | 100% Compliant | Low (Acceptable) | Mission-critical vault with full MFA, encryption, and logging. |
| **2** | `App-Vulnerable-Portal` | **Secret** | 0% Non-Compliant | Critical / Urgent | High-value customer portal with unencrypted traffic and missing controls. |
| **3** | `App-Internal-Tool` | **Internal** | Mixed | Medium | Intranet employee portal with LAN-restricted exemptions. |
| **4** | `App-Public-Blog` | **Public** | Low Sensitivity | Low (Capped) | Public marketing content; unauthenticated public origin. |
| **5** | `App-HR-People-System` | **Confidential** | Privacy Gaps | High (Privacy / GDPR) | Employee records with unmasked non-prod retention and deletion gaps. |
| **6** | `App-Customer-Payment-API` | **Secret** | High (95%) | Low-Medium (SLA Gap) | PCI-DSS compliant API with vendor breach notification SLA gap monitoring. |
| **7** | `App-Legacy-ERP-Production` | **Internal** | Low / Legacy Gaps | Medium (OT Enclave) | Manufacturing plant ERP with unencrypted database in isolated OT VLAN. |
| **8** | `App-AI-Analytics-Workbench` | **Confidential** | Mixed / GenAI Gaps | High (Prompt Leakage) | Cloud GenAI analytics using external LLM without zero-retention contract. |

#### B. Vendor Due Diligence Framework (`vendor-due-diligence` — 4 Supplier Profiles)
| # | Vendor Profile | Data Classification | Compliance Posture | Expected Residual Risk | TPRM Conclusion & Business Scenario |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **9** | `Vendor-Cloud-CRM` | **Confidential** | 100% Compliant | Low (Acceptable) | **`ok`**: ISO 27001/SOC 2 certified CRM SaaS with MFA, KMS encryption, tested BCP/DR, and 48h breach SLA. |
| **10** | `Vendor-Shadow-Payroll` | **Secret** | 0% Non-Compliant | Critical / Urgent | **`blocker`**: Mission-critical payroll SaaS with shared credentials, no pentest, no MFA, and no tenant isolation. |
| **11** | `Vendor-AI-Transcription` | **Confidential** | Mixed / GenAI Gaps | High (AI & Supply Chain) | **`warning`**: Meeting audio transcription SaaS with upstream LLM retention without ZDR and unvetted subcontractors. |
| **12** | `Vendor-Marketing-Widget` | **Public** | Mixed / Low Sensitivity | Low (Capped) | **`ok`**: Website analytics chat widget; minimal data sensitivity caps residual risks at Low. |

#### C. Application Security Assessment Framework (`appsec` / `YML/appsec.yml` — 16 Profiles)
| # | Profile Name | Data Classification | Compliance Target | Expected Risk | Scenario / Architecture Coverage |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **13** | `App-AppSec-Secure-API` | **Secret** | 100% | Low | Hardened internet-facing SaaS/API benchmark. |
| **14** | `App-AppSec-Vulnerable-Legacy` | **Internal** | 25% | High | Legacy internal app with direct auth and critical gaps. |
| **15** | `App-AppSec-Hybrid-SaaS` | **Confidential** | 65% | Medium | Mixed-compliance SaaS platform with partial controls. |
| **16–21** | `App-Manual-{Custom,COTS,SaaS}-*` (6 profiles) | **Internal / Conf. / Secret** | 95%–100% | Low | Exhaustive 6-combination conditional IG suite (Custom/COTS × Internal/Internet + SaaS Certified/Uncertified). |
| **22–27** | `App-AppSec-{Custom,COTS,SaaS}-*` (6 profiles) | **Internal / Conf. / Secret** | 95%–100% | Low | Self-contained `appsec` 6-combination conditional IG matrix covering all intra-node `depends_on` branches. |
| **28** | `App-AppSec-New-Design` | **Confidential** | **Design / Planned** | Medium | **Greenfield Custom Internal app (`To be built`)** demonstrating Design-Phase `to_do` checklists, `c_planned` choices, and pre-Go-Live governance. |

### 10. Triple-Tier Enterprise Backup, Framework Answers Snapshots & Disaster Recovery
- **Tier 1 — Server Database Dump:** Downloads and restores raw database dumps via CISO Assistant Serdes API (`/api/serdes/dump-db/` and `/api/serdes/load-backup/`).
- **Tier 2 — Portable Workspace Snapshot:** Serializes entire workspace configurations (domains, perimeters, assets, compliance audits, controls, risks, findings) into portable JSON files with SHA-256 verification.
- **Tier 3 — Framework & Questionnaire Answers Snapshot (`manage_framework_snapshots.py`):** Captures framework schemas plus every compliance assessment's answers, observations, and results before library updates, supporting live/snapshot diffing (`diff`), `--dry-run` simulation, and cross-version semantic question/choice remapping (`restore`).

### 11. Multi-Source Framework Loading & Relational Schema Validation
- **Automated Pre-Operation Backup Safeguards:** Automatically captures a JSON workspace snapshot, DB dump, or framework answers snapshot before any framework load, force-reload, or unload (`--backup-before-load`).
- **Built-in Stored Library Catalog (375+ Frameworks) & Custom Local Ingestion:** Loads from `/api/stored-libraries/` or local YAML/Excel files with `!include` support and safe unloading.
- **Deep Relational Integrity Testing (`tests/test_yaml_integrity.py`):** Validates global URN uniqueness, hierarchy consistency, risk scenario/threat/vulnerability/control foreign keys, choice scoring consistency, splash-screen standards, respondent field visibility, and 4×4 matrix integrity across `appsec.yml`, `newDPP.yml`, `vendor-due-diligence.yaml`, and `vendor-entity-assessment.yaml`.

### 12. Operational Safety & Dynamic Centralized Logging
- **Protected Administrator Accounts:** `UserDict` safeguards prevent accidental deletion of primary administrative accounts (`admin@ciso.local`).
- **Safe Reverse-Dependency Teardown Ordering:**
  $$\text{TPRM Assessments} \longrightarrow \text{Findings} \longrightarrow \text{Risks} \longrightarrow \text{Tasks & Controls} \longrightarrow \text{Vulnerabilities} \longrightarrow \text{Compliance} \longrightarrow \text{Assets} \longrightarrow \text{Perimeters}$$
- **Centralized Logging (`classes/utils.py`):** Configurable via `LOG_LEVEL`, `--log-level`, or `utils.set_log_level()` (documented in [LOGGING_GUIDE.md](LOGGING_GUIDE.md)).

---

## Quality Assurance & Verification

- **347 Automated Tests across 17 Dedicated Test Suites** (`python3 -m unittest discover tests`):
  1. `test_answers_import.py`: YAML answer parsing, type coercion, and assessment updates.
  2. `test_application_scenarios.py`: End-to-end scenario simulations and mathematical scoring.
  3. `test_backup.py`: Database dumps, workspace snapshots, framework answers snapshots, SHA-256 hashing, diffing, and restore.
  4. `test_design_phase_controls.py`: Design-phase control extraction, `to_do` provisioning, `deprecated` classification, and declined-control risk raising.
  5. `test_examples_manager.py`: Application lifecycle, strict Actor resolution, linking, deletion ordering, and status detection.
  6. `test_findings.py`: Audit finding provisioning, severity calculation, vulnerability linkage, and pre-production planned-gap suppression.
  7. `test_framework_loader.py`: Catalog searching, local YAML/Excel uploads, pre-load backups, unloading, and REST API dispatch.
  8. `test_implementation_groups.py`: Conditional IG triggers, multi-step delegation, delegate extraction, and 6-combination matrix verification.
  9. `test_main_status.py`: ASCII deployment status table rendering, lifecycle evaluation, and CLI dispatch.
  10. `test_recyf_domain_manager.py`: NIS2 - ReCyF domain, 10 perimeters, and primary/supporting asset provisioning.
  11. `test_risk_calculations.py`: Inverse likelihood and classification/GDPR impact mathematics.
  12. `test_tasks.py`: Recurrent task template specifications and scheduling.
  13. `test_user_protection.py`: Admin account protection and deletion refusal safeguards.
  14. `test_utils.py`: Centralized logging, level modification, and log filtering.
  15. `test_vulnerability_provisioning.py`: Asset-scoped vulnerability and threat provisioning.
  16. `test_web_ui.py`: Flask routes, asynchronous task runner, SSE log streaming, and REST API dispatch.
  17. `test_yaml_integrity.py`: Framework schema validation, foreign keys, scoring rules, and splash screens.
- **Offline Simulation Mode:** `ApplicationRiskSimulator` evaluates risk scenarios and priority mappings locally without live API calls.

---

## Live Demonstration Guide (How to Show This to Leadership)

Follow this 7-step demonstration script for executive presentations:

### Step 1: Launch the Modern Web UI Console
```bash
python3 main.py --web --web-open
# or standalone:
python3 web_app.py
```
* **What to highlight:** Open `http://127.0.0.1:5000` to show live status cards, the 28-profile inventory, design-phase actions, implementation group controls, and the real-time SSE execution drawer.

### Step 2: Show Deployment Status & Health in Terminal
```bash
python3 main.py --status
```
* **What to highlight:** Clean ASCII dashboard displaying reference applications across frameworks, lifecycle states, assigned users, findings, risk scenarios, and linked controls.

### Step 3: Interactive Audit & Multi-Step IG Delegation
```bash
python3 main.py --create-audit App-Demo-Executive --user executive@company.com --framework appsec
python3 main.py --assign-groups App-Demo-Executive --groups infra --user infra.lead@company.com
```
* **What to highlight:** Creates the perimeter, asset, and initial `info`-scoped audit with strict Actor verification, then dispatches a specialist track to another team.

### Step 4: Design-Phase Security by Design Checklist
```bash
python3 main.py --design-controls App-AppSec-New-Design --eta 2027-06-30
python3 main.py --evaluate-design App-AppSec-New-Design
```
* **What to highlight:** Provisions pre-Go-Live `to_do` controls without generating noisy audit findings for planned items, and demonstrates how marking any control `deprecated` immediately raises a tracked Risk Scenario.

### Step 5: Trigger Automated Risk, Controls & Findings Calculation
```bash
python3 main.py --generate-risks App-Demo-Executive
```
* **What to highlight:** Evaluates likelihood and multi-dimensional GDPR/classification impact, creates risk scenarios with linked threats/vulnerabilities, provisions applied controls, and calculates P1–P4 priorities.

### Step 6: Showcase Disaster Recovery & Framework Answers Snapshots
```bash
python3 main.py --backup snapshot
python3 main.py --backup framework --framework appsec --notes "Executive demo snapshot"
python3 main.py --list-backups
```
* **What to highlight:** Immutable SHA-256 verified workspace and framework answers snapshots ready for safe framework version upgrades.

### Step 7: Run Automated Verification Suite
```bash
python3 -m unittest discover tests
```

---

## Command-Line & Menu Quick Reference

### Interactive Console Menu
Run `python3 main.py` to launch the interactive menu (options `0`–`16`):
```
================================================================================
           CISO ASSISTANT - EXAMPLE APPLICATIONS MANAGER
 Target Instance: https://ciso-assistant.siege.red
 Target Folder:   Example Applications
================================================================================
 1) List / Check Status of Examples in CISO Assistant
 2) Create ALL Examples in CISO Assistant (Simulate Answers via API)
 3) Create a Specific Example Application (Simulate Answers via API)
 4) Create Application & Assign Audit to User (Interactive Demo - Unanswered)
 5) Generate Controls & Risk Scenarios for an Application
 6) Remove ALL Examples from CISO Assistant
 7) Remove a Specific Application
 8) Run Offline Simulation (Local Preview without API)
 9) Backup & Restore Management (Dumps, Snapshots, Restores, Listing)
 10) Create a New Domain (Organizational Folder)
 11) Launch Web UI & REST API Dashboard (http://127.0.0.1:5000)
 12) Provision / Check NIS2 - ReCyF Dedicated Domain & Assets
 13) Select Implementation Groups for an Audit (Add / Modify Groups)
 14) Assign Triggered Implementation Groups (Multi-Step Audit Workflow)
 15) Manage Frameworks (Load New Frameworks & Backup Existing Data)
 16) Design-Phase Controls (Provision 'to_do' Checklist / Evaluate 'deprecated')
 0) Exit
================================================================================
```

### Direct CLI Flags
| Command Flag | Description |
| :--- | :--- |
| `python3 main.py --web [--web-host H] [--web-port P] [--web-open]` | Launch the CISO Assistant Web UI and REST API dashboard (default `127.0.0.1:5000`). |
| `python3 main.py --status [--wait SEC]` | Check real-time deployment status across all applications. |
| `python3 main.py --create <all\|AppName> [--domain D] [--framework F]` | Provision all or a single example profile with simulated answers and risks. |
| `python3 main.py --create-audit <Name> --user <Email> [--framework F] [--groups G]` | Create an unanswered audit demo assigned to a user with optional initial IGs. |
| `python3 main.py --select-groups <App> --groups <G1,G2>` | Replace/select implementation groups on an existing compliance assessment. |
| `python3 main.py --add-groups <App> --groups <G1,G2>` | Add further implementation groups to an existing compliance assessment. |
| `python3 main.py --assign-groups <App> --groups <G> --user <Email>` | Assign triggered implementation groups to a designated specialist and start assignment. |
| `python3 main.py --design-controls <App> [--groups G] [--eta YYYY-MM-DD] [--user E]` | Provision applicable design-phase security controls in `to_do` status. |
| `python3 main.py --evaluate-design <App> [--framework F]` | Evaluate design-phase control decisions (`deprecated` controls raise Risk Scenarios). |
| `python3 main.py --generate-risks <Name> [--answers FILE\|PROFILE]` | Evaluate risk scenarios, applied controls, findings, and link controls. |
| `python3 main.py --link-controls [all\|AppName]` | Re-sync control priorities, threats, vulnerabilities, and linkages to risk scenarios. |
| `python3 main.py --create-domain <Name> [--description D] [--parent-domain P]` | Create a new organizational domain/folder (`--list-domains` lists existing ones). |
| `python3 main.py --backup [snapshot\|dump\|framework] [--notes TEXT]` | Create a portable JSON workspace snapshot, server DB dump, or framework answers snapshot. |
| `python3 main.py --diff-snapshots <SnapA> [SnapB\|live]` | Diff two framework snapshots or compare a snapshot against live CISO Assistant state. |
| `python3 main.py --restore <BackupPath> [--dry-run]` | Restore state or answers from a dump, workspace snapshot, or framework snapshot. |
| `python3 main.py --list-backups` | List all discovered backup files, framework snapshots, and SHA-256 checksums. |
| `python3 main.py --list-stored-libraries [--query Q]` | List pre-packaged library frameworks available in CISO Assistant (375+). |
| `python3 main.py --load-framework <Name\|File> [--backup-before-load TYPE] [--force-reload]` | Load or update a framework from stored catalog or local YAML/XLSX with pre-operation backup. |
| `python3 main.py --unload-framework <Name\|URN>` | Safely unload an active framework from CISO Assistant. |
| `python3 main.py --remove <all\|AppName> [-y]` | Cleanly tear down example resources in reverse dependency order. |
| `python3 main.py --offline` | Run offline risk simulator for local pre-flight calculation checks. |
| `python3 main.py --pipeline` | Run the full legacy orchestration pipeline (including pre-production design control sync). |
| `python3 main.py --log-level <LEVEL>` | Set logging verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`). |

---

## Architectural File Map

```
ciso-assistant/
├── main.py                             # Main interactive CLI (Options 0-16) & orchestration entrypoint
├── web_app.py                          # Standalone Web UI application launcher
├── manage_examples.py                  # Quick alias runner for main.py
├── manage_framework_snapshots.py       # Dedicated CLI for framework versioning & answers snapshots
├── import_entity_assessment_model.py   # YAML department & TPRM entity model importer
├── README.md                           # Quick start and documentation index
├── FEATURES_OVERVIEW.md                # Executive feature guide & leadership presentation document
├── LOGGING_GUIDE.md                    # Centralized logging architecture and level reference
├── web/                                # Modern Web UI Console & 37-Endpoint REST API
│   ├── app.py                          # Flask application factory, endpoints, SSE & task queue manager
│   └── templates/
│       └── index.html                  # Self-contained Web UI dashboard with live SSE execution drawer
├── classes/                            # Modular domain and API abstractions
│   ├── utils.py                        # REST client, pagination, file transfer, retry engine, logging
│   ├── examples_manager.py             # Lifecycle, design-phase checklists, linking & simulation manager
│   ├── audits/                         # Audit, compliance, findings & implementation group models
│   │   ├── compliance.py               # Compliance assessments, GDPR/2D impact, design-phase & findings logic
│   │   ├── implementation_groups.py    # Conditional IG triggers, delegation, design-control extraction
│   │   ├── finding.py                  # Audit findings & assessment container models
│   │   ├── entity_assessment.py        # TPRM external entity assessments & strict actor assignment
│   │   ├── requirement_assessment.py   # Question-level answer parsing & scoring
│   │   └── requirement_assignment.py   # Owner requirement assignment logic
│   ├── controls/                       # Security controls domain models
│   │   ├── applied.py                  # Applied controls (active/planned/deprecated) & P1-P4 priority engine
│   │   └── reference.py                # Reference control definitions
│   ├── core/                           # Core GRC framework, risk, user, and task models
│   │   ├── risk.py                     # Risk assessments, 4x4 matrix, scenarios, threats & vulnerabilities
│   │   ├── framework.py                # Framework library models & YAML loader
│   │   ├── user.py                     # User management, actor provisioning & admin deletion protection
│   │   └── task.py                     # Task nodes and recurrent task template management
│   ├── organization/                   # Organizational hierarchy models
│   │   ├── asset.py                    # Primary/supporting assets & CIA security objectives
│   │   ├── perimeter.py                # Security perimeters
│   │   ├── entity.py                   # TPRM external entities & representatives
│   │   └── domain.py                   # Business domains & criticality mapping
│   └── integrations/                   # Integration, backup, framework & domain adapters
│       ├── backup.py                   # Triple-tier backup (DB dumps, workspace & framework snapshots)
│       ├── framework_loader.py         # Multi-source framework loader & stored library catalog manager
│       ├── recyf_domain_manager.py     # NIS2 - ReCyF dedicated domain & 10-asset provisioning manager
│       ├── answers_import.py           # YAML answer parsing & normalization logic
│       └── entity_model_import.py      # Department & supplier model importer
├── docs/                               # Technical guides, policy matrices & specifications
│   ├── design_phase_controls_guide.md  # Design-Phase ('to_do' / 'deprecated') & SbD workflow guide
│   ├── appsec_policy_applicability_matrix.md
│   ├── appsec_manual_conditional_ig_graph.md
│   ├── appsec_questions_cases.md       # Complete 115-question AppSec catalog (symlinked at root)
│   ├── appsec_framework_improvement_plan.md
│   ├── data_classification_policy_guide.md
│   ├── risk_assessment_and_scenarios_logic.md
│   ├── control_priority_logic.md
│   ├── framework_snapshots_guide.md
│   └── API_schema.yaml                 # CISO Assistant OpenAPI specification
├── test_data/                          # 28 Reference Application & Vendor YAML Profiles
├── tests/                              # 347 Unit & Integration Tests across 17 Test Suites
│   ├── test_answers_import.py
│   ├── test_application_scenarios.py
│   ├── test_backup.py
│   ├── test_design_phase_controls.py
│   ├── test_examples_manager.py
│   ├── test_findings.py
│   ├── test_framework_loader.py
│   ├── test_implementation_groups.py
│   ├── test_main_status.py
│   ├── test_recyf_domain_manager.py
│   ├── test_risk_calculations.py
│   ├── test_tasks.py
│   ├── test_user_protection.py
│   ├── test_utils.py
│   ├── test_vulnerability_provisioning.py
│   ├── test_web_ui.py
│   └── test_yaml_integrity.py
└── YML/                                # GRC Frameworks, Matrices & Domain Models
    ├── appsec.yml                      # Self-contained AppSec Framework (v65: 48 assessable reqs, 115 Qs, 45 scenarios)
    ├── vendor-entity-assessment.yaml   # Simplified Entity-level TPRM Framework (v2: 19 reqs, 6 scenarios)
    ├── vendor-entity-assessment.md     # Entity vs. Solution TPRM specification
    ├── vendor-due-diligence.yaml       # Comprehensive Vendor Due Diligence Framework (v5: 80 reqs, 10 scenarios)
    ├── vendor-due-diligence.md         # VDD framework specification
    ├── newDPP.yml                      # Multi-level DPP Framework (v3: 9 assessable reqs, 7 scenarios)
    ├── recyf.yml                       # ANSSI ReCyF v2.5 Framework (v4: 152 assessable reqs)
    ├── nis2_recyf_assets_model.yml     # NIS2 - ReCyF 10-perimeter & asset model
    ├── nist-cst-2.0.yaml               # NIST Cybersecurity Framework 2.0 (106 assessable reqs)
    ├── nist-maturity.yml               # NIST CSF v2.1 maturity model
    ├── risk.yml                        # ISO 27005 5x5 risk matrix
    └── sample_entity_assessment_model.yml # Sample department & TPRM entity model
```

---
*Prepared for leadership presentation and engineering onboarding. Reflects platform capabilities as of December 2026.*
