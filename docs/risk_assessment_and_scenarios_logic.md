# Risk Assessment and Scenarios Logic Documentation

This document provides a technical reference for the multi-framework Risk Assessment and Risk Scenario modeling engine implemented across [`classes/core/risk.py`](../classes/core/risk.py), [`classes/audits/compliance.py`](../classes/audits/compliance.py), [`classes/controls/applied.py`](../classes/controls/applied.py), and [`classes/examples_manager.py`](../classes/examples_manager.py).

---

## 1. Overview and Core Philosophy

In this platform, risk assessments and risk scenarios are **dynamically derived from compliance audit results and design-phase control decisions** across all supported YAML frameworks (`YML/appsec.yml`, `YML/newDPP.yml`, and `YML/vendor-due-diligence.yaml`):

- A **Compliance Assessment** captures questionnaire responses against scoped framework requirements.
- The **Risk Engine** translates compliance scores ($0$–$100\%$) into **Likelihood** ($1$–$4$) and evaluates single- or multi-dimensional Data Classification + GDPR answers into **Impact** ($1$–$4$).
- For greenfield **Design-Phase (`To be built`)** applications, any control explicitly marked **`deprecated`** (*"will not be done"*) overrides missing answers and raises its linked Risk Scenario at maximum likelihood ($4$, full decline) or proportional likelihood ($3$ if $\ge 50\%$ declined, $2$ if $< 50\%$ declined, partial decline).
- Scenarios bind directly to **Perimeter Assets**, **Asset Owners**, **Threats**, **Asset-Scoped Vulnerabilities**, and **Applied Controls** (`existing` vs. `planned`, excluding `deprecated`).
- Scenario risk levels dynamically drive **Applied Control Priorities** (`P1` Urgent to `P4` Low).

```mermaid
flowchart TD
    CA["Compliance Assessment<br/>(Questionnaire Answers + Selected IGs)"] --> RA["Parent Risk Assessment<br/>(Perimeter + 4x4 Risk Matrix)"]
    SBD["Design-Phase Declined Controls<br/>(status == 'deprecated')"] --> RA
    RA --> LH["Likelihood Calculation<br/>Score 0-100% -> 1-4<br/>(Full decline -> 4 | Partial -> 3/2)"]
    RA --> IMP["Impact Calculation<br/>2D Data Classification Matrix<br/>+ GDPR Volume Scaling (1-4)"]
    LH & IMP --> SC["Risk Scenarios<br/>- Assets & Owners<br/>- Threats & Asset-Scoped Vulnerabilities<br/>- Existing (active) vs Planned (to_do/in_progress/on_hold)"]
    SC --> PRIO["Applied Control Priority<br/>Level 4->P1, 3->P2, 2->P3, 1->P4"]
    CA --> FIND["Audit Findings Assessment<br/>(Suppresses planned-only gaps on 'To be built' apps)"]
```

---

## 2. Architecture & Data Structures (`classes/core/risk.py`)

| Class | Responsibilities |
| :--- | :--- |
| `RiskAssessment` / `RiskAssessmentDict` | Wraps `/api/risk-assessments/`; idempotently creates or retrieves risk assessments tied to a perimeter and resolved risk matrix. |
| `RiskScenario` / `RiskScenarioDict` | Wraps `/api/risk-scenarios/`; converts 1-based likelihood/impact inputs to 0-based API indices, performs idempotent `POST`/`PATCH` updates, attaches assets/owners/controls/threats/vulnerabilities, and prunes obsolete scenarios (`delete_risk_scenario`). |
| `RiskMatrix` / `RiskMatrixDict` | Wraps $4 \times 4$ (or custom) risk matrices and resolves matrix IDs by framework library ID. |
| `Vulnerability` / `VulnerabilityDict` | Manages `/api/vulnerabilities/` and provisions asset-scoped vulnerabilities from framework YAML definitions. |
| `Threat` / `ThreatDict` | Manages `/api/threats/` and idempotently provisions library threats before linking to scenarios and findings. |
| `RiskAcceptance` / `RiskAcceptanceDict` ([`classes/core/risk_acceptance.py`](../classes/core/risk_acceptance.py)) | Manages `/api/risk-acceptances/` and native approval workflow transitions (`submit`, `accept`, `reject`, `revoke`, `draft`), expiry validation, and Go-Live gate clearance for open Risk Scenarios. |

---

## 3. Supported Frameworks & Scenario Counts

| Framework File | `ref_id` | Version | Assessable Nodes | Risk Scenarios | Impact Driver(s) |
| :--- | :--- | :---: | :---: | :---: | :--- |
| [`YML/appsec.yml`](../YML/appsec.yml) | `appsec` | v72 | 51 | **46** | Multi-dimensional `data_classification` (`q1`–`q4`: 2D business matrix + GDPR volume) & `availability_classification` (`q1`: 4 RTO/MTD tiers for DDoS, Backup/DR, OS patching, SaaS continuity) |
| [`YML/vendor-due-diligence.yaml`](../YML/vendor-due-diligence.yaml) | `vendor-due-diligence` | v5 | 80 | **10** | `PROF.01` (Data Confidentiality Tier) & `PROF.02` (Service Availability Tier) |
| [`YML/newDPP.yml`](../YML/newDPP.yml) | `mls` | v3 | 9 | **7** | `data_classification` (Public / Internal / Confidential / Secret) |

---

## 4. End-to-End Evaluation Workflow

### Step 1: Pre-Qualification & Design-Phase Sync
- In the full pipeline (`--pipeline` / `POST /api/pipeline`), `ComplianceAssessmentDict.provision_design_phase_controls_for_pre_production(..., evaluate_decisions=True, asset_dict=...)` ensures `To be built` assessments have their applicable `to_do` controls provisioned, evaluates any `deprecated` control decisions into Risk Scenarios, and materializes Asset `lifecycle_stage` (`planned` / `implementing` / `active`).
- Assessments with neither answered requirements nor `deprecated` controls are skipped to prevent empty placeholder risk assessments.

### Step 2: Scenario Applicability & Stale Pruning
For each scenario defined in `objects.risk_scenarios` of the resolved framework YAML:
1. Resolves the `likelihood` and `impact` `RequirementAssessment` objects.
2. Classifies linked applied controls via `applied_control_dict.get_control_ids_by_status_for_requirement_assessments(...)` into `existing`, `planned`, and `deprecated`.
3. Checks declined status:
   - In `evaluate_design_phase_controls(...)`, any declined (`deprecated`) control on the scenario's linked controls raises a Risk Scenario: **Full Decline** ($100\%$ of linked controls `deprecated` → `current_proba = 4`, empty `existing_applied_controls` and `applied_controls`) or **Partial Decline** ($< 100\%$ `deprecated` → `current_proba = 3` when $\ge 50\%$ declined, `2` when $< 50\%$ declined, preserving remaining non-declined `active`/`planned` controls as mitigations).
   - In standard compliance-driven risk calculation (`create_risk_scenarios`), checks `is_design_declined = bool(deprecated) and not existing and not planned`.
4. If the requirement is unanswered (or `unassessed`) **and** no controls are declined, any previously created stale scenario is deleted via `risk_scenario_dict.delete_risk_scenario(name, risk_assessment_id)` and skipped.

### Step 3: Likelihood & Impact Mathematics

#### Likelihood Calculation (Inverse Relationship)
Higher compliance maturity reduces risk likelihood:

$$\text{scaled\_likelihood} = \min\left(4, \max\left(1, 4 - \left\lfloor\frac{\text{score} - 1}{25}\right\rfloor\right)\right)$$

| Compliance Score (%) | Compliance State | Scaled Likelihood (1-based) | Level Name | API Value (0-based) |
| :---: | :--- | :---: | :--- | :---: |
| **76 – 100** | High Compliance / Implemented | **1** | Unlikely | `0` |
| **51 – 75** | Moderate / Planned (`c_planned`) | **2** | Rather unlikely | `1` |
| **26 – 50** | Partial Implementation | **3** | Likely | `2` |
| **0 – 25** | Non-Compliant / Declined (`deprecated`) | **4** | Very likely | `3` |

- **Declined Control Override**: When all linked controls are declined (`declined_ratio == 1.0`), `scaled_likelihood = 4` (Very likely) with no linked mitigations. In `evaluate_design_phase_controls(...)`, partial declines (`0 < declined_ratio < 1.0`) compute proportional likelihood (`3` Likely when `declined_ratio >= 0.5`, `2` Rather unlikely when `declined_ratio < 0.5`) while preserving non-declined `active`/`planned` controls as mitigations.

#### Impact Calculation (Confidentiality, GDPR & Availability Derivation)
- **Single-Choice Frameworks (`newDPP.yml`, `vendor-due-diligence.yaml`)**: Maps the selected choice URN through `criticality_mapping` (`0..3`) and adds `1` to yield `scaled_impact` (`1..4`).
- **Multi-Dimensional Confidentiality (`YML/appsec.yml` — `data_classification`)**: `derive_confidentiality_impact(answers, impact_mapping, quantity_multiplier_map)` evaluates:
  1. `data_classification:q1` (Data category $D \in \{0..3\}$) $\times$ `data_classification:q2` (Adverse disclosure impact $I \in \{0..3\}$) through the 2D business classification matrix.
  2. `data_classification:q3` (GDPR personal data category $G \in \{0..3\}$) scaled by `data_classification:q4` (volume multiplier $M \in \{1.0, 1.5\}$ for $>100{,}000$ data subjects).
  3. Final level: $\max(\text{Business Score}, \text{GDPR Score}) + 1 \in \{1..4\}$.
- **Availability & Business Criticality (`YML/appsec.yml` — `availability_classification`)**: `derive_availability_impact(answers, avail_mapping)` maps `availability_classification:q1` (`c1` Low > 72h $\rightarrow$ `0`, `c2` Medium 24–72h $\rightarrow$ `1`, `c3` High 4–24h $\rightarrow$ `2`, `c4` Critical < 4h / 24x7 $\rightarrow$ `3`) + `1` $\in \{1..4\}$ for the 4 availability-driven risk scenarios (`api_abuse_and_denial_of_service`, `prolonged_outage_data_loss`, `os_and_host_unpatched_vulnerability`, and `saas_service_disruption_and_data_loss`), and updates the Asset's `availability` security objective without overwriting `confidentiality`.
- **Graceful Fallback**: If `availability_classification` has not yet been answered on a legacy assessment, availability scenarios fall back to `data_classification` impact (or `2` Significant when declined in design phase with no classification answers).

#### Residual Risk Formulation
- **Residual Probability**: `1` (Unlikely — target state after implementing planned controls).
- **Residual Impact**: Maintained equal to `scaled_impact`.

### Step 4: Controls, Assets, Threats & Vulnerabilities Binding
- `existing_applied_controls`: `controls_by_status["existing"]` (`status == "active"`).
- `applied_controls`: `controls_by_status["planned"]` (`status in {"to_do", "in_progress", "on_hold"}`).
- `deprecated` controls are **never** linked as existing or planned mitigations.
- Perimeter **Assets**, **Asset Owners**, framework **Threats**, and **Asset-Scoped Vulnerabilities** are resolved and attached on `POST`/`PATCH`.
- `RiskScenarioDict.create_risk_scenario(...)` converts all 1-based probabilities and impacts to 0-based API indices (`value - 1`).

### Step 5: Downstream Applied Control Priority & Audit Findings
- **Control Priority**: `AppliedControlDict.update_priority_for_requirement_assessment(...)` maps scenario `current_level` (`4..1`) to control `priority` (`1..4`). See [Control Priority Logic](control_priority_logic.md).
- **Audit Findings (`create_findings_assessments`)**: Creates findings for gaps (`non_compliant`, `partially_compliant`, or score $<100\%$), while skipping planned-only (`c_planned`) gaps on pre-production (`To be built`) applications. See [Design-Phase Controls Guide](design_phase_controls_guide.md).

---

## 5. Formal Risk Acceptance Workflow (`/api/risk-acceptances/`)

When a Risk Scenario remains open (e.g., from a declined or exception-waived control in Security by Design, or from a residual production gap), the orchestrator supports CISO Assistant's native **Risk Acceptance** lifecycle (`created` → `submitted` → `accepted` / `rejected` / `revoked`):

- **CLI Commands (`main.py`)**:
  - `python3 main.py --list-risk-acceptances <APP_NAME|all>` — list Risk Acceptances and open Risk Scenarios.
  - `python3 main.py --create-risk-acceptance <APP_NAME> [--ra-name "..."] [--ra-scenarios open|<id_or_name,...>] [--ra-approver user@example.com] [--ra-expiry YYYY-MM-DD] [--ra-justification "..."] [--ra-submit] [--ra-accept]`
  - `python3 main.py --risk-acceptance-action <ACCEPTANCE_ID> --ra-action <submit|accept|reject|revoke|draft|delete>`
- **Web REST API (`web/app.py`) & SbD UI**:
  - `GET /api/risk-acceptances` & `GET /api/risk-acceptances/<app_name>` — inspect Risk Acceptances and scenario treatment status.
  - `POST /api/risk-acceptances` — create or update a Risk Acceptance (supports `scenario_ids: ["open"]` to target all open scenarios).
  - `POST /api/risk-acceptances/<acceptance_id>/<submit|accept|reject|revoke|draft>` — execute workflow transitions.
  - `DELETE /api/risk-acceptances/<acceptance_id>` — delete a Risk Acceptance.
- **Go-Live Gate Enforcement**:
  - Active (`state == "accepted"`, non-expired) Risk Acceptances satisfy the Go-Live treatment requirement for their linked Risk Scenarios.
  - Pending (`created` / `submitted`) or expired (`expiry_date < as_of_date`) Risk Acceptances explicitly block Go-Live until approved, renewed, or re-treated.
