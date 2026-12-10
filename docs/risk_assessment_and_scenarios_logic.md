# Risk Assessment and Scenarios Logic Documentation

This document provides a technical reference for the multi-framework Risk Assessment and Risk Scenario modeling engine implemented across [`classes/core/risk.py`](../classes/core/risk.py), [`classes/audits/compliance.py`](../classes/audits/compliance.py), [`classes/controls/applied.py`](../classes/controls/applied.py), and [`classes/examples_manager.py`](../classes/examples_manager.py).

---

## 1. Overview and Core Philosophy

In this platform, risk assessments and risk scenarios are **dynamically derived from compliance audit results and design-phase control decisions** across all supported YAML frameworks (`YML/appsec.yml`, `YML/newDPP.yml`, `YML/vendor-due-diligence.yaml`, and `YML/vendor-entity-assessment.yaml`):

- A **Compliance Assessment** captures questionnaire responses against scoped framework requirements.
- The **Risk Engine** translates compliance scores ($0$–$100\%$) into **Likelihood** ($1$–$4$) and evaluates single- or multi-dimensional Data Classification + GDPR answers into **Impact** ($1$–$4$).
- For greenfield **Design-Phase (`To be built`)** applications, any control explicitly marked **`deprecated`** (*"will not be done"*) overrides missing answers and raises its linked Risk Scenario at maximum likelihood ($4$).
- Scenarios bind directly to **Perimeter Assets**, **Asset Owners**, **Threats**, **Asset-Scoped Vulnerabilities**, and **Applied Controls** (`existing` vs. `planned`, excluding `deprecated`).
- Scenario risk levels dynamically drive **Applied Control Priorities** (`P1` Urgent to `P4` Low).

```mermaid
flowchart TD
    CA["Compliance Assessment<br/>(Questionnaire Answers + Selected IGs)"] --> RA["Parent Risk Assessment<br/>(Perimeter + 4x4 Risk Matrix)"]
    SBD["Design-Phase Declined Controls<br/>(status == 'deprecated')"] --> RA
    RA --> LH["Likelihood Calculation<br/>Score 0-100% -> 1-4<br/>(Declined control -> 4)"]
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

---

## 3. Supported Frameworks & Scenario Counts

| Framework File | `ref_id` | Version | Assessable Nodes | Risk Scenarios | Impact Driver(s) |
| :--- | :--- | :---: | :---: | :---: | :--- |
| [`YML/appsec.yml`](../YML/appsec.yml) | `appsec` | v65 | 48 | **45** | Multi-dimensional `data_classification` (`q1`–`q4`: 2D business matrix + GDPR volume scaling) |
| [`YML/vendor-due-diligence.yaml`](../YML/vendor-due-diligence.yaml) | `vendor-due-diligence` | v5 | 80 | **10** | `PROF.01` (Data Confidentiality Tier) & `PROF.02` (Service Availability Tier) |
| [`YML/vendor-entity-assessment.yaml`](../YML/vendor-entity-assessment.yaml) | `vendor-entity-assessment` | v2 | 19 | **6** | `PROF.02` (Aggregate Entity Confidentiality) & `PROF.03` (Strategic Dependency / Availability) |
| [`YML/newDPP.yml`](../YML/newDPP.yml) | `mls` | v3 | 9 | **7** | `data_classification` (Public / Internal / Confidential / Secret) |

---

## 4. End-to-End Evaluation Workflow

### Step 1: Pre-Qualification & Design-Phase Sync
- In the full pipeline (`--pipeline` / `POST /api/pipeline`), `ComplianceAssessmentDict.provision_design_phase_controls_for_pre_production(...)` first ensures `To be built` assessments have their applicable `to_do` controls provisioned.
- Assessments with neither answered requirements nor `deprecated` controls are skipped to prevent empty placeholder risk assessments.

### Step 2: Scenario Applicability & Stale Pruning
For each scenario defined in `objects.risk_scenarios` of the resolved framework YAML:
1. Resolves the `likelihood` and `impact` `RequirementAssessment` objects.
2. Classifies linked applied controls via `applied_control_dict.get_control_ids_by_status_for_requirement_assessments(...)` into `existing`, `planned`, and `deprecated`.
3. Checks `is_design_declined = bool(deprecated) and not existing and not planned`.
4. If the requirement is unanswered (or `unassessed`) **and** `not is_design_declined`, any previously created scenario is deleted via `risk_scenario_dict.delete_risk_scenario(name, risk_assessment_id)` and skipped.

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

- **Declined Control Override**: When `is_design_declined` is `True` and the likelihood requirement is unanswered, `likelihood = 0` (`scaled_likelihood = 4`).

#### Impact Calculation (Single-Choice & Multi-Dimensional GDPR Derivation)
- **Single-Choice Frameworks (`newDPP.yml`, `vendor-due-diligence.yaml`, `vendor-entity-assessment.yaml`)**: Maps the selected choice URN through `criticality_mapping` (`0..3`) and adds `1` to yield `scaled_impact` (`1..4`).
- **Multi-Dimensional AppSec (`YML/appsec.yml`)**: `derive_confidentiality_impact(answers, impact_mapping, quantity_multiplier_map)` evaluates:
  1. `data_classification:q1` (Data category $D \in \{0..3\}$) $\times$ `data_classification:q2` (Adverse disclosure impact $I \in \{0..3\}$) through the 2D business classification matrix.
  2. `data_classification:q3` (GDPR personal data category $G \in \{0..3\}$) scaled by `data_classification:q4` (volume multiplier $M \in \{1.0, 1.5\}$ for $>100{,}000$ data subjects).
  3. Final level: $\max(\text{Business Score}, \text{GDPR Score}) + 1 \in \{1..4\}$.
- **Fallback**: When `is_design_declined` is `True` and `data_classification` has not yet been answered, impact defaults to `2` (Significant).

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
