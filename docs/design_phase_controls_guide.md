# Design-Phase Controls & Security by Design Workflow Guide

> **Scope**: Splitting **New / Greenfield Applications (`To be built`)** from **Existing Production Applications (`Existing app`)** in `YML/appsec.yml` (v65) and the CISO Assistant orchestration engine.  
> **Key Modules**: [`classes/audits/implementation_groups.py`](../classes/audits/implementation_groups.py), [`classes/controls/applied.py`](../classes/controls/applied.py), [`classes/audits/compliance.py`](../classes/audits/compliance.py), [`classes/examples_manager.py`](../classes/examples_manager.py), [`main.py`](../main.py), [`web/app.py`](../web/app.py)  
> **Reference Profile**: [`test_data/app_appsec_new_design.yml`](../test_data/app_appsec_new_design.yml) (`App-AppSec-New-Design`)

---

## 1. Overview & Motivation

Applying a production compliance audit directly to a greenfield application that has not been built yet creates two operational problems:
1. **False-Positive Audit Findings**: Controls that are designed and scheduled in the engineering backlog before Go-Live get flagged as non-compliance findings even though the system is not live yet.
2. **Untracked Design Rejections**: When a project team explicitly decides *not* to implement a required security control before launch, that decision needs to be captured as a formal, quantified **Risk Scenario** for risk acceptance rather than getting lost in a backlog.

The platform resolves both issues by introducing a **lifecycle-aware workflow** driven by `application_description:q3` and 3-state applied control tracking (`active`, `planned`, `deprecated`).

```mermaid
flowchart TD
    START["New AppSec Assessment Initiated"] --> Q3{"<b>application_description:q3</b><br/>Lifecycle Stage?"}
    Q3 -->|"c2: Existing app"| PROD["Standard Production Audit Workflow<br/>(Gaps &lt; 100% -> Applied Controls + Audit Findings + Risk Scenarios)"]
    Q3 -->|"c1: To be built"| SBD["Design-Phase / Pre-Go-Live Workflow"]

    SBD --> PROV["<b>1. Provision Control Checklist</b><br/>--design-controls / Option 16 / POST /api/design-controls<br/>Provisions all applicable controls in <b>to_do</b> status (+ optional Go-Live ETA)"]
    SBD --> QPLAN["<b>2. Answer Questionnaire</b><br/>77 'Designed / Planned for Go-Live' (c_planned) choices available"]

    QPLAN -->|"c_planned only"| NOFIND["No false-positive Audit Finding<br/>(Tracked as <b>to_do</b> Applied Control)"]
    QPLAN -->|"Explicit 'No' / 0% rejection"| FIND["Audit Finding Raised<br/>(True design blocker)"]

    PROV --> DECISION{"<b>3. Engineering Decision on Each Control</b>"}
    DECISION -->|"Accepted:<br/>to_do / in_progress / on_hold / active"| OK["Tracked on Roadmap<br/>(Stale rejection scenarios pruned)"]
    DECISION -->|"Declined ('will not be done'):<br/><b>deprecated</b>"| EVAL["<b>4. Evaluate Design Decisions</b><br/>--evaluate-design / Option 16 / POST /api/evaluate-design<br/>Excluded from planned mitigations -> Raises Risk Scenario<br/>at <b>Likelihood = 4 (Very Likely)</b> + Data Classification Impact"]
```

---

## 2. Lifecycle Detection (`application_description:q3`)

The first question in `YML/appsec.yml` under `application_description` is **`application_description:q3`**:
- **Question**: *"What is the current lifecycle stage of the application?"*
- **Choices**:
  - `c1`: `To be built` — Activates pre-production / design-phase behavior (`ComplianceAssessmentDict._is_pre_production_lifecycle(...) == True`).
  - `c2`: `Existing app` — Standard production audit behavior (`False`).

When `application_description:q3` is unanswered or absent, the engine safely defaults to production behavior (`False`).

---

## 3. Planned-for-Go-Live Choices (`c_planned`) & Finding Suppression

Across `YML/appsec.yml`, **77 technical and SaaS questions** provide an intermediate `c_planned` choice (such as *"Designed / Planned for Go-Live (documented in architecture/backlog, pending deployment)"*, *"Pre-production – Process/SLA defined and scheduled for Go-Live"*, or *"In Negotiation"* for SaaS contracts), awarding half of the full compliance points.

During `ComplianceAssessmentDict.create_findings_assessments(...)`:
- If `_is_pre_production_lifecycle(app_ras)` is `True`, each partial-compliance gap is checked by `_is_planned_only_gap(ra, score, result)`:
  - **Suppressed (No Audit Finding)**: All non-compliant answers on the requirement are `c_planned` / planned-for-Go-Live choices and the requirement is not `non_compliant` / `0%`. The control remains tracked as a `to_do` Applied Control.
  - **Finding Raised**: Any explicit `"No"` (`:c2`), `0%` score, or `non_compliant` result still generates a formal Audit Finding so real design blockers are never hidden.

---

## 4. Three-State Applied Control Classification

`classes/controls/applied.py` defines `DECLINED_CONTROL_STATUSES = {"deprecated"}` and helper methods on `AppliedControl`:

| Bucket | CISO Assistant `status` | Helper Method | Behavior in Risk Scenarios |
| :--- | :--- | :--- | :--- |
| **`existing`** | `active` | `is_active()` | Linked under `existing_applied_controls` (implemented mitigation). |
| **`planned`** | `to_do`, `in_progress`, `on_hold` | `is_planned()` | Linked under `applied_controls` (planned Go-Live / remediation control). |
| **`deprecated`** | `deprecated` (*"will not be done"*) | `is_declined()` | **Excluded** from both `existing_applied_controls` and `applied_controls`; triggers maximum-likelihood Risk Scenario raising. |

---

## 5. Step-by-Step Usage (CLI, Menu, Web UI, Python API)

### Step A: Extract & Provision Applicable `to_do` Controls
Extracts every deduplicated reference control mapped to the application's active Implementation Groups (auto-detected from profiling answers in `hosting:q1`/`q2`, `saas_contract_compliance:q2`, and selected IGs — or overridden with `--groups`) and creates missing `AppliedControl` objects in `to_do` status while preserving any existing statuses (`in_progress`, `active`, `deprecated`):

```bash
# Auto-detect tracks from profiling answers and set Go-Live ETA
python3 main.py --design-controls App-AppSec-New-Design --eta 2027-06-30

# Or specify implementation groups explicitly with a custom owner
python3 main.py --design-controls App-Greenfield-Portal \
  --groups baseline,custom_app,infra,internet_facing \
  --user tech.lead@example.com \
  --eta 2027-09-01
```

*Note: Running the full orchestration pipeline (`--pipeline` or `POST /api/pipeline`) automatically calls `ComplianceAssessmentDict.provision_design_phase_controls_for_pre_production(...)` for all `To be built` assessments.*

### Step B: Evaluate Control Decisions (`deprecated` → Risk Scenarios)
After architects/engineers review the `to_do` checklist in CISO Assistant and mark any rejected controls as `deprecated`, run the evaluation pass:

```bash
python3 main.py --evaluate-design App-AppSec-New-Design
```

What `--evaluate-design` does:
1. Inspects every applied control linked to the application (by `RequirementAssessment` link or `reference_control` match).
2. Derives the application's **Impact Level (1–4)** from its `data_classification` answers (falling back to `2` if unanswered).
3. For each framework risk scenario whose requirement has **only `deprecated` controls** (no `active` or `planned` controls):
   - Provisions linked threats and asset-scoped vulnerabilities.
   - Creates or updates the Risk Scenario with **`current_proba = 4` (Very Likely)**, `current_impact = scaled_impact`, `existing_applied_controls = []`, and `applied_controls = []`.
4. For any requirement whose controls were accepted (not `deprecated`) and not answered as non-compliant:
   - Automatically prunes any stale design-rejection Risk Scenario.

### Interactive Menu & Web UI REST API
- **Interactive Menu**: Run `python3 main.py` → Option **`16) Design-Phase Controls (Provision 'to_do' Checklist / Evaluate 'deprecated')`**.
- **Web UI REST API**:
  - `POST /api/design-controls` — JSON payload: `{"app_name": "...", "framework": "appsec", "implementation_groups": [...], "eta": "YYYY-MM-DD", "owner_email": "..."}`
  - `POST /api/evaluate-design` — JSON payload: `{"app_name": "...", "framework": "appsec"}`

### Python API Example
```python
from classes.audits.implementation_groups import extract_design_controls_for_groups
from classes.examples_manager import ExamplesManager

# Offline preview of applicable controls from profiling answers
preview = extract_design_controls_for_groups(
    "appsec",
    answers={
        "application_description": {"q3": "To be built"},
        "hosting": {"q1": "Custom software", "q2": "Internet-facing"},
    },
    yaml_path="YML/appsec.yml",
)
print(f"Applicable IGs: {preview['implementation_groups']} ({preview['total_controls']} controls)")

# Live provisioning & evaluation via ExamplesManager
manager = ExamplesManager()
prov = manager.provision_design_phase_controls("App-AppSec-New-Design", eta="2027-06-30")
eval_res = manager.evaluate_design_phase_controls("App-AppSec-New-Design")
print(f"Declined controls: {eval_res['declined_count']}, Risk scenarios raised: {eval_res['risk_scenarios_created']}")
```
