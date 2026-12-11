# Design-Phase Controls & Security by Design Workflow Guide

> **Scope**: Splitting **New / Greenfield Applications (`To be built`)** from **Existing Production Applications (`Existing app`)** in `YML/appsec.yml` (v66) and the CISO Assistant orchestration engine.  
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
    START["New AppSec Assessment Initiated (IG: info)"] --> Q3{"<b>application_description:q3</b><br/>Lifecycle Stage?"}
    Q3 -->|"c2: Existing app<br/>(triggers existing_app)"| PROD["Existing Application Workflow<br/>hosting (q1-q2 + Q4-Q9 track delegation)<br/>+ baseline_splash + Operational Chapters 2-10"]
    Q3 -->|"c1: To be built<br/>(triggers new_app)"| SBD["New Application Profiling Only (design_hosting)<br/>q1 Delivery Model | q2 Exposure | q3 SaaS Cert<br/><b>NO operational questions &amp; NO 'who can answer' delegation</b>"]

    SBD --> PROV["<b>1. Provision Control Checklist</b><br/>--design-controls / Option 16 / POST /api/design-controls<br/>Provisions applicable controls in <b>to_do</b> status (+ optional Go-Live ETA)"]
    PROV --> DECISION{"<b>2. Engineering Decision on Each Control</b>"}
    DECISION -->|"Accepted:<br/>to_do / in_progress / on_hold / active"| OK["Tracked on Roadmap<br/>(Stale rejection scenarios pruned)"]
    DECISION -->|"Declined ('will not be done'):<br/><b>deprecated</b>"| EVAL["<b>3. Evaluate Design Decisions</b><br/>--evaluate-design / Option 16 / POST /api/evaluate-design<br/>Excluded from planned mitigations -> Raises Risk Scenario<br/>at <b>Likelihood = 4 (Very Likely)</b> + Data Classification Impact"]
    OK & EVAL --> GATE{"<b>4. Go-Live Gate</b><br/>--check-go-live / --promote-to-production<br/>All controls active? No overdue ETAs?<br/>Declined risks formally accepted?"}
    GATE -->|"Pass (or --force)"| PROMOTE["<b>Promote to Production</b><br/>Flips q3 -> Existing app<br/>Carries over design_hosting -> hosting<br/>Swaps IG new_app -> existing_app<br/>Preserves all AppliedControls &amp; RiskScenarios"]
```

---

## 2. Lifecycle Detection & Streamlined New-App Profiling (`application_description:q3` + `design_hosting`)

The first question in `YML/appsec.yml` under `application_description` is **`application_description:q3`**:
- **Question**: *"What is the current lifecycle stage of the application?"*
- **Choices**:
  - `c1`: `To be built` → **`select_implementation_groups: ["new_app"]`** (activates pre-production behavior `ComplianceAssessmentDict._is_pre_production_lifecycle(...) == True`).
    - Displays only **`design_hosting`** (`q1` planned delivery model, `q2` planned network exposure for self-hosted apps, `q3` planned SaaS vendor ISO 27001 / SOC 2 certification) and finishes cleanly on `thank_you_splash`.
    - **Skips `hosting` (`Q4–Q9` "who can answer" delegation), `baseline_splash`, and all operational "what is in place" chapters (Chapters 2–10)**, and suppresses operational tracks from `pending_dependencies` in the IG orchestrator.
  - `c2`: `Existing app` → **`select_implementation_groups: ["existing_app"]`** (standard production audit behavior).
    - Displays **`hosting`** (`q1`–`q2`, `q4`–`q9`, `q4_delegate`–`q9_delegate`) and **`baseline_splash`**, enabling full operational track evaluation and multi-respondent delegation.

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

### Step A: Extract & Provision Applicable `to_do` Controls (with P1–P4 Pre-Prioritization)
Extracts every deduplicated reference control mapped to the application's active Implementation Groups (auto-detected from profiling answers in `design_hosting:q1`/`q2`/`q3`, `hosting:q1`/`q2`, `saas_contract_compliance:q2`, and selected IGs — or overridden with `--groups`) and creates missing `AppliedControl` objects in `to_do` status while preserving any existing statuses (`in_progress`, `active`, `deprecated`). Newly created controls are automatically **pre-prioritized (`P1` Urgent → `P4` Low)** from `data_classification` impact (`Impact 4 → P1`, `3 → P2`, `2 → P3`, `1 → P4`):

```bash
# Auto-detect tracks from profiling answers and set Go-Live ETA
python3 main.py --design-controls App-AppSec-New-Design --eta 2027-06-30

# Or specify implementation groups explicitly with a custom owner
python3 main.py --design-controls App-Greenfield-Portal \
  --groups baseline,custom_app,infra,internet_facing \
  --user tech.lead@example.com \
  --eta 2027-09-01
```

*Note: Running the full orchestration pipeline (`--pipeline` or `POST /api/pipeline`) automatically calls `ComplianceAssessmentDict.provision_design_phase_controls_for_pre_production(...)` for all `To be built` assessments, which both provisions missing `to_do` controls and runs `evaluate_design_phase_controls(...)` to keep `deprecated` Risk Scenarios synchronized.*

### Step B: Evaluate Control Decisions (`deprecated` → Risk Scenarios)
After architects/engineers review the `to_do` checklist in CISO Assistant and mark any rejected controls as `deprecated`, run the evaluation pass:

```bash
python3 main.py --evaluate-design App-AppSec-New-Design
```

What `--evaluate-design` does:
1. Inspects every applied control linked to the application (by `RequirementAssessment` link or `reference_control` match).
2. Derives the application's **Impact Level (1–4)** from its `data_classification` answers (falling back to `2` if unanswered).
3. For each framework risk scenario whose requirement has declined (`deprecated`) controls:
   - **Full Decline (100% of linked controls `deprecated`)**: Creates/updates the Risk Scenario at **`current_proba = 4` (Very Likely)** with `existing_applied_controls = []` and `applied_controls = []`.
   - **Partial Decline (<100% of linked controls `deprecated`)**: Creates/updates the Risk Scenario at proportional likelihood (**`3` Likely** when ≥50% declined, **`2` Rather Unlikely** when <50% declined), keeping remaining non-declined `active`/`planned` controls linked as mitigations while excluding `deprecated` controls.
   - Provisions linked threats and asset-scoped vulnerabilities in both cases.
4. For any requirement whose controls were accepted (not `deprecated`) and not answered as non-compliant:
   - Automatically prunes any stale design-rejection Risk Scenario.

### Step C: Go-Live Gate & Promote to Production (`To be built` → `Existing app`)
When a greenfield application is ready to launch, run the read-only Go-Live readiness gate first, then promote it to production with zero data loss:

```bash
# 1. Read-only Go-Live readiness check (open controls, overdue ETAs, unaccepted risks)
python3 main.py --check-go-live App-AppSec-New-Design

# 2. Preview the promotion plan without modifying CISO Assistant
python3 main.py --promote-to-production App-AppSec-New-Design --dry-run

# 3. Promote to Production (blocks if open controls, overdue ETAs, or unaccepted risks exist)
python3 main.py --promote-to-production App-AppSec-New-Design [--activate-tracks] [--force]
```

What `--promote-to-production` does:
1. **Go-Live Gate Verification:** Checks for open pre-Go-Live controls (`to_do` / `in_progress` / `on_hold`), overdue ETAs, `deprecated` controls without evaluated Risk Scenarios, `deprecated` controls missing a written justification (`observation`), and open (`unaccepted`) Risk Scenarios. Blocks promotion unless all checks pass or `--force` is explicitly supplied.
2. **Lifecycle Flip:** Updates `application_description:q3` from `c1` (*To be built*) to `c2` (*Existing app*) with `merge=True` and appends a timestamped promotion audit note.
3. **Profiling Carry-Over:** Maps `design_hosting:q1`/`q2` answers into `hosting:q1`/`q2` so teams do not re-enter delivery model or network exposure.
4. **Implementation Group Switch:** Replaces `new_app` with `existing_app` in `selected_implementation_groups` (and optionally activates inferred operational tracks when `--activate-tracks` is set).
5. **Zero Data Loss:** Preserves all existing `AppliedControl` records, evidence, owners, ETAs, and linked `RiskScenario` records.

### Interactive Menu & Web UI REST API
- **Interactive Menu**: Run `python3 main.py` → Option **`16) Design-Phase Controls & Go-Live Gate`** (`1` Provision, `2` Evaluate, `3` Check Go-Live Gate, `4` Promote to Production).
- **Web UI REST API**:
  - `POST /api/design-controls` — JSON payload: `{"app_name": "...", "framework": "appsec", "implementation_groups": [...], "eta": "YYYY-MM-DD", "owner_email": "..."}`
  - `POST /api/evaluate-design` — JSON payload: `{"app_name": "...", "framework": "appsec"}`
  - `POST /api/go-live-readiness` — JSON payload: `{"app_name": "...", "framework": "appsec", "as_of_date": "YYYY-MM-DD"}`
  - `POST /api/promote-to-production` — JSON payload: `{"app_name": "...", "framework": "appsec", "force": false, "dry_run": false, "activate_tracks": false}`

### Python API Example
```python
from classes.audits.implementation_groups import extract_design_controls_for_groups
from classes.examples_manager import ExamplesManager

# Offline preview of applicable controls from streamlined design_hosting answers
preview = extract_design_controls_for_groups(
    "appsec",
    answers={
        "application_description": {"q3": "To be built"},
        "design_hosting": {"q1": "Custom software", "q2": "Internet-facing"},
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
