# Design-Phase Controls & Security by Design Workflow Guide

> **Scope**: Splitting **New / Greenfield Applications (`To be built`)** from **Existing Production Applications (`Existing app`)** in `YML/appsec.yml` (v72) and the CISO Assistant orchestration engine.  
> **Key Modules**: [`classes/audits/implementation_groups.py`](../classes/audits/implementation_groups.py), [`classes/controls/applied.py`](../classes/controls/applied.py), [`classes/organization/asset.py`](../classes/organization/asset.py), [`classes/audits/compliance.py`](../classes/audits/compliance.py), [`classes/examples_manager.py`](../classes/examples_manager.py), [`main.py`](../main.py), [`web/app.py`](../web/app.py), [`web/templates/index.html`](../web/templates/index.html)  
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

    SBD --> PROV["<b>1. Provision Control Checklist</b><br/>--design-controls / Option 16 / POST /api/design-controls<br/>Provisions applicable controls in <b>to_do</b> status (+ P1-P4 pre-priority &amp; ETA)<br/>Asset lifecycle_stage: <b>planned -> implementing</b>"]
    PROV --> DECISION{"<b>2. Engineering Decision on Each Control</b>"}
    DECISION -->|"Accepted:<br/>to_do / in_progress / on_hold / active"| OK["Tracked on Roadmap<br/>(Stale rejection scenarios pruned)"]
    DECISION -->|"Declined ('will not be done'):<br/><b>deprecated</b>"| EVAL["<b>3. Evaluate Design Decisions</b><br/>--evaluate-design / Option 16 / POST /api/evaluate-design<br/>Full decline -> <b>L4</b> | Partial decline -> <b>L3 (&ge;50%) / L2 (&lt;50%)</b><br/>+ Data Classification Impact"]
    OK & EVAL --> GATE{"<b>4. Tiered Go-Live Gate</b><br/>--check-go-live / --promote-to-production<br/>Hard blockers: P1/P2 open, overdue ETAs, unaccepted risks<br/>Conditional Go-Live: P3/P4 open with ETA &le; 90d"}
    GATE -->|"Ready / Conditional<br/>(or --force)"| PROMOTE["<b>Promote to Production</b><br/>Flips q3 -> Existing app<br/>Carries over design_hosting -> hosting<br/>Swaps IG new_app -> existing_app<br/>Asset lifecycle_stage -> <b>active</b><br/>Preserves all AppliedControls &amp; RiskScenarios"]
```

---

## 2. Lifecycle Detection & Streamlined New-App Profiling (`application_description:q3` + `design_hosting`)

The first question in `YML/appsec.yml` under `application_description` is **`application_description:q3`**:
- **Question**: *"What is the current lifecycle stage of the application?"*
- **Choices**:
  - `c1`: `To be built` → **`select_implementation_groups: ["new_app"]`** (activates pre-production behavior `ComplianceAssessmentDict._is_pre_production_lifecycle(...) == True`).
    - Displays only **`design_hosting`** (`q1` planned delivery model, `q2` planned intended users & 3-way network exposure for self-hosted apps — Internal/M2M, Public Internet-Facing, or Internal Internet-Exposed for WFH/contractors, `q3` planned SaaS vendor ISO 27001 / SOC 2 certification) and finishes cleanly on `thank_you_splash`.
    - **Skips `hosting` (`Q4–Q9`, `Q8b` "who can answer" delegation), `baseline_splash`, and all operational "what is in place" chapters (Chapters 2–10)**, and suppresses operational tracks from `pending_dependencies` in the IG orchestrator.
  - `c2`: `Existing app` → **`select_implementation_groups: ["existing_app"]`** (standard production audit behavior).
    - Displays **`hosting`** (`q1`–`q2`, `q4`–`q9`, `q8b`, `_delegate` fields) and **`baseline_splash`**, enabling full operational track evaluation and multi-respondent delegation.

When `application_description:q3` is unanswered or absent, the engine safely defaults to production behavior (`False`).

### Automatic Asset `lifecycle_stage` Materialization (`classes/organization/asset.py`)
The platform automatically resolves CISO Assistant's built-in `assetLifecycleStage` Terminology UUIDs and keeps each application's primary `Asset` synchronized throughout the lifecycle:

| Workflow Event | Asset `lifecycle_stage` | Triggered By |
| :--- | :---: | :--- |
| Greenfield (`new_app` / `To be built`) intake & checklist in `in_negotiation` | **`planned`** | `create_audit_demo`, YAML profile import (`To be built`), `provision_design_phase_controls` (while controls are still uncommitted / `in_negotiation`) |
| Gate 1 (Design Commitment Gate) passed — all controls committed / declined | **`implementing`** | `update_design_control_commitments` once `commitment_ready == True` (or `provision_design_phase_controls` when all controls are already triaged/committed) |
| Existing production app or Go-Live promotion (Gate 2) | **`active`** | `create_audit_demo` (`existing_app`), YAML profile import (`Existing app`), `promote_to_production`, pipeline sync (`provision_design_phase_controls_for_pre_production(..., asset_dict=...)`) |

---

## 3. Planned Remediation Choices (`c_planned`) & Finding Suppression

Across `YML/appsec.yml` (v72), **78 technical and SaaS questions** provide an intermediate `c_planned` choice (such as *"Remediation planned / In progress (documented in backlog, pending deployment)"*, *"Remediation planned – Process/SLA defined and scheduled for rollout"*, or *"In Negotiation"* for SaaS contracts), awarding half of the full compliance points.

During `ComplianceAssessmentDict.create_findings_assessments(...)`:
- If `_is_pre_production_lifecycle(app_ras)` is `True`, each partial-compliance gap is checked by `_is_planned_only_gap(ra, score, result)`:
  - **Suppressed (No Audit Finding)**: All non-compliant answers on the requirement are `c_planned` / planned-remediation choices and the requirement is not `non_compliant` / `0%`. The control remains tracked as a `to_do` Applied Control.
  - **Finding Raised**: Any explicit `"No"` (`:c2`), `0%` score, or `non_compliant` result still generates a formal Audit Finding so real design blockers are never hidden.

---

## 4. Three-State Applied Control Classification & Native Control Commitment (`commitment_state`)

`classes/controls/applied.py` defines `DECLINED_CONTROL_STATUSES = {"deprecated"}` alongside CISO Assistant's native `commitment_state` workflow (`--`, `in_negotiation`, `committed`, `declined`, `fulfilled`):

| Bucket | CISO Assistant `status` / `commitment_state` | Helper Method | Behavior in Risk Scenarios & Gates |
| :--- | :--- | :--- | :--- |
| **`existing`** | `status = active` (and not declined) | `is_active()` | Linked under `existing_applied_controls` (implemented mitigation). Auto-synced to `commitment_state = fulfilled` upon live production promotion. |
| **`planned`** | `status ∈ {to_do, in_progress, on_hold}` (and not declined) | `is_planned()` | Linked under `applied_controls`. Newly provisioned SbD controls start in `commitment_state = in_negotiation`. Must reach `committed` to pass Gate 1 and qualify P3/P4 controls for Conditional Go-Live. |
| **`deprecated` / `declined`** | `status = deprecated` **or** `commitment_state = declined` | `is_declined()` | **Excluded** from both `existing_applied_controls` and `applied_controls`; requires written justification (`commitment_notes` or `observation`) and triggers full-decline (`L4`) or partial-decline (`L3` / `L2`) Risk Scenario raising. |

### Native Commitment Tracking & Drift Detection
CISO Assistant natively maintains the following fields on `/api/applied-controls/`:
- **`commitment_state`** (writable): `--` (*Undefined*), `in_negotiation`, `committed`, `declined`, `fulfilled`.
- **`commitment_date`** & **`commitment_notes`** (writable): commitment date and written rationale / decline justification.
- **`committed_eta`** (read-only, auto-locked): baseline ETA frozen by CISO Assistant at commitment time. When `eta > committed_eta`, the orchestrator flags **Commitment Drift (ETA Slippage)** (`has_eta_slippage()`).
- **`committed_by`**, **`commitment_reopen_count`**, **`commitment_history`** (read-only, auto-tracked): actor, reopen count, and audit trail surfaced in Gate 1 / Gate 2 reports and the Web UI Control Commitment Matrix.

---

## 5. Step-by-Step Usage (CLI, Menu, Web UI, Python API)

### Step A: Extract & Provision Applicable `to_do` / `in_negotiation` Controls (with P1–P4 Pre-Prioritization)
Extracts every deduplicated reference control mapped to the application's active Implementation Groups (auto-detected from profiling answers in `design_hosting:q1`/`q2`/`q3`, `hosting:q1`/`q2`, `saas_contract_compliance:q2`, and selected IGs — or overridden with `--groups`) and creates missing `AppliedControl` objects in `status = to_do` and `commitment_state = in_negotiation` (gracefully falling back on older servers) while preserving any existing statuses and commitment states (`committed`, `declined`, `fulfilled`, `in_progress`, `active`, `deprecated`). Newly created controls are automatically **pre-prioritized (`P1` Urgent → `P4` Low)** per objective: confidentiality-driven controls inherit from `data_classification` impact while availability-driven controls (e.g. DDoS/WAF, backup/DR, SaaS continuity) inherit from `availability_classification` impact (`Impact 4 → P1`, `3 → P2`, `2 → P3`, `1 → P4`, taking `max` if a control mitigates both):

```bash
# Auto-detect tracks from profiling answers and set Go-Live ETA
python3 main.py --design-controls App-AppSec-New-Design --eta 2027-06-30

# Or specify implementation groups explicitly with a custom owner
python3 main.py --design-controls App-Greenfield-Portal \
  --groups baseline,custom_app,infra,internet_facing \
  --user tech.lead@example.com \
  --eta 2027-09-01
```

*Note: Running the full orchestration pipeline (`--pipeline` or `POST /api/pipeline`) automatically calls `ComplianceAssessmentDict.provision_design_phase_controls_for_pre_production(...)` for all `To be built` assessments, which both provisions missing `to_do` controls and runs `evaluate_design_phase_controls(...)` to keep `deprecated`/`declined` Risk Scenarios synchronized.*

### Step A2: Gate 1 — Design Commitment Triage (`in_negotiation` → `committed` / `declined` / `fulfilled`)
Before build or Go-Live, project teams formally triage every control out of `in_negotiation` / `--` via CISO Assistant UI, the Web UI **Control Commitment Matrix**, or CLI:

```bash
# Inspect Gate 1 (Design Commitment Gate), per-control commitment states, and ETA slippage
python3 main.py --check-design-gate App-AppSec-New-Design

# Bulk-commit all pending ('in_negotiation' / '--') controls with a target ETA
python3 main.py --commit-controls App-AppSec-New-Design --commitment-state committed --eta 2027-06-30

# Decline specific control(s) with written justification (syncs status='deprecated' & auto-evaluates Risk Scenarios)
python3 main.py --commit-controls App-AppSec-New-Design \
  --commitment-state declined \
  --control-ids <ctrl-uuid-1>,<ctrl-uuid-2> \
  --commitment-notes "Compensating WAF control approved by Security Architecture."
```

**Gate 1 Rules (`commitment_gate_status`: `ready` | `in_negotiation` | `blocked`)**:
- Zero uncommitted controls (`in_negotiation` or `--`).
- Every `committed` control carries a target `eta`.
- Every `declined` control has written justification (`commitment_notes` or `observation`) and has been evaluated into Risk Scenarios.
- Surfaces non-blocking warnings for **ETA Slippage** (`eta > committed_eta`), **Reopened Commitments** (`commitment_reopen_count > 0`), and status/commitment mismatches.

### Step B: Evaluate Control Decisions (`deprecated` → Risk Scenarios)
After architects/engineers review the `to_do` checklist in CISO Assistant and mark any rejected controls as `deprecated`, run the evaluation pass:

```bash
python3 main.py --evaluate-design App-AppSec-New-Design
```

What `--evaluate-design` does:
1. Inspects every applied control linked to the application (by `RequirementAssessment` link or `reference_control` match).
2. Derives the application's **Confidentiality Impact (`1–4`)** from `data_classification` and **Availability Impact (`1–4`)** from `availability_classification` (falling back to confidentiality impact, then `2`, if unanswered), applying the appropriate objective to each scenario.
3. For each framework risk scenario whose requirement has declined (`deprecated`) controls:
   - **Full Decline (100% of linked controls `deprecated`)**: Creates/updates the Risk Scenario at **`current_proba = 4` (Very Likely)** with `existing_applied_controls = []` and `applied_controls = []`.
   - **Partial Decline (<100% of linked controls `deprecated`)**: Creates/updates the Risk Scenario at proportional likelihood (**`3` Likely** when ≥50% declined, **`2` Rather Unlikely** when <50% declined), keeping remaining non-declined `active`/`planned` controls linked as mitigations while excluding `deprecated` controls.
   - Provisions linked threats and asset-scoped vulnerabilities in both cases.
4. For any requirement whose controls were accepted (not `deprecated`) and not answered as non-compliant:
   - Automatically prunes any stale design-rejection Risk Scenario.

### Step C: Tiered Go-Live Gate & Promote to Production (`To be built` → `Existing app`)
When a greenfield application is ready to launch, run the read-only **tiered Go-Live readiness gate** first, then promote it to production with zero data loss:

```bash
# 1. Read-only tiered Go-Live readiness check (default: P3/P4 open controls with ETA <= 90d qualify for Conditional Go-Live)
python3 main.py --check-go-live App-AppSec-New-Design [--strict-gate] [--conditional-max-eta-days 90]

# 2. Preview the promotion plan without modifying CISO Assistant
python3 main.py --promote-to-production App-AppSec-New-Design --dry-run

# 3. Promote to Production (passes cleanly on Ready or Conditional Go-Live; blocks on hard blockers unless --force)
python3 main.py --promote-to-production App-AppSec-New-Design [--activate-tracks] [--strict-gate] [--conditional-max-eta-days 90] [--force]
```

#### Tiered Go-Live Gate Policy (`gate_status`: `ready` | `conditional` | `blocked`)
| Gate Outcome | Conditions | Promotion Behavior |
| :--- | :--- | :--- |
| **`ready`** (`READY FOR GO-LIVE`) | Zero hard blockers and zero deferred open controls (all non-declined controls `active`, all `deprecated` controls justified & risk-treated). | Promotes cleanly (`--force` not needed). |
| **`conditional`** (`CONDITIONAL GO-LIVE`) | Zero hard blockers, with either:<br>1. Open **`P3` (Medium)** or **`P4` (Low)** controls that are explicitly **`committed`** (not `in_negotiation` / `--`) with valid, non-overdue ETAs within `--conditional-max-eta-days` (default **90 days**), **and/or**<br>2. Open committed, non-overdue controls of **any priority (`P1`–`P4`) or timeline** (e.g., phased ESB consumer authentication migration) backed by an **approved, time-bound, justified, non-expired CISO Assistant `SecurityException`** whose `expiration_date >= control ETA`. | Promotes **without `--force`** and logs a timestamped `Conditional Go-Live` note (recording deferred P3/P4 latest ETA and/or Security Exception earliest expiration) in `application_description`/`application_lifecycle` while keeping all controls actively tracked post-launch. Disabled when `--strict-gate` / `strict=true` is passed. |
| **`blocked`** (`BLOCKED`) | One or more **hard blockers**: no controls provisioned, open **`P1`/`P2`/unprioritized** controls without an approved time-bound Security Exception, **uncommitted** controls (`in_negotiation` / `--`), overdue ETAs, open `P3`/`P4` controls missing an ETA or exceeding `--conditional-max-eta-days` without an approved Security Exception, pending (`draft`/`in_review`), expired, unjustified, or too-short (`ETA > expiration_date`) Security Exceptions, unevaluated `deprecated`/`declined` controls, `deprecated`/`declined` controls missing written justification (`commitment_notes` or `observation`), or open/unaccepted Risk Scenarios (or any open control in `--strict-gate` mode). | Refuses promotion with zero mutations unless `--force` is explicitly supplied. |

What `--promote-to-production` does:
1. **Tiered Go-Live Gate Verification:** Evaluates hard blockers vs. Conditional Go-Live P3/P4 deferrals (or strict zero-open-controls mode when `--strict-gate` is set). Blocks promotion if hard blockers exist unless `--force` is explicitly supplied.
2. **Lifecycle Flip:** Updates `application_description:q3` from `c1` (*To be built*) to `c2` (*Existing app*) with `merge=True` and appends a timestamped promotion audit note (recording Conditional Go-Live deferred P3/P4 count & max ETA, or forced override when applicable).
3. **Profiling Carry-Over:** Maps `design_hosting:q1`/`q2` answers into `hosting:q1`/`q2` (including `c3` *Internal users / WFH & outsourced contractors — Internet-exposed* → `internal_internet_exposed`) so teams do not re-enter delivery model or network exposure.
4. **Implementation Group Switch:** Replaces `new_app` with `existing_app` in `selected_implementation_groups` (and optionally activates inferred operational tracks when `--activate-tracks` is set).
5. **Asset Lifecycle Transition:** Materializes the application's primary Asset `lifecycle_stage` to **`active`** (Production).
6. **Zero Data Loss:** Preserves all existing `AppliedControl` records, evidence, owners, ETAs, and linked `RiskScenario` records.

### Interactive Menu, Dedicated Web UI Workspace & REST API
- **Interactive Menu**: Run `python3 main.py` → Option **`16) Design-Phase Controls, Commitments (Gate 1) & Go-Live Gate (Gate 2)`** (`1` Provision, `2` Check Design Commitment Gate, `3` Update Commitments, `4` Evaluate Declined Controls, `5` Check Go-Live Gate, `6` Promote to Production).
- **Web UI — Security by Design (New Apps) Tab (`tab-sbd`)**:
  - Dedicated guided workspace featuring a 4-step contextual stepper (*1. Profiling → 2. Checklist & Commit (G1) → 3. Build & Risks → 4. Go-Live & Promote (G2)*), live Gate 1 (Commitment) + Gate 2 (Go-Live) readiness card (Gate badges, Asset `lifecycle_stage` badge, commitment & completion progress, Active / Open / Uncommitted / ETA Slipped / Overdue / Declined counters, blockers & warnings), and an interactive **Control Commitment Matrix** (filter chips, bulk commit, and per-control Commit / Fulfill / Decline / Reopen actions with ETA slippage & reopen indicators).
  - Application inventory rows display `"Design"` badges and direct jump buttons into the SbD workspace.
- **Web UI REST API**:
  - `POST /api/design-controls` — JSON payload: `{"app_name": "...", "framework": "appsec", "implementation_groups": [...], "eta": "YYYY-MM-DD", "owner_email": "..."}`
  - `GET /api/design-commitments/<app_name>` — Synchronous read-only Gate 1 summary & detailed per-control commitment list (`commitment_state`, `eta`, `committed_eta`, `committed_by`, `commitment_notes`, `commitment_reopen_count`, `eta_slipped`, `security_exceptions`, `has_active_exception`).
  - `POST /api/design-commitments` — Synchronous single or bulk commitment update (`{"app_name": "...", "updates": [...]}` or `{"app_name": "...", "control_ids": [...], "commitment_state": "committed", "eta": "YYYY-MM-DD", "commitment_notes": "..."}`), syncing `status` and auto-evaluating declined controls into Risk Scenarios.
  - `GET /api/design-exceptions/<app_name>` — List all CISO Assistant `SecurityException` waivers associated with the application's controls, RequirementAssessments, or Asset.
  - `POST /api/design-exceptions` — Create or update/approve a time-bound `SecurityException` waiving open control(s) for phased rollout (e.g., ESB consumer authentication migration) and automatically evaluate interim Risk Scenarios.
  - `GET /api/risk-acceptances` & `GET /api/risk-acceptances/<app_name>` — List formal CISO Assistant `RiskAcceptance` records and scenario acceptance status.
  - `POST /api/risk-acceptances` — Create or update a `RiskAcceptance` targeting specific or all open (`["open"]`) Risk Scenarios (with optional `submit` / `auto_accept`).
  - `POST /api/risk-acceptances/<acceptance_id>/<submit|accept|reject|revoke|draft>` & `DELETE /api/risk-acceptances/<acceptance_id>` — Execute native Risk Acceptance approval workflow transitions or deletion.
  - `POST /api/evaluate-design` — JSON payload: `{"app_name": "...", "framework": "appsec"}` (evaluates both `deprecated`/`declined` controls AND `SecurityException`-waived open controls into quantified Risk Scenarios).
  - `GET /api/go-live-readiness/<app_name>` — Synchronous read-only tiered Go-Live readiness JSON report (supports `?framework=...&as_of_date=YYYY-MM-DD&strict=true&conditional_max_eta_days=90`) used by the live SbD workspace UI (`READY FOR GO-LIVE` / `CONDITIONAL GO-LIVE` / `BLOCKED` badge).
  - `POST /api/go-live-readiness` — Asynchronous task tiered Go-Live readiness check; JSON payload: `{"app_name": "...", "framework": "appsec", "as_of_date": "YYYY-MM-DD", "strict": false, "conditional_max_eta_days": 90}`
  - `POST /api/promote-to-production` — Asynchronous task tiered Go-Live gate + production promotion; JSON payload: `{"app_name": "...", "framework": "appsec", "force": false, "dry_run": false, "activate_tracks": false, "strict": false, "conditional_max_eta_days": 90, "as_of_date": "YYYY-MM-DD"}`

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

# Live provisioning, decision evaluation, Go-Live gate & promotion via ExamplesManager
manager = ExamplesManager()
prov = manager.provision_design_phase_controls("App-AppSec-New-Design", eta="2027-06-30")
eval_res = manager.evaluate_design_phase_controls("App-AppSec-New-Design")
print(f"Declined controls: {eval_res['declined_count']}, Risk scenarios raised: {eval_res['risk_scenarios_created']}")

readiness = manager.check_go_live_readiness("App-AppSec-New-Design")
if readiness["ready"]:
    promo = manager.promote_to_production("App-AppSec-New-Design", activate_tracks=True)
    print(promo["message"])
```
