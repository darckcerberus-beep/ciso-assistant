# Control Classification & Priority Determination Logic

This document describes how applied security controls are categorized (`active` / `planned` / `deprecated`) and how API `priority` values (`1` Urgent down to `4` Low) are derived from risk scenarios in [`classes/controls/applied.py`](../classes/controls/applied.py).

---

## 1. Three-State Control Classification

`AppliedControl` and `AppliedControlDict` classify every applied control into one of three mutually exclusive buckets (using `DECLINED_CONTROL_STATUSES = {"deprecated"}`):

| Bucket Key | CISO Assistant `status` Values | Helper Method | Role in Risk & Remediation Workflows |
| :--- | :--- | :--- | :--- |
| **`existing`** | `active` | `AppliedControl.is_active()` | Operational control already implemented (`100%` compliance). Linked to risk scenarios as `existing_applied_controls` with empty owner list. |
| **`planned`** | `to_do`, `in_progress`, `on_hold` | `AppliedControl.is_planned()` | Planned remediation or design-phase Go-Live control (`< 100%` compliance or pre-production checklist). Linked to risk scenarios as `applied_controls` and receives a dynamic P1–P4 priority. |
| **`deprecated`** | `deprecated` (*"will not be done"*) | `AppliedControl.is_declined()` | Explicitly declined control. **Excluded** from both `existing_applied_controls` and `applied_controls`. In design-phase evaluations (`--evaluate-design`), raises the linked Risk Scenario at maximum likelihood (Level 4 for full decline, or proportional Level 3 / Level 2 for partial decline). |

`AppliedControlDict.get_control_ids_by_status_for_requirement_assessments(requirement_assessment_ids, requirement_assessments=None)` returns:
```python
{"existing": [...], "planned": [...], "deprecated": [...]}
```

---

## 2. Risk-Driven Priority Mapping (`get_priority_from_risk_level`)

Control remediation priority is derived directly from the associated risk scenario's `current_level` (smaller API priority integer = higher urgency):

| Scenario `current_level` | Risk Severity | API `priority` | Priority Label |
| :---: | :--- | :---: | :--- |
| **`>= 4`** | Critical | **`1`** | Urgent (`P1`) |
| **`3`** | High | **`2`** | High (`P2`) |
| **`2`** | Medium | **`3`** | Medium (`P3`) |
| **`<= 1`** (`1` or `0`) | Low / Very Low | **`4`** | Low (`P4`) |

- Accepts an `int`, numeric string, or a `dict` containing an `id` or `value` key (`id` is preferred over `value`).
- If the value cannot be coerced to `int`, raises `ValueError("Invalid risk level value: ...")` rather than silently returning a default.

### Design-Phase Pre-Prioritization (`provision_design_phase_controls`)
For greenfield (`To be built`) applications where Risk Scenarios do not yet exist, `ExamplesManager.provision_design_phase_controls(...)` immediately pre-prioritizes newly created `to_do` controls per security objective:
- Confidentiality-driven controls inherit from `data_classification` impact (`1`–`4`).
- Availability-driven controls (e.g. Cloudflare WAF / rate limiting, backup & disaster recovery, SaaS resilience) inherit from `availability_classification` impact (`1`–`4`, falling back to confidentiality impact if unanswered; controls mitigating both take `max(conf_impact, avail_impact)`).
$$\text{ctrl\_priority} = \max(1, \min(4, 5 - \text{ctrl\_impact}))$$
- Impact `4` (*Secret / Mission-Critical < 4h*) $\rightarrow$ **`P1` (Urgent)**
- Impact `3` (*Confidential / Business-Critical 4–24h*) $\rightarrow$ **`P2` (High)**
- Impact `2` (*Internal / Standard Business 24–72h*) $\rightarrow$ **`P3` (Medium)**
- Impact `1` (*Public / Non-Critical > 72h*) $\rightarrow$ **`P4` (Low)**

---

## 3. Resolution Flow (`get_priority_for_compliance_assessment_id`)

`AppliedControlDict.get_priority_for_compliance_assessment_id(compliance_assessment_id, requirement_urn, compliance_assessment_dict=None, risk_assessments=None, risk_scenarios=None, framework_file=None)` resolves priority through the following steps:

1. **Locate Compliance Assessment**: Looks up `compliance_assessment_id` from the supplied `compliance_assessment_dict` cache or via `GET /api/compliance-assessments/{id}/`.
   - Raises `LookupError` if not found.
2. **Locate Matching Risk Assessment**: Searches `/api/risk-assessments/` (or the passed `risk_assessments` list) matching either:
   - `name == f"{compliance_name} Risk Assessment"`, **or**
   - matching `perimeter` UUID (`ca_perimeter == ra_perimeter`).
   - Raises `LookupError` if not found.
3. **Resolve Framework Scenarios Dynamically**: Uses the passed `framework_file` (or loads `utils.get_default_framework_yaml_path()`, supporting `YML/appsec.yml`, `YML/newDPP.yml`, `YML/vendor-due-diligence.yaml`, etc.) and collects scenario names whose `likelihood` matches `requirement_urn` (full URN, suffix `:ref_id`, or `ref_id`).
   - Raises `LookupError` if no scenario references the requirement URN.
4. **Match Live Risk Scenario**: Searches `/api/risk-scenarios/` (or passed `risk_scenarios`) for a scenario belonging to `risk_assessment_id` whose `name` is in the matched scenario set.
5. **Compute Priority**: Reads `current_level` (dict `id`/`value`) and translates it via `get_priority_from_risk_level(...)`.
   - Raises `LookupError` if no matching scenario with a `current_level` is found.

---

## 4. Callers & Error Handling

Key call sites:
- `ExamplesManager.provision_design_phase_controls(...)` — pre-prioritizes newly provisioned design-phase `to_do` controls (`P1`–`P4`) directly from Data Classification impact.
- `AppliedControlDict.update_priority_for_requirement_assessment(...)` — patches priority on existing planned applied controls (called during `ExamplesManager.link_controls_for_application`).
- `ComplianceAssessmentDict.create_missing_applied_controls(...)` — sets initial priority when provisioning missing applied controls after risk scenarios exist.

Because the priority helpers raise explicit `LookupError` or `ValueError` when required objects or values are missing/malformed, callers can choose to fail fast or handle gracefully:

```python
try:
    priority = applied_control_dict.get_priority_for_compliance_assessment_id(
        ca_id,
        urn,
        compliance_assessment_dict=compliance_dict,
        framework_file=framework_file,
    )
except (LookupError, ValueError) as exc:
    utils.log(f"Could not determine priority for {ca_id} / {urn}: {exc}", level=logging.WARNING)
    priority = None

if priority is not None:
    payload["priority"] = priority
```

---

## 5. Related Modules

- [`classes/controls/applied.py`](../classes/controls/applied.py) — Applied control domain model, 3-state classification, priority derivation, asset linking, and recurring task creation.
- [`classes/controls/reference.py`](../classes/controls/reference.py) — Reference control lookup and metadata.
- [`classes/audits/compliance.py`](../classes/audits/compliance.py) — Compliance assessment orchestration, risk scenario creation, design-phase sync, and findings generation.
- [`classes/core/risk.py`](../classes/core/risk.py) — Risk assessments, scenarios, matrices, threats, and vulnerabilities.
- [`classes/examples_manager.py`](../classes/examples_manager.py) — High-level provisioning, control linking, and design-phase evaluation.
- [`docs/risk_assessment_and_scenarios_logic.md`](risk_assessment_and_scenarios_logic.md) — End-to-end risk scenario mathematics.
- [`docs/design_phase_controls_guide.md`](design_phase_controls_guide.md) — Design-phase `to_do` / `deprecated` workflow.
