# Round 2 Bug-Hunt Remediation — Resume State

**Saved:** 2026-12-27 21:42 CET
**Workspace:** `/home/romain/ciso-assistant`
**Python / Test Runner:** `.venv/bin/python -u -m unittest ...` (`pytest` is NOT installed)
**Round 2 Report Artifact:** `/home/romain/.gemini/antigravity/brain/1096b826-e3b0-49c7-83a8-a99733e1c298/bug_hunt_report_round2.md`

---

## Quick Resume Prompt

When resuming in a new or existing session, say:

> Read `RESUME_BUG_HUNT_R2.md` and continue fixing Phases 3 and 4 of Round 2, promote the remaining Round 2 bug-hunt tests, verify the full test suite passes, and update `bug_hunt_report_round2.md`.

---

## Progress Summary (42 / 79 Round 2 Bugs Fixed & Verified)

| Phase | Scope | Test Suite | Status |
| :--- | :--- | :--- | :--- |
| **Phase 1** | Org, TPRM & Core Models (24 bugs) | `tests/test_bug_hunt_r2_org_tprm_and_core.py` | **DONE & VERIFIED (24/24 PASS)** |
| **Phase 2** | ExamplesManager, SbD, IG & Compliance (18 bugs) | `tests/test_bug_hunt_r2_examples_manager_and_sbd.py` | **DONE & VERIFIED (18/18 PASS)** |
| **Phase 3** | Simulator, YAML Frameworks & Profiles (19 bugs) | `tests/test_bug_hunt_r2_frameworks_and_simulator.py` | **NEXT UP (research complete, ready to edit)** |
| **Phase 4** | Web Security, UI, CLI & Integrations (18 bugs) | `tests/test_bug_hunt_r2_web_security_cli_and_integrations.py` | **PENDING** |
| **Phase 5** | Full-Suite Regression Check & Report Update | `discover -s tests -p "test_*.py"` (~634 tests) | **PENDING** |

**Last verified test command (100% green):**
```bash
.venv/bin/python -u -m unittest \
  tests/test_bug_hunt_r2_org_tprm_and_core.py \
  tests/test_bug_hunt_r2_examples_manager_and_sbd.py \
  tests/test_implementation_groups.py \
  tests/test_risk_acceptances.py \
  tests/test_security_exceptions.py
# Result: Ran 94 tests in 14.956s — OK
```

---

## Current Git State (`git status -s`)

### Modified (Phases 1 & 2 — already verified)
- `classes/audits/compliance.py` — `derive_confidentiality_impact()` unwraps list/tuple + scopes `is_4q_model` to active answers; `update_asset_criticality()` avoids prefix collision; `create_findings_assessments()` stops using `perimeter_id` as `folder_id`, maps vulns/threats from `risk_scenarios` (for `appsec.yml`), removes dead `vid = None` overwrite.
- `classes/audits/entity_assessment.py` — `resolve_actor_ids()` guards empty string & substring match; `_get_requirement_assessment_ids()` guards string/None fields; `_resolve_entity_folder_id()` handles string UUID; `delete_entity_assessment()` checks error dict; `create_entity_assessment()` preserves TPRM ratings on retry.
- `classes/audits/implementation_groups.py` — `get_default_implementation_groups()` returns `ref_id` instead of display names.
- `classes/audits/requirement_assessment.py` — `RequirementAssessmentDict.update_asset_criticality()` delegates to `derive_confidentiality_impact()` / `derive_availability_impact()`. *(Note: `is_unassessed_result()` / `not_applicable` skip still to be checked in Phase 3.)*
- `classes/audits/requirement_assignment.py` — UUID string support + `sync_requirement_assignment_scope()` fixes.
- `classes/controls/reference.py` — `setdefault` & `None` URN guard, `dict`/`int` ID handling, live API lookup before YAML fallback, deep-copy YAML enrichment.
- `classes/core/framework.py` — `get_library_id()` string/None guard; `None` guards on `LibraryFile` getters.
- `classes/core/risk.py` — `delete_risk_scenario()` returns `False` on error dicts.
- `classes/core/task.py` — `delete_templates_for_applied_control()` guards `None`, handles dict/list, PATCHes shared templates (`len > 1`), counts only real successes.
- `classes/core/user.py` — `_user_data_can_approve_in_folder()` recognizes `Global - Approver` / `Global - Administrator` when `folder` is a string UUID.
- `classes/examples_manager.py` — Imported `ComplianceAssessment`; fixed `_is_ra_answered()`, `get_status()` `UnboundLocalError`, `get_audit_implementation_groups()` exact match + reload order, `assign_audit_implementation_groups()` duplicate start removal, `remove_example_application()` RA/SE cleanup, `_resolve_application_impact_from_ras()` VDD support, `_extract_control_commitment_info(fetch_detail=True)` without `"commitment_state"` gate, `update_design_control_commitments()` N/A clearing + `solo_hybrid` decline clearing, `_extract_design_hosting_carryover()` list preservation for `hosting:q2`, read-only `get_domain_approvers()`, `RuntimeError` on `None` API results + `submit_risk_acceptance()` fallback.
- `classes/integrations/entity_model_import.py` — Nested `external_entities`, scalar `representative_emails` wrapping, shared rep collision detection, unresolved `framework_name` reporting.
- `classes/organization/asset.py`, `domain.py`, `entity.py`, `perimeter.py` — Folder-scoped duplicate checks, boundary-aware `_group_name_matches_entity()`, `None`/dict/list guards, lifecycle stage cache fix, delete error-dict checks.
- `tests/test_implementation_groups.py` — Updated 3 assertions to match `ref_id` defaults and single-start assignment behavior.

### Untracked (Round 2 Suites & Examples)
- `test_data/bug_hunt_examples_r2/` (5 edge-case YAML examples — keep separate from `test_data/*.yml` and `test_data/edge_cases/edge_*.yml`)
- `tests/test_bug_hunt_r2_org_tprm_and_core.py` (**24/24 PASS**, all `@expectedFailure` removed)
- `tests/test_bug_hunt_r2_examples_manager_and_sbd.py` (**18/18 PASS**, all `@expectedFailure` removed)
- `tests/test_bug_hunt_r2_frameworks_and_simulator.py` (**19 tests**, still marked `@unittest.expectedFailure`; note `ca.compliance_assessment_json` fix on line 188 already applied)
- `tests/test_bug_hunt_r2_web_security_cli_and_integrations.py` (**18 tests**, still marked `@unittest.expectedFailure`)

---

## Remaining Work — Phase 3: Simulator, YAML Frameworks & Profiles (19 Tests)

All research and constraint checks for Phase 3 are **already complete**. Apply these edits directly:

### 3.1 `tests/test_application_scenarios.py` (`ApplicationRiskSimulator`) & `classes/audits/requirement_assessment.py`
1. **`load_answers_from_file()`**: Handle non-string YAML answers (`list`, `bool`, `int`, `None`) without crashing on `.strip()`; preserve optional `result` field on each answer row.
2. **`build_mock_requirement_assessments()`**:
   - Eliminate raw `ans_text in c_val` substring matching (which matches `"no"` to `"...with no local accounts"` -> score 100!). Use exact match on `c_val` / `c_urn` or `_resolve_choice_value` from `classes/integrations/answers_import.py`.
   - Support `list` answers (`multiple_choice`).
   - Deduplicate `matched_urn` per requirement so duplicate rows don't double-count score to 200.
   - Set `result`: use explicit row `"result"` if provided; else `"compliant"` if `total_score > 0 or not has_score`; else `"non_compliant"` (NOT `"not_assessed"` for answered 0-score requirements!).
3. **`evaluate_from_requirement_assessments()`**:
   - Skip RAs whose normalized `result` is in `("not_applicable", "n/a", "na")` (also check `classes/audits/compliance.py:create_risk_assessments` so live code skips `not_applicable` too!).
   - Round float scores via `int(round(float(score_val)))` (so `75.8 -> 76 -> L1`, not truncated to `75 -> L2`).
   - Fix GDPR fallback (line ~322): check `(":q3" in k or ":q2" in k or ":q4" in k)`.
4. **`evaluate_from_file()`**:
   - Support `list`/`bool` answers without `.strip()` crash.
   - Eliminate raw `ans_text in c_val` substring misfire (use safe exact/`_resolve_choice_value` matching).
   - Deduplicate `matched_urn` per requirement and clamp `total_score` to `[0, 100]`.

### 3.2 `YML/appsec.yml` (Pre-verified against ALL invariants in `test_yaml_integrity.py` & `test_framework_consistency_audit.py`)
1. **`authentication_and_mfa`** (lines ~962-1060):
   - Add `"urn:intuitem:risk:req_node:appsec:authentication_and_mfa:q1:c_planned"` to `q2.depends_on.answers` and `q3.depends_on.answers`.
   - Adjust weights to satisfy **every** constraint simultaneously (`max_score == 100`, `overshoots == []`, `0.45 <= c_planned/c1 <= 0.55`, `planned_max >= local_with_mfa`, `q1:c_planned <= q1:c2`):
     - `q1:c1 = 100`, `q1:c2 = 46`, `q1:c3 = 0`, `q1:c4 = 100`, `q1:c_planned = 45` (`45/100 = 0.45`)
     - `q2:c1 = 27`, `q2:c_planned = 14` (`14/27 = 0.519`), `q2:c2 = 0`
     - `q3:c1 = 27`, `q3:c_planned = 14` (`14/27 = 0.519`), `q3:c2 = 0`
     - Resulting sums: Hybrid+Yes+Yes = `46+27+27 = 100` (L1), Planned+Yes+Yes = `45+27+27 = 99 < 100`, Direct+Yes+Yes = `0+27+27 = 54`, `45 <= 46`.
   - Update the 2 hardcoded old expectations:
     - `tests/test_yaml_integrity.py` lines ~970-980 (`direct = 54`) and ~2268-2285 (`c2=46, c_planned=45, dep=[c2, c3, c_planned], q2=27, q3=27`).
     - `test_data/app_appsec_hybrid_saas.yml`: `authentication_and_mfa` expected `likelihood_score: 27` (still L3!).
2. **`os_patching`** (lines ~2343-2420):
   - Keep `q1:c1 = 40 (c_planned = 20)`, `q3:c1 = 60 (c_planned = 30)`.
   - Change `q2:c1` from `20 -> 18` and `q2:c_planned` from `10 -> 9` (`9/18 = 0.50`).
   - Resulting sums: Automated+HA = `40+60 = 100`, Planned+Manual+HA = `20+18+60 = 98 < 100`, Manual+HA = `0+18+60 = 78` (still L1!).
   - Update `expected_risk_scenarios` `os_patching` `likelihood_score: 78` (was stale `100`) in the 6 profiles:
     - `test_data/app_appsec_cots_internal.yml`, `app_appsec_cots_internet.yml`, `app_appsec_custom_internet.yml`
     - `test_data/app_manual_cots_internal.yml`, `app_manual_cots_internet.yml`, `app_manual_custom_internet.yml`
3. **`backup_and_disaster_recovery:q2`** (line ~2315): Add `condition: any` to `depends_on`.
4. **`m2m_api_authentication:q3`** (line ~1119): Change `depends_on` to `question: urn:intuitem:risk:req_node:appsec:m2m_api_authentication:q2`, `answers: [q2:c1, q2:c_planned]`, `condition: any`. Also update `tests/test_yaml_integrity.py` line ~2574 (`q3["depends_on"]["answers"]`).
5. **`cots_misconfiguration_or_eol_exploitation`** (line ~4290) or **`contractual_gap`** (line ~4913): Add `urn:intuitem:risk:threat:appsec:data_exfiltration` to scenario (or `unauthorized_access` to `contractual_gap`) so they share at least one threat.
6. **`inadequate_resilience_backup`** (line ~5021): Add `urn:intuitem:risk:control:appsec:identify_availability_classification` to `associated_controls` to match `reference_controls`.

### 3.3 Other YAML Frameworks
1. **`YML/vendor-due-diligence.yaml`**:
   - Add `'cloud_infra'` to `implementation_groups` on `DATA.02`, `DATA.03`, `DATA.04`, `APP.03`, `APP.04`, `EXIT.01`, `EXIT.02`, `EXIT.03` — **AND** on their parent chapters `DATA`, `APP`, `EXIT` (so `test_vdd_parent_child_ig_consistency` passes!).
   - Add top-level `test_metadata` block matching exact counts (`95` requirement nodes, `12` risk scenarios, `12` vulnerabilities, `8` threats, `12` reference controls, `classification_node_ref: "PROF.01"`, `availability_node_ref: "PROF.02"`).
2. **`YML/newDPP.yml`**:
   - Add `vulnerabilities: ["urn:intuitem:risk:vulnerability:mls:lack_of_data_classification"]` on `data_classification` node (line ~663).
   - Add explicit `add_score: 0` and `compute_result: false` on the `"Yes"` choices of `non_prod_data:question:0` (line ~828), `non_prod_data:question:1` (line ~845), and `data_exchange:question:1` (line ~919).
3. **`YML/recyf.yml`**:
   - Propagate union of descendant `implementation_groups` onto all 34 non-assessable parent/chapter/objective nodes.
   - Change `compute_result: true` -> `compute_result: false` on all 91 partial (`add_score: 50`) choices.
4. **`YML/nist-cst-2.0.yaml`** (lines ~42-48):
   - Remove the mistakenly pasted Score 2 sentence (`\nLes pratiques de gestion des risques sont approuv\xE9es par la direction...`) from Score 1's French `description`.

### 3.4 Profile Fixes (`test_data/*.yml` & `test_data/bug_hunt_examples/*.yml`)
1. `test_data/app_appsec_saas_uncertified.yml` (lines 285-290) & `test_data/app_manual_saas_uncertified.yml` (lines 291-296): Remove the stale duplicate 48h `saas_logging_and_incidents` answer row.
2. `test_data/vendor_shadow_payroll.yml`:
   - Remove the 4 out-of-scope `AI.01`..`AI.04` rows (and update `expected_evaluation.scenario_count` from `12 -> 11`, add `"Intellectual property and data leakage via vendor AI features"` to `excluded_scenarios`, and remove it from `expected_risk_scenarios` — OR check if `test_application_scenarios.py` checks `vendor_shadow_payroll.yml`).
   - Change `result: partially_compliant` -> `result: compliant` (or answer `'No'`) on `BAK.01` (line 293) and `APP.04` (line 383) so `"Yes"` rows aren't contradictory.
3. Fix the paraphrased question/choice texts in the 3 Round 1 `test_data/bug_hunt_examples/` files using the exact texts already extracted in task-827:
   - `example_vdd_iaas_public_critical_avail.yml`: align `PROF.00` q1..q4 (`c2` = `'Cloud Infrastructure & Hosting (IaaS/PaaS/Datacenter)'`, etc.), `PROF.01` (`'Tier 4 / Public - Low Criticality'`), `PROF.02` (`'Tier 1 / Critical - Mission-critical (MTD < 4 hours, 24/7 continuous operations, 99.99%+ SLA)'`), `INF.02` q1/q2, `BAK.06` q1/q2.
   - `example_planned_remediation_cliffs_and_findings.yml`: align `authentication_and_mfa:q1:c_planned` and `os_patching:q1:c_planned` verbatim choice strings.
   - `example_saas_uncertified_new_design_ai.yml`: align `availability_classification:q1:c1` and `design_hosting:q3:c2` verbatim choice strings.
4. Remove all 19 `@unittest.expectedFailure` from `tests/test_bug_hunt_r2_frameworks_and_simulator.py` and verify:
   ```bash
   .venv/bin/python -u -m unittest \
     tests/test_bug_hunt_r2_frameworks_and_simulator.py \
     tests/test_yaml_integrity.py \
     tests/test_framework_consistency_audit.py \
     tests/test_application_scenarios.py \
     tests/test_bug_hunt_scoring_and_frameworks.py \
     tests/test_recyf_domain_manager.py
   ```

---

## Remaining Work — Phase 4: Web Security, UI, CLI & Integrations (18 Tests)

1. **`web/app.py`** *(check `tests/test_web_ui.py::TestPerUserSessionAuth` before changing RBAC so existing tests stay green!)*:
   - Add `api_remove`, `api_run_pipeline`, `api_model_import`, `api_provision_all`, `api_domains` (`POST`), `api_risk_approvers` (`POST`), `api_generate_risks` (or admin-check custom YAML) to `_ADMIN_ONLY_ENDPOINTS`.
   - Confine `yaml_path` in `api_model_import` and `custom_yaml_path` in `api_generate_risks` inside allowed workspace dirs (`YML/`, `test_data/`) via `.resolve().is_relative_to(...)` -> 400/403 on traversal (`/etc/passwd`).
   - In `api_generate_risks`, write `custom_yaml_content` via `tempfile.NamedTemporaryFile(delete=False, suffix=".yml")` outside `test_data/` and unlink in `_job()`'s `finally:`.
   - Tighten CSRF check for cookie-authenticated mutations: reject `Origin: null` -> 403; do NOT blindly trust `X-Forwarded-Host` unless `app.config.get("TRUST_PROXY_HOST")` is truthy.
   - Guard all type casts & JSON bodies: `offset` in `api_task_status` -> 400 on bad int; `severity` in `api_design_exceptions_post` -> 400 on bad int; validate `isinstance(payload, dict)` -> 400 on non-dict JSON; `(payload.get("type") or "snapshot").lower()` in `api_backup_create`; validate `isinstance(yaml_path, str)` in `api_model_import`.
   - Invalidate status cache (`invalidate_status_cache(all_users=True)`) on mutating endpoints & background task completion.
   - Fix `BackgroundTaskManager.clear_queue()` (`task_done()` on popped items), history pruning loop, and update `task_info["status"]` under `self._lock` AFTER final `append_log` and `stream_writer.flush()`.
   - Change `debug=True` -> `debug=False` in `if __name__ == "__main__":`.
2. **`web/templates/index.html`**:
   - Escape `message` in `showToast()` via `escapeHtml(message)`.
   - Label `framework_snapshot` distinctly in `renderBackupsTable()` (not `"DB Dump"`).
   - Pass `"manual"` instead of `undefined` in `openSelectedProdGroupsModal('manage')`.
   - Add `if (!res.ok)` check in `loadBackups()` and escape raw `innerHTML` interpolations in `renderApplicationsTable`, `renderDomainsView`, `inspectBackupFile`.
3. **`main.py`**:
   - `link_controls_ui()`: fall back to `target` directly when `find_example_application(target)` returns `None`.
   - Change `--commitment-state` default from `"committed"` to `None` (defaulting to `"committed"` only when no other update flags `--control-status`, `--eta`, `--control-owner`, `--commitment-notes`, `--notes` are passed).
4. **`classes/integrations/backup.py`**:
   - `restore_workspace_snapshot()`: normalize items before POST (strip read-only `id`, `created_at`, `updated_at`, `str`; flatten nested FK dicts to UUID strings; remap created parent IDs).
   - `restore_framework_snapshot()`: guard `None` `perimeter_name`/`name`/`str`; handle non-choice questions in `remap_rules`; do NOT return `status="success"` when `snap_cas` is non-empty and `processed_cas == 0`.
   - `diff_framework_snapshots()`: detect added/removed compliance assessments and reflect in `has_differences`; use `force_reload=True`; don't silently compare against `live_fws[0]` on mismatch.
5. **`classes/integrations/framework_loader.py`**:
   - `load_framework()`: do NOT silently fall back to `YML/newDPP.yml` for unknown targets; raise `ValueError`.
6. **`classes/integrations/answers_import.py`**:
   - `_resolve_choice_value()`: use `(c.get("add_score") or 0)` (handles `None`), and for `non_compliant` check `c.get("compute_result") is False or (c.get("add_score") or 0) == 0`.
   - `_resolve_question_urn()`: prefer longest/most-specific substring match rather than first match.
7. **`classes/integrations/recyf_domain_manager.py`**:
   - `provision_nis2_recyf_environment()`: check `p_res`/`a_res` for `None` or error dict and raise `RuntimeError` on failure.
8. Remove all 18 `@unittest.expectedFailure` from `tests/test_bug_hunt_r2_web_security_cli_and_integrations.py` and verify:
   ```bash
   .venv/bin/python -u -m unittest \
     tests/test_bug_hunt_r2_web_security_cli_and_integrations.py \
     tests/test_web_ui.py \
     tests/test_backup.py \
     tests/test_framework_loader.py \
     tests/test_answers_import.py \
     tests/test_recyf_domain_manager.py
   ```

---

## Remaining Work — Phase 5: Final Verification & Report Update

1. Verify zero `@unittest.expectedFailure` remain in `tests/test_bug_hunt_r2_*.py`.
2. Run the full suite:
   ```bash
   .venv/bin/python -u -m unittest discover -s tests -p "test_*.py"
   ```
   Expected: **~634 tests — OK (skipped=32)** (only live E2E `test_sbd_e2e_live.py` skipped).
3. Update `/home/romain/.gemini/antigravity/brain/1096b826-e3b0-49c7-83a8-a99733e1c298/bug_hunt_report_round2.md` status banner to **ALL FIXED & VERIFIED** with final counts.
4. Optionally delete this temporary `RESUME_BUG_HUNT_R2.md` file once Round 2 is completely done.
