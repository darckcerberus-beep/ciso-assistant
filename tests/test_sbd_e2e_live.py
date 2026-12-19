"""Live End-to-End Test Suite for the Security by Design (SbD) Lifecycle.

Exercises the real CISO Assistant API, ``ExamplesManager``, and the Flask Web UI
REST endpoints across 16 end-to-end scenarios and edge cases to uncover bugs,
state drift, caching defects, governance-mode inconsistencies, and API contract
mismatches.

Safety & Isolation:
- Gated behind ``RUN_LIVE_E2E=1`` when run via ``unittest discover`` so offline
  unit tests remain unaffected. Running this file directly enables live mode.
- Creates all test objects inside a dedicated domain (``E2E SbD Test Suite``)
  and purges every created object in ``tearDownClass`` (unless
  ``KEEP_LIVE_E2E_DATA=1`` is set).
- NEVER creates, modifies, or deletes any existing CISO Assistant users;
  explicitly asserts that the pre-existing user list is unchanged on teardown.

Usage:
    # Run directly against the live CISO Assistant instance:
    .venv/bin/python tests/test_sbd_e2e_live.py -v

    # Or via unittest:
    RUN_LIVE_E2E=1 .venv/bin/python -m unittest tests.test_sbd_e2e_live -v
"""

from __future__ import annotations

import os
import sys
import time
import unittest
from datetime import date, timedelta
from pathlib import Path
from typing import Any

# Allow running directly via `python tests/test_sbd_e2e_live.py`
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import yaml

from classes import utils
from classes.examples_manager import (
    ExamplesManager,
    SBD_GOVERNANCE_MODE_SOLO_HYBRID,
    SBD_GOVERNANCE_MODE_SOLO_STATUS,
    SBD_GOVERNANCE_MODE_TWO_USER,
)


RUN_LIVE = os.environ.get("RUN_LIVE_E2E") == "1"
KEEP_DATA = os.environ.get("KEEP_LIVE_E2E_DATA") == "1"
E2E_DOMAIN_NAME = "E2E SbD Test Suite"
APPSEC_YAML = REPO_ROOT / "YML" / "appsec.yml"


def _iso_offset(days: int, ref: date | None = None) -> str:
    base = ref or date.today()
    return (base + timedelta(days=days)).isoformat()


def _live_get_ra_by_ref(ca_id: str, ref_id: str) -> dict[str, Any] | None:
    ras = utils.get_all_results(
        f"/api/requirement-assessments/?compliance_assessment={ca_id}",
        force_reload=True,
    )
    target = ref_id.strip().lower()
    for ra in ras:
        req = ra.get("requirement") or {}
        urn = str(req.get("urn") or ra.get("urn") or "").strip().lower()
        rref = str(req.get("ref_id") or ra.get("ref_id") or "").strip().lower()
        if rref == target or urn.endswith(f":{target}"):
            return ra
    return None


def _patch_ra_answers(
    ca_id: str,
    ref_id: str,
    answers: dict[str, Any],
    result: str | None = None,
    observation: str | None = None,
) -> dict[str, Any]:
    ra = _live_get_ra_by_ref(ca_id, ref_id)
    if not ra:
        raise AssertionError(f"RequirementAssessment '{ref_id}' not found on CA {ca_id}")
    merged = dict(ra.get("answers") or {})
    merged.update(answers)
    payload: dict[str, Any] = {"answers": merged}
    if result is not None:
        payload["result"] = result
    if observation is not None:
        payload["observation"] = observation
    res = utils.get_return(f"/api/requirement-assessments/{ra['id']}/", method="PATCH", payload=payload)
    if isinstance(res, dict) and res.get("error"):
        raise AssertionError(f"Failed to PATCH RA '{ref_id}' ({ra['id']}): {res}")
    return res


def _answer_profiling(
    ca_id: str,
    *,
    conf_tier: int = 3,
    avail_tier: int = 3,
    delivery: str = "c1",  # c1=Custom, c2=COTS, c3=SaaS
    exposure: str | None = "c2",  # c1=Internal, c2=Internet-facing, c3=Internal-Internet-Exposed
    saas_certified: str | None = None,  # c1=Yes, c2=No
) -> None:
    """Answer Chapter 1 SbD profiling nodes on a live Compliance Assessment."""
    _patch_ra_answers(
        ca_id,
        "data_classification",
        {
            "urn:intuitem:risk:req_node:appsec:data_classification:q1": (
                f"urn:intuitem:risk:req_node:appsec:data_classification:q1:c{conf_tier}"
            ),
            "urn:intuitem:risk:req_node:appsec:data_classification:q2": (
                f"urn:intuitem:risk:req_node:appsec:data_classification:q2:c{conf_tier}"
            ),
            "urn:intuitem:risk:req_node:appsec:data_classification:q3": (
                "urn:intuitem:risk:req_node:appsec:data_classification:q3:c1"
            ),
        },
        result="compliant",
    )
    _patch_ra_answers(
        ca_id,
        "availability_classification",
        {
            "urn:intuitem:risk:req_node:appsec:availability_classification:q1": (
                f"urn:intuitem:risk:req_node:appsec:availability_classification:q1:c{avail_tier}"
            ),
        },
        result="compliant",
    )
    dh_answers: dict[str, Any] = {
        "urn:intuitem:risk:req_node:appsec:design_hosting:q1": (
            f"urn:intuitem:risk:req_node:appsec:design_hosting:q1:{delivery}"
        ),
    }
    if delivery in ("c1", "c2") and exposure:
        dh_answers["urn:intuitem:risk:req_node:appsec:design_hosting:q2"] = (
            f"urn:intuitem:risk:req_node:appsec:design_hosting:q2:{exposure}"
        )
    if delivery == "c3" and saas_certified:
        dh_answers["urn:intuitem:risk:req_node:appsec:design_hosting:q3"] = (
            f"urn:intuitem:risk:req_node:appsec:design_hosting:q3:{saas_certified}"
        )
    _patch_ra_answers(ca_id, "design_hosting", dh_answers, result="compliant")


def _purge_e2e_domain_and_apps(
    domain_name: str,
    created_app_names: list[str],
    initial_user_ids: set[str],
) -> None:
    """Safely delete all resources created during E2E tests while preserving all users."""
    folders = utils.get_all_results("/api/folders/", force_reload=True)
    target_folder_ids = {
        f["id"]
        for f in folders
        if not f.get("builtin", False) and f.get("name") in (domain_name, "Example Applications")
    }
    app_name_set = set(created_app_names)

    def _belongs(obj: dict[str, Any]) -> bool:
        folder = obj.get("folder")
        fid = folder.get("id") if isinstance(folder, dict) else folder
        if fid in target_folder_ids:
            return True
        name = str(obj.get("name") or "")
        return any(name == a or f"on {a}" in name or f"for {a}" in name for a in app_name_set)

    for ep in (
        "/api/risk-scenarios/",
        "/api/risk-assessments/",
        "/api/findings/",
        "/api/findings-assessments/",
        "/api/task-nodes/",
        "/api/task-templates/",
        "/api/applied-controls/",
        "/api/vulnerabilities/",
        "/api/compliance-assessments/",
        "/api/entity-assessments/",
        "/api/representatives/",
        "/api/entities/",
        "/api/assets/",
        "/api/perimeters/",
    ):
        for item in utils.get_all_results(ep, force_reload=True):
            if ep == "/api/entities/" and item.get("builtin", False):
                continue
            if _belongs(item):
                utils.get_return(f"{ep}{item['id']}/", method="DELETE", log_errors=False)

    # Clean filtering labels created by N/A tests
    for lbl in utils.get_all_results("/api/filtering-labels/", force_reload=True):
        if str(lbl.get("label") or lbl.get("name") or "").strip().lower() == "not_applicable":
            utils.get_return(f"/api/filtering-labels/{lbl['id']}/", method="DELETE", log_errors=False)

    # Delete non-builtin E2E domains last
    for fid in target_folder_ids:
        utils.get_return(f"/api/folders/{fid}/", method="DELETE", log_errors=False)

    # Clean any temporary users created during E2E tests (e.g. YAML profile import) that were NOT in initial_user_ids
    for u in utils.get_all_results("/api/users/", force_reload=True):
        if u.get("id") not in initial_user_ids:
            utils.get_return(f"/api/users/{u['id']}/", method="DELETE", log_errors=False)


@unittest.skipUnless(RUN_LIVE, "Set RUN_LIVE_E2E=1 (or run this file directly) to execute live E2E SbD tests.")
class TestSbDEndToEndLive(unittest.TestCase):
    """Comprehensive live end-to-end test suite for Security by Design workflows & edge cases."""

    initial_users: dict[str, str] = {}
    created_apps: list[str] = []
    admin_email: str = "darckcerberus@gmail.com"
    ciso_email: str = "ciso@gmail.com"
    pm_email: str = "pm@gmail.com"

    @classmethod
    def setUpClass(cls) -> None:
        users = utils.get_all_results("/api/users/", force_reload=True)
        cls.initial_users = {u["id"]: u.get("email", "") for u in users}
        emails = {u.get("email", "").lower(): u for u in users}
        # Resolve real users available in the live instance
        for u in users:
            if u.get("is_superuser"):
                cls.admin_email = u.get("email", cls.admin_email)
                break
        if "ciso@gmail.com" in emails:
            cls.ciso_email = "ciso@gmail.com"
        if "pm@gmail.com" in emails:
            cls.pm_email = "pm@gmail.com"
        cls.created_apps = []

    @classmethod
    def tearDownClass(cls) -> None:
        if not KEEP_DATA:
            _purge_e2e_domain_and_apps(E2E_DOMAIN_NAME, cls.created_apps, set(cls.initial_users.keys()))
        users_after = utils.get_all_results("/api/users/", force_reload=True)
        after_ids = {u["id"] for u in users_after}
        missing = set(cls.initial_users.keys()) - after_ids
        if missing:
            raise AssertionError(f"CRITICAL: Pre-existing users were deleted during E2E suite: {missing}")

    def _new_manager(self, governance_mode: str = SBD_GOVERNANCE_MODE_SOLO_HYBRID) -> ExamplesManager:
        return ExamplesManager(folder_name=E2E_DOMAIN_NAME, governance_mode=governance_mode)

    def _create_sbd_app(
        self,
        app_name: str,
        *,
        user_email: str | None = None,
        control_owner_email: str | None = None,
        governance_mode: str = SBD_GOVERNANCE_MODE_SOLO_HYBRID,
    ) -> dict[str, Any]:
        self.created_apps.append(app_name)
        mgr = self._new_manager(governance_mode=governance_mode)
        res = mgr.create_application_for_audit(
            app_name=app_name,
            user_email=user_email or self.admin_email,
            control_owner_email=control_owner_email or self.admin_email,
            framework_ref_or_name="appsec",
            domain_name=E2E_DOMAIN_NAME,
            implementation_groups=["info", "new_app"],
        )
        self.assertTrue(res.get("compliance_assessment_id"), f"Failed to create SbD audit for {app_name}: {res}")
        return res

    # ------------------------------------------------------------------
    # 1. Live Framework vs Local YAML Alignment
    # ------------------------------------------------------------------

    def test_01_live_framework_yaml_alignment(self) -> None:
        """Every reference control in local YML/appsec.yml must exist in the live CISO Assistant instance."""
        with open(APPSEC_YAML, encoding="utf-8") as fp:
            local_yaml = yaml.safe_load(fp)
        local_version = local_yaml.get("version")
        local_rc_urns = {
            rc["urn"]
            for rc in (local_yaml.get("objects", {}).get("reference_controls") or [])
            if isinstance(rc, dict) and rc.get("urn")
        }

        live_libs = [
            l for l in utils.get_all_results("/api/loaded-libraries/", force_reload=True)
            if l.get("urn") == local_yaml.get("urn")
        ]
        self.assertTrue(live_libs, "AppSec library is not loaded in live CISO Assistant.")
        live_version = live_libs[0].get("version")

        live_rc_urns = {
            rc.get("urn")
            for rc in utils.get_all_results("/api/reference-controls/", force_reload=True)
            if rc.get("urn")
        }
        missing_in_live = sorted(local_rc_urns - live_rc_urns)
        self.assertEqual(
            missing_in_live,
            [],
            f"DRIFT DETECTED: Local YML/appsec.yml is v{local_version} but live instance has v{live_version}. "
            f"Reference controls missing in live API: {missing_in_live}",
        )
        self.assertEqual(
            live_version,
            local_version,
            f"DRIFT DETECTED: Live AppSec library version (v{live_version}) != local YML/appsec.yml (v{local_version}).",
        )

    # ------------------------------------------------------------------
    # 2. Happy Path: Solo Hybrid Full Lifecycle (Custom + Internet-Facing)
    # ------------------------------------------------------------------

    def test_02_happy_path_solo_hybrid_custom_internet(self) -> None:
        """Full SbD lifecycle: intake -> profiling -> provision -> Gate 1 -> fulfill -> Gate 2 -> promote."""
        app_name = "E2E-SbD-HappyHybrid"
        eta_45 = _iso_offset(45)

        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        ca_id = created["compliance_assessment_id"]
        asset_id = created["asset_id"]

        # Verify initial Asset lifecycle_stage == planned
        asset_json = utils.get_return(f"/api/assets/{asset_id}/")
        init_stage = (asset_json.get("lifecycle_stage") or {})
        init_stage_name = init_stage.get("name") if isinstance(init_stage, dict) else init_stage
        self.assertEqual(str(init_stage_name).lower(), "planned", f"Expected initial asset stage 'planned', got {init_stage}")

        # Answer profiling: Critical Confidentiality (4), Medium Availability (2), Custom + Internet-facing
        _answer_profiling(ca_id, conf_tier=4, avail_tier=2, delivery="c1", exposure="c2")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        prov = mgr.provision_design_phase_controls(app_name, eta=eta_45, owner_email=self.admin_email)
        self.assertEqual(prov["skipped_count"], 0, f"Unexpected skipped controls: {prov['skipped']}")
        self.assertGreater(prov["created_count"], 15)
        self.assertEqual(prov["impact_level"], 4)
        self.assertEqual(prov["availability_impact"], 2)
        self.assertEqual(set(prov["implementation_groups"]), {"info", "baseline", "custom_app", "infra", "internet_facing"})

        # Check auto-completed profiling controls & per-objective pre-prioritization
        by_urn = {c["reference_control_urn"]: c for c in prov["controls"]}
        dc_ctrl = by_urn["urn:intuitem:risk:control:appsec:identify_data_classification"]
        ac_ctrl = by_urn["urn:intuitem:risk:control:appsec:identify_availability_classification"]
        self.assertEqual(dc_ctrl["status"], "active", "Data classification control should auto-complete to active")
        self.assertEqual(ac_ctrl["status"], "active", "Availability classification control should auto-complete to active")
        self.assertEqual(dc_ctrl["priority"], 1, "Conf impact 4 -> P1")
        self.assertEqual(ac_ctrl["priority"], 3, "Avail impact 2 -> P3")

        # Availability-only control (e.g. DDoS or Backup/DR) should inherit P3 (avail impact 2),
        # while confidentiality-only control (e.g. encrypt_data_at_rest) should inherit P1 (conf impact 4).
        enc_ctrl = by_urn["urn:intuitem:risk:control:appsec:encrypt_data_at_rest"]
        self.assertEqual(enc_ctrl["priority"], 1, "Confidentiality control should be P1 (impact 4)")
        self.assertEqual(enc_ctrl["status"], "to_do")
        self.assertEqual(enc_ctrl["commitment_state"], "in_negotiation")

        # Asset should still be 'planned' while controls are in_negotiation
        self.assertEqual(prov["asset_lifecycle_stage"], "planned")

        # Gate 1 before commit -> in_negotiation
        g1_before = mgr.get_design_commitments(app_name)
        self.assertFalse(g1_before["commitment_ready"])
        self.assertEqual(g1_before["commitment_gate_status"], "in_negotiation")
        self.assertGreater(g1_before["uncommitted_count"], 0)

        # Commit all pending controls
        commit_res = mgr.update_design_control_commitments(
            app_name,
            commitment_state="committed",
            eta=eta_45,
            commitment_notes="PM approved in architecture board.",
        )
        self.assertEqual(commit_res["failed_count"], 0, f"Commit errors: {commit_res['errors']}")
        self.assertTrue(commit_res["commitment_summary"]["commitment_ready"])
        self.assertEqual(commit_res["commitment_summary"]["commitment_gate_status"], "ready")
        self.assertEqual(commit_res["asset_lifecycle_stage"], "implementing")

        # Verify committed_eta locked by CISO Assistant
        g1_after = mgr.get_design_commitments(app_name)
        committed_entries = [c for c in g1_after["controls"] if c["commitment_state"] == "committed"]
        self.assertGreater(len(committed_entries), 0)
        for ce in committed_entries:
            self.assertEqual(ce["committed_eta"], eta_45, f"committed_eta not locked for {ce['name']}")

        # Close all open controls via fulfilled (solo_hybrid translates to status='active')
        close_res = mgr.update_design_control_commitments(app_name, commitment_state="fulfilled")
        self.assertEqual(close_res["failed_count"], 0, f"Fulfill errors in solo_hybrid: {close_res['errors']}")

        # Gate 2 should now be READY FOR GO-LIVE (use fresh manager to avoid Test #3 cache issue here)
        mgr_fresh = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        g2 = mgr_fresh.check_go_live_readiness(app_name)
        self.assertTrue(g2["ready"], f"Expected Go-Live ready, got blockers: {g2['blockers']}")
        self.assertEqual(g2["gate_status"], "ready")
        self.assertEqual(g2["open_count"], 0)
        self.assertEqual(g2["unfulfilled_active_controls"], [], "Solo hybrid should not flag unfulfilled active controls")

        # Dry run must NOT mutate live state
        dry = mgr_fresh.promote_to_production(app_name, dry_run=True, activate_tracks=True)
        self.assertTrue(dry["would_promote"])
        self.assertFalse(dry["promoted"])
        ca_after_dry = utils.get_return(f"/api/compliance-assessments/{ca_id}/")
        self.assertNotIn("existing_app", ca_after_dry.get("selected_implementation_groups") or [])

        # Live promotion
        promo = mgr_fresh.promote_to_production(app_name, activate_tracks=True)
        self.assertTrue(promo["promoted"], f"Promotion failed: {promo}")
        self.assertEqual(promo["asset_lifecycle_stage"], "active")

        # Verify live server state after promotion (resolve display names -> canonical ref_ids)
        from classes.audits.implementation_groups import resolve_implementation_groups

        ca_after = utils.get_return(f"/api/compliance-assessments/{ca_id}/")
        fw_field = ca_after.get("framework")
        fw_id = fw_field.get("id") if isinstance(fw_field, dict) else fw_field
        live_igs = [str(g).strip() for g in (ca_after.get("selected_implementation_groups") or [])]
        live_igs_low = {g.lower() for g in live_igs}
        live_ig_refs = {
            str(g).strip().lower()
            for g in resolve_implementation_groups(live_igs, fw_id, "ref_id")
        }
        self.assertNotIn("new_app", live_ig_refs, f"Stale 'new_app' IG remained after promotion: {live_igs}")
        self.assertNotIn(
            "new application profiling (to be built)",
            live_igs_low,
            f"BUG: Display-name 'New Application Profiling (To Be Built)' remained after promotion: {live_igs}",
        )
        self.assertIn("existing_app", live_ig_refs, f"'existing_app' missing after promotion: {live_igs} (refs={live_ig_refs})")
        for expected_track in ("info", "baseline", "custom_app", "infra", "internet_facing"):
            self.assertIn(
                expected_track,
                live_ig_refs,
                f"Expected track '{expected_track}' missing on live CA after activate_tracks=True: {live_igs} (refs={live_ig_refs})",
            )

        # Verify application_lifecycle:q1 flipped to c2 & hosting carryover populated
        lc_ra = _live_get_ra_by_ref(ca_id, "application_lifecycle")
        self.assertIsNotNone(lc_ra)
        self.assertEqual(
            (lc_ra.get("answers") or {}).get("urn:intuitem:risk:req_node:appsec:application_lifecycle:q1"),
            "urn:intuitem:risk:req_node:appsec:application_lifecycle:q1:c2",
        )
        host_ra = _live_get_ra_by_ref(ca_id, "hosting")
        self.assertIsNotNone(host_ra)
        host_ans = host_ra.get("answers") or {}
        self.assertEqual(
            host_ans.get("urn:intuitem:risk:req_node:appsec:hosting:q1"),
            "urn:intuitem:risk:req_node:appsec:hosting:q1:c1",
        )
        self.assertEqual(
            host_ans.get("urn:intuitem:risk:req_node:appsec:hosting:q2"),
            "urn:intuitem:risk:req_node:appsec:hosting:q2:c2",
        )

        # Verify Asset lifecycle_stage on live server is 'active'
        asset_after = utils.get_return(f"/api/assets/{asset_id}/")
        final_stage = asset_after.get("lifecycle_stage") or {}
        final_stage_name = final_stage.get("name") if isinstance(final_stage, dict) else final_stage
        self.assertEqual(str(final_stage_name).lower(), "active")

    # ------------------------------------------------------------------
    # 3. Single-Manager Stale Cache Consistency Bug Probe
    # ------------------------------------------------------------------

    def test_03_stale_cache_consistency_on_single_manager(self) -> None:
        """check_go_live_readiness & promote_to_production on a reused ExamplesManager must see live mutations."""
        app_name = "E2E-SbD-CacheProbe"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        _answer_profiling(created["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c3", saas_certified="c1")

        # Single long-lived manager instance (mirrors Web UI singleton `manager`)
        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        prov = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30))
        self.assertGreater(prov["created_count"], 0)

        # First call populates mgr.data (P2 open controls -> hard blocker -> ready=False)
        g2_first = mgr.check_go_live_readiness(app_name)
        self.assertEqual(
            g2_first["total_controls"],
            prov["created_count"],
            f"STALE CACHE BUG: check_go_live_readiness() right after provision_design_phase_controls() "
            f"on the same ExamplesManager saw {g2_first['total_controls']} controls instead of {prov['created_count']}! "
            f"Blockers: {g2_first['blockers']}",
        )
        self.assertFalse(g2_first["ready"], "App with open P2 controls must initially be blocked")
        # Regardless of initial state, now mutate ALL controls directly via REST API (simulating CISO Assistant UI edit)
        all_ids = [c["id"] for c in prov["controls"]]
        for cid in all_ids:
            utils.get_return(f"/api/applied-controls/{cid}/", method="PATCH", payload={"status": "active"})

        # Call check_go_live_readiness on the SAME mgr instance WITHOUT manually calling _init_data(force_reload=True)
        g2_second = mgr.check_go_live_readiness(app_name)
        self.assertEqual(
            g2_second["open_count"],
            0,
            f"STALE CACHE BUG: check_go_live_readiness() on reused ExamplesManager still reported "
            f"{g2_second['open_count']} open controls after all controls were marked 'active' on live server!",
        )
        self.assertEqual(g2_second["gate_status"], "ready")

    # ------------------------------------------------------------------
    # 4. App Name Prefix Collision Isolation
    # ------------------------------------------------------------------

    def test_04_app_name_prefix_collision_isolation(self) -> None:
        """Controls for 'E2E-SbD-Core-API' must NEVER bleed into 'E2E-SbD-Core'."""
        app_short = "E2E-SbD-Core"
        app_long = "E2E-SbD-Core-API"

        c1 = self._create_sbd_app(app_short, governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        c2 = self._create_sbd_app(app_long, governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        _answer_profiling(c1["compliance_assessment_id"], conf_tier=2, avail_tier=2, delivery="c3", saas_certified="c1")
        _answer_profiling(c2["compliance_assessment_id"], conf_tier=4, avail_tier=4, delivery="c1", exposure="c2")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        p_short = mgr.provision_design_phase_controls(app_short, eta=_iso_offset(30))
        p_long = mgr.provision_design_phase_controls(app_long, eta=_iso_offset(30))

        expected_short_count = p_short["created_count"] + p_short["existing_count"]
        self.assertGreater(p_long["created_count"], expected_short_count)

        # Inspect Gate 1 & Gate 2 for the shorter-named app
        g1_short = mgr.get_design_commitments(app_short)
        leaked_g1 = [c["name"] for c in g1_short["controls"] if app_long in c["name"]]
        self.assertEqual(
            leaked_g1,
            [],
            f"PREFIX COLLISION BUG in get_design_commitments('{app_short}'): "
            f"leaked {len(leaked_g1)} controls from '{app_long}', e.g. {leaked_g1[:3]}",
        )
        self.assertEqual(g1_short["total_controls"], expected_short_count)

        g2_short = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_STATUS).check_go_live_readiness(app_short)
        leaked_g2 = [
            c["name"]
            for c in (g2_short["active_controls"] + g2_short["open_controls"] + g2_short["declined_controls"])
            if app_long in c["name"]
        ]
        self.assertEqual(
            leaked_g2,
            [],
            f"PREFIX COLLISION BUG in check_go_live_readiness('{app_short}'): leaked {len(leaked_g2)} controls from '{app_long}'",
        )

        # Bulk-updating app_short must NOT mutate app_long
        mgr.update_design_control_commitments(app_short, status="active")
        g1_long_after = mgr.get_design_commitments(app_long)
        still_open_long = [c for c in g1_long_after["controls"] if c["status"] != "active"]
        self.assertGreater(
            len(still_open_long),
            0,
            f"CRITICAL PREFIX COLLISION BUG: Bulk updating '{app_short}' mutated controls belonging to '{app_long}'!",
        )

    # ------------------------------------------------------------------
    # 5. Declined Controls: Full, Partial, Stale Pruning & 2nd Unevaluated Decline
    # ------------------------------------------------------------------

    def test_05_declined_controls_full_partial_pruning_and_unevaluated(self) -> None:
        """Verify full decline (L4), partial decline (L3), risk acceptance, 2nd unevaluated decline, and pruning."""
        app_name = "E2E-SbD-Declines"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        _answer_profiling(created["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c1", exposure="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        prov = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(40))
        by_urn = {c["reference_control_urn"]: c for c in prov["controls"]}

        # Commit all controls first
        mgr.update_design_control_commitments(app_name, commitment_state="committed", eta=_iso_offset(40))

        # 5a. Declining without written justification must fail
        enc_id = by_urn["urn:intuitem:risk:control:appsec:encrypt_data_at_rest"]["id"]
        no_just_res = mgr.update_design_control_commitments(
            app_name,
            control_ids=[enc_id],
            commitment_state="declined",
        )
        self.assertEqual(no_just_res["failed_count"], 1, "Declining without justification must fail")

        # 5b. Full Decline (1/1 control on encryption_at_rest) -> L4, no mitigations
        full_dec = mgr.update_design_control_commitments(
            app_name,
            control_ids=[enc_id],
            commitment_state="declined",
            commitment_notes="Legacy DB engine does not support TDE; risk accepted by VP.",
        )
        self.assertEqual(full_dec["failed_count"], 0, f"Full decline failed: {full_dec['errors']}")
        self.assertIsNotNone(full_dec["evaluation"])
        self.assertTrue(
            len(full_dec["evaluation"]["risk_scenarios_created"]) >= 1,
            f"Expected Risk Scenario raised for full decline: {full_dec['evaluation']}",
        )

        # Inspect live Risk Scenario created
        all_scenarios = utils.get_all_results("/api/risk-scenarios/", force_reload=True)
        enc_sc = next((s for s in all_scenarios if "encryption" in s.get("name", "").lower() or "unencrypted" in s.get("name", "").lower()), None)
        # Fallback: match by created scenario name
        if not enc_sc:
            created_sc_name = full_dec["evaluation"]["risk_scenarios_created"][0]
            enc_sc = next((s for s in all_scenarios if s.get("name") == created_sc_name), None)
        self.assertIsNotNone(enc_sc, f"Full-decline risk scenario not persisted on live API: {all_scenarios}")
        def _extract_proba_level(raw_proba: Any) -> int | None:
            if isinstance(raw_proba, dict):
                abbr = raw_proba.get("abbreviation")
                if abbr is not None and str(abbr).isdigit():
                    return int(abbr)
                val = raw_proba.get("value")
                if val is not None:
                    return int(val) + 1
                return None
            return int(raw_proba) if raw_proba is not None else None

        enc_sc_detail = utils.get_return(f"/api/risk-scenarios/{enc_sc['id']}/")
        self.assertEqual(
            _extract_proba_level(enc_sc_detail.get("current_proba")),
            4,
            f"Full decline must be L4, got {enc_sc_detail.get('current_proba')}",
        )
        self.assertEqual(enc_sc_detail.get("existing_applied_controls") or [], [])
        self.assertEqual(enc_sc_detail.get("applied_controls") or [], [])

        # 5c. Partial Decline on authentication_and_mfa (1 of 2 controls = 50% -> L3, remaining control linked)
        mfa_id = by_urn["urn:intuitem:risk:control:appsec:enforce_mfa_and_strong_auth"]["id"]
        sso_id = by_urn["urn:intuitem:risk:control:appsec:centralized_identity_sso"]["id"]
        part_dec = mgr.update_design_control_commitments(
            app_name,
            control_ids=[mfa_id],
            commitment_state="declined",
            commitment_notes="Service-to-service API uses mTLS instead of interactive MFA.",
        )
        self.assertEqual(part_dec["failed_count"], 0)
        self.assertIn(
            "Account takeover via weak authentication",
            part_dec["evaluation"]["partial_decline_scenarios"],
            f"Expected partial decline scenario for MFA: {part_dec['evaluation']}",
        )
        all_scenarios = utils.get_all_results("/api/risk-scenarios/", force_reload=True)
        auth_sc = next((s for s in all_scenarios if s.get("name") == "Account takeover via weak authentication"), None)
        self.assertIsNotNone(auth_sc)
        auth_detail = utils.get_return(f"/api/risk-scenarios/{auth_sc['id']}/")
        self.assertEqual(
            _extract_proba_level(auth_detail.get("current_proba")),
            3,
            f"50% partial decline must be L3, got {auth_detail.get('current_proba')}",
        )
        planned_ids = [
            c.get("id") if isinstance(c, dict) else c
            for c in (auth_detail.get("applied_controls") or [])
        ]
        self.assertIn(sso_id, planned_ids, "Remaining non-declined SSO control must stay linked in applied_controls")
        self.assertNotIn(mfa_id, planned_ids, "Declined MFA control must be excluded from applied_controls")

        # 5d. Gate 2 blocked while risk scenarios are 'open'
        g2_open_risk = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name)
        self.assertFalse(g2_open_risk["ready"])
        self.assertGreaterEqual(len(g2_open_risk["unaccepted_risk_scenarios"]), 2)

        # Mark all remaining non-declined controls active AND accept ALL raised Risk Scenarios
        mgr.update_design_control_commitments(app_name, commitment_state="fulfilled")
        for sc in g2_open_risk["unaccepted_risk_scenarios"]:
            utils.get_return(f"/api/risk-scenarios/{sc['id']}/", method="PATCH", payload={"treatment": "accept"})

        g2_accepted = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name)
        self.assertTrue(g2_accepted["ready"], f"Should be ready after accepting risks & activating controls: {g2_accepted['blockers']}")

        # 5e. EDGE CASE: Decline a 3rd control WITHOUT evaluating (simulating direct CISO Assistant UI edit)
        # Existing accepted scenarios exist on the perimeter -> Gate 1 & Gate 2 MUST still detect unevaluated decline!
        secrets_id = by_urn["urn:intuitem:risk:control:appsec:centralized_secrets_management"]["id"]
        utils.get_return(
            f"/api/applied-controls/{secrets_id}/",
            method="PATCH",
            payload={"status": "deprecated", "observation": "Declined directly in UI without running evaluate."},
        )
        g2_uneval = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name)
        self.assertFalse(
            g2_uneval["ready"],
            "INCONSISTENCY BUG: Declining a 2nd/3rd control directly in UI (without --evaluate-design) "
            "bypassed Gate 2 because an earlier unrelated Risk Scenario was already accepted!",
        )

        # 5f. Re-accept the previously declined MFA control -> stale scenario must be pruned on evaluate
        mgr.update_design_control_commitments(
            app_name,
            control_ids=[mfa_id],
            commitment_state="committed",
            eta=_iso_offset(40),
        )
        re_eval = mgr.evaluate_design_phase_controls(app_name)
        self.assertIn(
            "Account takeover via weak authentication",
            re_eval["risk_scenarios_removed"],
            f"Stale risk scenario was not pruned after re-accepting MFA: {re_eval}",
        )

    # ------------------------------------------------------------------
    # 6. Not Applicable (N/A) Lifecycle, Mixed N/A+Decline, Reopen & Promotion Sync
    # ------------------------------------------------------------------

    def test_06_not_applicable_lifecycle_and_promotion_sync(self) -> None:
        """Verify N/A labeling, zero risk raising, mixed N/A+Decline ratio, reopening, and promotion RA sync."""
        app_name = "E2E-SbD-NotApplicable"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        ca_id = created["compliance_assessment_id"]
        _answer_profiling(ca_id, conf_tier=3, avail_tier=3, delivery="c1", exposure="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        prov = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30))
        by_urn = {c["reference_control_urn"]: c for c in prov["controls"]}

        # 6a. Marking N/A without justification must fail
        sso_id = by_urn["urn:intuitem:risk:control:appsec:centralized_identity_sso"]["id"]
        mfa_id = by_urn["urn:intuitem:risk:control:appsec:enforce_mfa_and_strong_auth"]["id"]
        enc_id = by_urn["urn:intuitem:risk:control:appsec:encrypt_data_at_rest"]["id"]

        bad_na = mgr.update_design_control_commitments(app_name, control_ids=[sso_id], not_applicable=True)
        self.assertEqual(bad_na["failed_count"], 1, "Marking N/A without justification must fail")

        # 6b. Mark SSO as N/A with justification -> no Risk Scenario raised
        ok_na = mgr.update_design_control_commitments(
            app_name,
            control_ids=[sso_id],
            not_applicable=True,
            commitment_notes="Headless batch worker with no human login.",
        )
        self.assertEqual(ok_na["failed_count"], 0, f"N/A update failed: {ok_na['errors']}")
        eval_na = mgr.evaluate_design_phase_controls(app_name)
        self.assertEqual(eval_na["not_applicable_count"], 1)
        self.assertEqual(eval_na["declined_count"], 0)
        self.assertEqual(eval_na["risk_scenarios_created"], [], "N/A control must NEVER raise a Risk Scenario")

        # 6c. Mixed N/A + Decline on authentication_and_mfa (SSO=N/A, MFA=Declined)
        # Denominator excludes N/A -> 1/1 = 100% -> Full Decline (L4), NOT partial (L3)!
        dec_mfa = mgr.update_design_control_commitments(
            app_name,
            control_ids=[mfa_id],
            commitment_state="declined",
            commitment_notes="MFA explicitly declined for API key flow.",
        )
        self.assertEqual(dec_mfa["failed_count"], 0)
        self.assertIn("Account takeover via weak authentication", dec_mfa["evaluation"]["risk_scenarios_created"])
        self.assertNotIn(
            "Account takeover via weak authentication",
            dec_mfa["evaluation"]["partial_decline_scenarios"],
            "With SSO=N/A and MFA=Declined, ratio is 1/1 (Full Decline L4), NOT partial!",
        )

        # 6d. Re-open SSO from N/A -> label removed, [N/A] prefix stripped, returns to to_do
        reopen_na = mgr.update_design_control_commitments(
            app_name,
            control_ids=[sso_id],
            not_applicable=False,
            commitment_state="committed",
            eta=_iso_offset(30),
        )
        self.assertEqual(reopen_na["failed_count"], 0, f"Reopening N/A failed: {reopen_na['errors']}")
        sso_live = utils.get_return(f"/api/applied-controls/{sso_id}/")
        lbl_names = [
            str(l.get("str") or l.get("label") or l.get("name") or "").lower()
            for l in (sso_live.get("filtering_labels") or [])
            if isinstance(l, dict)
        ]
        self.assertNotIn("not_applicable", lbl_names, "Reopening N/A control must remove not_applicable label")
        self.assertFalse(
            str(sso_live.get("observation") or "").lower().startswith("[n/a]"),
            f"Reopening N/A control must strip [N/A] prefix from observation: {sso_live.get('observation')}",
        )

        # 6e. Mark single-control requirement (encrypt_data_at_rest) N/A, fix MFA & activate rest, promote -> RA synced!
        mgr.update_design_control_commitments(
            app_name,
            control_ids=[enc_id],
            not_applicable=True,
            commitment_notes="Stateless calculator storing zero persistent data.",
        )
        mgr.update_design_control_commitments(
            app_name,
            control_ids=[mfa_id],
            commitment_state="committed",
            eta=_iso_offset(30),
        )
        mgr.evaluate_design_phase_controls(app_name)
        mgr.update_design_control_commitments(app_name, commitment_state="committed", eta=_iso_offset(30))
        mgr.update_design_control_commitments(app_name, commitment_state="fulfilled")

        promo = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).promote_to_production(app_name, activate_tracks=True)
        self.assertTrue(promo["promoted"], f"Promotion with N/A control failed: {promo}")
        enc_ra = _live_get_ra_by_ref(ca_id, "data_at_rest")
        self.assertIsNotNone(enc_ra, "RA 'data_at_rest' not found after promotion")
        self.assertEqual(
            enc_ra.get("result"),
            "not_applicable",
            f"Expected RA 'data_at_rest' to be synced to result='not_applicable' upon promotion, got {enc_ra.get('result')}",
        )

    # ------------------------------------------------------------------
    # 7. Tiered Go-Live Gate: Conditional, Strict, Overdue & Boundaries
    # ------------------------------------------------------------------

    def test_07_tiered_go_live_conditional_strict_and_boundaries(self) -> None:
        """Exhaustively test Conditional Go-Live boundaries (90d vs 91d, due today vs overdue, P2 vs P3/P4, strict, no ETA)."""
        app_name = "E2E-SbD-TieredGate"
        ref_today = date.today()
        ref_iso = ref_today.isoformat()

        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        # Impact 1 Conf + Impact 1 Avail -> all controls default to P4!
        _answer_profiling(created["compliance_assessment_id"], conf_tier=1, avail_tier=1, delivery="c3", saas_certified="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        prov = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30, ref_today))
        open_ctrls = [c for c in prov["controls"] if c["status"] != "active"]
        self.assertGreaterEqual(len(open_ctrls), 2)

        # Pick 1 canary control to vary across boundaries; fulfill all others
        canary_id = open_ctrls[0]["id"]
        other_ids = [c["id"] for c in open_ctrls[1:]]

        # 7a. Canary P4 UNCOMMITTED (in_negotiation) with ETA +30d -> BLOCKED
        mgr.update_design_control_commitments(app_name, control_ids=other_ids, commitment_state="committed", eta=_iso_offset(30, ref_today))
        mgr.update_design_control_commitments(app_name, control_ids=other_ids, commitment_state="fulfilled")
        g2_uncomm = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name, as_of_date=ref_iso)
        self.assertFalse(g2_uncomm["ready"])
        self.assertEqual(g2_uncomm["gate_status"], "blocked")

        # 7b. Canary P4 COMMITTED with ETA = +90d (exact max boundary) -> CONDITIONAL GO-LIVE
        mgr.update_design_control_commitments(app_name, control_ids=[canary_id], commitment_state="committed", eta=_iso_offset(90, ref_today))
        g2_90 = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name, as_of_date=ref_iso, conditional_max_eta_days=90)
        self.assertTrue(g2_90["ready"], f"P4 committed at exact 90d boundary should be conditional: {g2_90['blockers']}")
        self.assertEqual(g2_90["gate_status"], "conditional")
        self.assertTrue(g2_90["conditional_go_live"])

        # 7c. Same state with strict=True -> BLOCKED
        g2_strict = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name, as_of_date=ref_iso, strict=True)
        self.assertFalse(g2_strict["ready"])
        self.assertEqual(g2_strict["gate_status"], "blocked")

        # 7d. Canary P4 COMMITTED with ETA = +91d (1 day past boundary) -> BLOCKED
        utils.get_return(f"/api/applied-controls/{canary_id}/", method="PATCH", payload={"eta": _iso_offset(91, ref_today)})
        g2_91 = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name, as_of_date=ref_iso, conditional_max_eta_days=90)
        self.assertFalse(g2_91["ready"], "ETA 91 days out must be blocked when max is 90")

        # 7e. Canary P4 COMMITTED with ETA = today (0 days) -> NOT overdue, CONDITIONAL
        utils.get_return(f"/api/applied-controls/{canary_id}/", method="PATCH", payload={"eta": ref_iso})
        g2_today = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name, as_of_date=ref_iso)
        self.assertEqual(g2_today["overdue_count"], 0, "Control due today must not be overdue")
        self.assertEqual(g2_today["gate_status"], "conditional")

        # 7f. Canary P4 COMMITTED with ETA = yesterday (-1 day) -> OVERDUE & BLOCKED
        utils.get_return(f"/api/applied-controls/{canary_id}/", method="PATCH", payload={"eta": _iso_offset(-1, ref_today)})
        g2_overdue = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name, as_of_date=ref_iso)
        self.assertFalse(g2_overdue["ready"])
        self.assertEqual(g2_overdue["overdue_count"], 1)

        # 7g. Canary P4 COMMITTED with ETA = None (cleared) -> Gate 1 vs Gate 2 commitment_ready consistency!
        utils.get_return(f"/api/applied-controls/{canary_id}/", method="PATCH", payload={"eta": None})
        g1_no_eta = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).get_design_commitments(app_name, as_of_date=ref_iso)
        g2_no_eta = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name, as_of_date=ref_iso)
        self.assertFalse(g1_no_eta["commitment_ready"], "Gate 1 must block committed control missing ETA")
        self.assertEqual(
            g2_no_eta["commitment_ready"],
            g1_no_eta["commitment_ready"],
            f"GATE 1 / GATE 2 INCONSISTENCY: get_design_commitments says commitment_ready={g1_no_eta['commitment_ready']} "
            f"but check_go_live_readiness says commitment_ready={g2_no_eta['commitment_ready']} for committed control with ETA=None!",
        )

        # 7h. Canary elevated to P2 with valid ETA +10d -> HARD BLOCKER
        utils.get_return(f"/api/applied-controls/{canary_id}/", method="PATCH", payload={"priority": 2, "eta": _iso_offset(10, ref_today)})
        g2_p2 = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name, as_of_date=ref_iso)
        self.assertFalse(g2_p2["ready"], "Open P2 control must always be a hard blocker")

        # 7i. Canary unprioritized (priority=None) with valid ETA +10d -> HARD BLOCKER
        utils.get_return(f"/api/applied-controls/{canary_id}/", method="PATCH", payload={"priority": None, "eta": _iso_offset(10, ref_today)})
        g2_unprio = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name, as_of_date=ref_iso)
        self.assertFalse(g2_unprio["ready"], "Unprioritized open control must be a hard blocker")

        # 7j. Restore Canary to P4 with ETA +30d -> Conditional Go-Live promotion succeeds without force!
        utils.get_return(f"/api/applied-controls/{canary_id}/", method="PATCH", payload={"priority": 4, "eta": _iso_offset(30, ref_today)})
        promo_cond = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).promote_to_production(app_name, as_of_date=ref_iso)
        self.assertTrue(promo_cond["promoted"], f"Conditional Go-Live promotion should succeed without force: {promo_cond}")
        self.assertTrue(promo_cond["conditional_go_live"])

    # ------------------------------------------------------------------
    # 8. ETA Slippage Drift, Reopen Count & Asset Lifecycle Rollback
    # ------------------------------------------------------------------

    def test_08_eta_slippage_reopen_and_asset_lifecycle_rollback(self) -> None:
        """Verify committed_eta lock, ETA slippage detection, reopen counter, and asset stage rollback."""
        app_name = "E2E-SbD-SlippageReopen"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        asset_id = created["asset_id"]
        _answer_profiling(created["compliance_assessment_id"], conf_tier=2, avail_tier=2, delivery="c3", saas_certified="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        prov = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30))
        open_ctrls = [c for c in prov["controls"] if c["status"] != "active"]
        target_id = open_ctrls[0]["id"]

        # Commit all at +30d -> Asset moves to implementing
        mgr.update_design_control_commitments(app_name, commitment_state="committed", eta=_iso_offset(30))
        g1 = mgr.get_design_commitments(app_name)
        target_entry = next(c for c in g1["controls"] if c["id"] == target_id)
        self.assertEqual(target_entry["committed_eta"], _iso_offset(30))
        self.assertFalse(target_entry["eta_slipped"])

        # Slip ETA from +30d -> +75d
        utils.get_return(f"/api/applied-controls/{target_id}/", method="PATCH", payload={"eta": _iso_offset(75)})
        g1_slip = mgr.get_design_commitments(app_name)
        g2_slip = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name)
        self.assertEqual(g1_slip["eta_slipped_count"], 1, "Gate 1 must detect ETA slippage")
        self.assertEqual(g2_slip["eta_slipped_count"], 1, "Gate 2 must detect ETA slippage")
        slipped_entry = next(c for c in g1_slip["controls"] if c["id"] == target_id)
        self.assertEqual(slipped_entry["committed_eta"], _iso_offset(30), "committed_eta baseline must remain locked")

        # Reopen without note must return friendly aNoteIsRequiredForThisTransition error
        reopen_no_note = mgr.update_design_control_commitments(
            app_name, control_ids=[target_id], commitment_state="in_negotiation"
        )
        self.assertEqual(reopen_no_note["failed_count"], 1, "Reopening without note should be rejected by CISO Assistant")
        self.assertEqual(
            reopen_no_note["errors"][0].get("error_code"),
            "aNoteIsRequiredForThisTransition",
            f"Expected translated aNoteIsRequiredForThisTransition error, got: {reopen_no_note['errors']}",
        )

        # Reopen target control back to in_negotiation WITH written rationale
        reopen = mgr.update_design_control_commitments(
            app_name,
            control_ids=[target_id],
            commitment_state="in_negotiation",
            commitment_notes="Architecture changed during design review; re-negotiating delivery ETA.",
        )
        self.assertEqual(reopen["failed_count"], 0, f"Reopen with note failed: {reopen['errors']}")
        g1_reopen = mgr.get_design_commitments(app_name)
        reopened_entry = next(c for c in g1_reopen["controls"] if c["id"] == target_id)
        self.assertGreaterEqual(
            reopened_entry["commitment_reopen_count"],
            1,
            f"Expected commitment_reopen_count >= 1 after reopening, got {reopened_entry}",
        )
        # Check Asset lifecycle rollback consistency vs expected_asset_lifecycle_stage
        g2_reopen = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name)
        asset_live = utils.get_return(f"/api/assets/{asset_id}/")
        actual_stage = asset_live.get("lifecycle_stage")
        actual_stage_name = actual_stage.get("name") if isinstance(actual_stage, dict) else actual_stage
        self.assertEqual(
            str(actual_stage_name).lower(),
            str(g2_reopen["expected_asset_lifecycle_stage"]).lower(),
            f"ASSET LIFECYCLE INCONSISTENCY: After reopening a control to in_negotiation (no engineering controls in_progress), "
            f"actual Asset lifecycle_stage is '{actual_stage_name}' while check_go_live_readiness expects "
            f"'{g2_reopen['expected_asset_lifecycle_stage']}' (likely blocked by auto-completed profiling controls having status='active'!).",
        )

    # ------------------------------------------------------------------
    # 9. Governance Modes Matrix & Live Four-Eyes SoD Verification
    # ------------------------------------------------------------------

    def test_09_governance_modes_and_four_eyes_sod(self) -> None:
        """Verify solo_status zero-commitment flow AND two_user native Four-Eyes SoD enforcement."""
        # 9a. solo_status mode
        app_status = "E2E-SbD-SoloStatus"
        c_st = self._create_sbd_app(
            app_status,
            user_email=self.pm_email,
            control_owner_email=self.pm_email,
            governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS,
        )
        _answer_profiling(c_st["compliance_assessment_id"], conf_tier=2, avail_tier=2, delivery="c3", saas_certified="c1")

        mgr_st = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        prov_st = mgr_st.provision_design_phase_controls(app_status, owner_email=self.pm_email)  # no ETA yet
        for ctrl in prov_st["controls"]:
            self.assertEqual(ctrl["commitment_state"], "--", "solo_status must leave commitment_state as '--'")

        # Missing ETA blocks Gate 1 in solo_status
        g1_no_eta = mgr_st.get_design_commitments(app_status)
        self.assertFalse(g1_no_eta["commitment_ready"])
        self.assertGreater(g1_no_eta["uncommitted_count"], 0)

        # Adding ETA passes Gate 1 while keeping commitment_state='--' and PM as owner
        upd_eta = mgr_st.update_design_control_commitments(app_status, eta=_iso_offset(45))
        self.assertEqual(upd_eta["failed_count"], 0)
        self.assertTrue(upd_eta["commitment_summary"]["commitment_ready"])
        for ctrl in upd_eta["commitment_summary"]["controls"]:
            self.assertEqual(ctrl["commitment_state"], "--")

        # Fulfilling in solo_status closes via status='active' with zero SoD errors even though PM is owner
        close_st = mgr_st.update_design_control_commitments(app_status, commitment_state="fulfilled")
        self.assertEqual(close_st["failed_count"], 0)

        # 9b. two_user mode — probe live Four-Eyes SoD rules
        app_sod = "E2E-SbD-TwoUserSoD"
        c_sod = self._create_sbd_app(
            app_sod,
            user_email=self.admin_email,
            control_owner_email=self.admin_email,
            governance_mode=SBD_GOVERNANCE_MODE_TWO_USER,
        )
        _answer_profiling(c_sod["compliance_assessment_id"], conf_tier=2, avail_tier=2, delivery="c3", saas_certified="c1")

        mgr_sod = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_TWO_USER)
        prov_sod = mgr_sod.provision_design_phase_controls(app_sod, eta=_iso_offset(30), owner_email=self.admin_email)
        open_sod = [c for c in prov_sod["controls"] if c["status"] != "active"]
        self.assertGreaterEqual(len(open_sod), 2)
        c_same_owner = open_sod[0]["id"]
        c_diff_owner = open_sod[1]["id"]

        # When API token user (admin) IS the owner: commit succeeds, then self-fulfill must trigger Four-Eyes SoD!
        comm_self = mgr_sod.update_design_control_commitments(
            app_sod, control_ids=[c_same_owner], commitment_state="committed", eta=_iso_offset(30)
        )
        self.assertEqual(comm_self["failed_count"], 0, f"Owner commit failed: {comm_self['errors']}")

        fulfill_self = mgr_sod.update_design_control_commitments(
            app_sod, control_ids=[c_same_owner], commitment_state="fulfilled"
        )
        self.assertEqual(
            fulfill_self["failed_count"],
            1,
            f"Expected Four-Eyes SoD to block accountable owner from closing own commitment, got: {fulfill_self}",
        )
        self.assertEqual(
            fulfill_self["errors"][0].get("error_code"),
            "theAccountableActorCannotCloseTheirOwnCommitment",
            f"Unexpected SoD error formatting: {fulfill_self['errors']}",
        )

        # When control is owned by PM (different from API token user): admin trying to commit must trigger SoD
        assign_pm = mgr_sod.update_design_control_commitments(
            app_sod, control_ids=[c_diff_owner], owner_email=self.pm_email
        )
        self.assertEqual(assign_pm["failed_count"], 0, f"Assigning PM owner failed: {assign_pm['errors']}")
        comm_non_owner = mgr_sod.update_design_control_commitments(
            app_sod, control_ids=[c_diff_owner], commitment_state="committed", eta=_iso_offset(30)
        )
        # Verify whether live server enforces onlyTheAccountableActorCanCommit (or allows superuser)
        if comm_non_owner["failed_count"] > 0:
            self.assertIn(
                comm_non_owner["errors"][0].get("error_code"),
                ("onlyTheAccountableActorCanCommit", None),
            )

    # ------------------------------------------------------------------
    # 10. Delivery Models & 3-Way Network Exposure Variants
    # ------------------------------------------------------------------

    def test_10_delivery_models_cots_saas_and_3way_exposure(self) -> None:
        """Verify COTS + Internal-Internet-Exposed (c3), SaaS Certified, and SaaS Uncertified tracks & carryover."""
        # 10a. COTS + Internal Internet-Exposed (WFH / Contractors -> internal_internet_exposed)
        app_cots = "E2E-SbD-COTS-WFH"
        c_cots = self._create_sbd_app(app_cots, governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        _answer_profiling(c_cots["compliance_assessment_id"], conf_tier=3, avail_tier=2, delivery="c2", exposure="c3")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        p_cots = mgr.provision_design_phase_controls(app_cots, eta=_iso_offset(30))
        self.assertEqual(
            set(p_cots["implementation_groups"]),
            {"info", "baseline", "cots_app", "infra", "internal_internet_exposed"},
        )
        self.assertEqual(
            p_cots["skipped_count"],
            0,
            f"COTS provisioning skipped controls (likely live framework v77 vs local v78 drift!): {p_cots['skipped']}",
        )
        mgr.update_design_control_commitments(app_cots, status="active")
        promo_cots = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_STATUS).promote_to_production(app_cots, activate_tracks=True)
        self.assertTrue(promo_cots["promoted"])
        self.assertEqual(
            promo_cots["carried_over_answers"].get("urn:intuitem:risk:req_node:appsec:hosting:q1"),
            "urn:intuitem:risk:req_node:appsec:hosting:q1:c2",
        )
        self.assertEqual(
            promo_cots["carried_over_answers"].get("urn:intuitem:risk:req_node:appsec:hosting:q2"),
            "urn:intuitem:risk:req_node:appsec:hosting:q2:c3",
        )

        # 10b. SaaS Uncertified (design_hosting:q1=c3, q3=c2)
        app_saas_u = "E2E-SbD-SaaS-Uncert"
        c_su = self._create_sbd_app(app_saas_u, governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        _answer_profiling(c_su["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c3", exposure=None, saas_certified="c2")

        p_su = mgr.provision_design_phase_controls(app_saas_u, eta=_iso_offset(30))
        self.assertEqual(set(p_su["implementation_groups"]), {"info", "baseline", "saas_app", "saas_uncertified"})
        self.assertEqual(
            p_su["skipped_count"],
            0,
            f"SaaS Uncertified provisioning skipped controls (likely live v77 vs v78 drift!): {p_su['skipped']}",
        )
        mgr.update_design_control_commitments(app_saas_u, status="active")
        promo_su = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_STATUS).promote_to_production(app_saas_u, activate_tracks=True)
        self.assertTrue(promo_su["promoted"])
        self.assertNotIn("urn:intuitem:risk:req_node:appsec:hosting:q2", promo_su["carried_over_answers"])
        self.assertIn("saas_uncertified", [g.lower() for g in promo_su["selected_implementation_groups"]])

    # ------------------------------------------------------------------
    # 11. Late Profiling & Idempotent Re-Provisioning
    # ------------------------------------------------------------------

    def test_11_late_profiling_reprovisioning_and_status_preservation(self) -> None:
        """Re-running provision after late profiling must auto-complete classification controls while preserving statuses."""
        app_name = "E2E-SbD-LateProfile"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        ca_id = created["compliance_assessment_id"]

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        # Provision BEFORE answering data_classification / availability_classification
        p1 = mgr.provision_design_phase_controls(
            app_name,
            implementation_groups=["info", "baseline", "saas_app"],
            eta=_iso_offset(40),
        )
        by_urn = {c["reference_control_urn"]: c for c in p1["controls"]}
        dc_id = by_urn["urn:intuitem:risk:control:appsec:identify_data_classification"]["id"]
        ac_id = by_urn["urn:intuitem:risk:control:appsec:identify_availability_classification"]["id"]
        self.assertEqual(by_urn["urn:intuitem:risk:control:appsec:identify_data_classification"]["status"], "to_do")
        self.assertEqual(by_urn["urn:intuitem:risk:control:appsec:identify_availability_classification"]["status"], "to_do")

        # Customize another control's status to in_progress
        other_ctrl = next(c for c in p1["controls"] if c["id"] not in (dc_id, ac_id))
        utils.get_return(f"/api/applied-controls/{other_ctrl['id']}/", method="PATCH", payload={"status": "in_progress"})

        # Now answer profiling & re-run provision_design_phase_controls
        _answer_profiling(ca_id, conf_tier=3, avail_tier=3, delivery="c3", saas_certified="c1")
        p2 = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(40))
        self.assertEqual(p2["created_count"], 0, "Idempotent re-provisioning must not duplicate controls")
        by_id_2 = {c["id"]: c for c in p2["controls"]}
        self.assertEqual(by_id_2[other_ctrl["id"]]["status"], "in_progress", "Existing in_progress status must be preserved")
        self.assertEqual(
            by_id_2[dc_id]["status"],
            "active",
            f"Late profiling should auto-complete identify_data_classification to active, got {by_id_2[dc_id]}",
        )
        self.assertEqual(
            by_id_2[ac_id]["status"],
            "active",
            f"Late profiling should auto-complete identify_availability_classification to active, got {by_id_2[ac_id]}",
        )

    # ------------------------------------------------------------------
    # 12. Forced Promotion & Double-Promotion Idempotency
    # ------------------------------------------------------------------

    def test_12_forced_promotion_and_double_promotion_edge_cases(self) -> None:
        """Verify blocked refusal, forced override audit note, and safe double-promotion behavior."""
        app_name = "E2E-SbD-ForceDouble"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        ca_id = created["compliance_assessment_id"]
        _answer_profiling(ca_id, conf_tier=4, avail_tier=4, delivery="c1", exposure="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        mgr.provision_design_phase_controls(app_name, eta=_iso_offset(45))

        # Refused when force=False
        refused = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).promote_to_production(app_name, force=False)
        self.assertFalse(refused["promoted"])
        self.assertTrue(refused["blocked"])
        self.assertGreater(len(refused["readiness"]["blockers"]), 0)

        # Forced promotion succeeds and logs forced override
        forced = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).promote_to_production(app_name, force=True, activate_tracks=True)
        self.assertTrue(forced["promoted"])
        self.assertTrue(forced["forced"])
        lc_ra = _live_get_ra_by_ref(ca_id, "application_lifecycle")
        self.assertIn("forced override", str(lc_ra.get("observation") or "").lower())

        # Second check_go_live_readiness must warn app is already Existing app
        g2_post = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name)
        self.assertFalse(g2_post["is_pre_production"])
        self.assertTrue(any("already" in w.lower() for w in g2_post["warnings"]))

    # ------------------------------------------------------------------
    # 13. Web UI REST API End-to-End Parity
    # ------------------------------------------------------------------

    def test_13_web_ui_rest_api_sbd_parity(self) -> None:
        """Exercise the Flask Web UI SbD REST endpoints end-to-end against the live CISO Assistant backend."""
        from web.app import create_app

        flask_app = create_app()
        client = flask_app.test_client()

        def _wait_task(task_id: str, timeout: float = 45.0) -> dict[str, Any]:
            deadline = time.time() + timeout
            while time.time() < deadline:
                resp = client.get(f"/api/tasks/{task_id}")
                self.assertEqual(resp.status_code, 200)
                body = resp.get_json()
                if body.get("status") in ("completed", "failed"):
                    return body
                time.sleep(0.4)
            raise AssertionError(f"Async Web UI task {task_id} timed out after {timeout}s")

        app_name = "E2E-SbD-WebAPI"
        self.created_apps.append(app_name)

        # Set governance mode via API
        r_mode = client.post("/api/sbd-governance-mode", json={"governance_mode": "solo_hybrid"})
        self.assertEqual(r_mode.status_code, 200)
        self.assertEqual(r_mode.get_json()["governance_mode"], "solo_hybrid")

        # Create audit via API
        r_audit = client.post(
            "/api/audit-demo",
            json={
                "app_name": app_name,
                "user_email": self.admin_email,
                "control_owner_email": self.admin_email,
                "framework": "appsec",
                "domain": E2E_DOMAIN_NAME,
                "implementation_groups": ["info", "new_app"],
            },
        )
        self.assertEqual(r_audit.status_code, 200)
        t_audit = _wait_task(r_audit.get_json()["task_id"])
        self.assertEqual(t_audit["status"], "completed", f"Web API audit-demo failed: {t_audit}")
        ca_id = (t_audit.get("result") or {}).get("compliance_assessment_id")
        self.assertTrue(ca_id)

        _answer_profiling(ca_id, conf_tier=2, avail_tier=2, delivery="c3", saas_certified="c1")

        # Provision controls via API
        r_prov = client.post("/api/design-controls", json={"app_name": app_name, "eta": _iso_offset(30)})
        self.assertEqual(r_prov.status_code, 200)
        t_prov = _wait_task(r_prov.get_json()["task_id"])
        self.assertEqual(t_prov["status"], "completed", f"Web API design-controls failed: {t_prov}")

        # GET Gate 1 & Gate 2 via API
        r_g1 = client.get(f"/api/design-commitments/{app_name}")
        self.assertEqual(r_g1.status_code, 200)
        g1 = r_g1.get_json()
        self.assertFalse(g1["commitment_ready"])

        # Commit via API
        r_comm = client.post(
            "/api/design-commitments",
            json={"app_name": app_name, "commitment_state": "committed", "eta": _iso_offset(30)},
        )
        self.assertEqual(r_comm.status_code, 200)
        self.assertEqual(r_comm.get_json()["failed_count"], 0)

        # Immediately check GET /api/go-live-readiness/<app> (also exercises singleton cache parity!)
        r_g2 = client.get(f"/api/go-live-readiness/{app_name}")
        self.assertEqual(r_g2.status_code, 200)
        g2 = r_g2.get_json()
        self.assertTrue(
            g2["commitment_ready"],
            f"Web API GET /api/go-live-readiness returned STALE commitment_ready=False right after POST /api/design-commitments! {g2['blockers']}",
        )
        self.assertEqual(g2["gate_status"], "conditional", f"P3 committed within 30d should be conditional, got {g2['gate_status']} ({g2['blockers']})")

        # Promote via API (Conditional Go-Live)
        r_promo = client.post("/api/promote-to-production", json={"app_name": app_name, "activate_tracks": True})
        self.assertEqual(r_promo.status_code, 200)
        t_promo = _wait_task(r_promo.get_json()["task_id"])
        self.assertEqual(t_promo["status"], "completed", f"Web API promote failed: {t_promo}")
        self.assertTrue((t_promo.get("result") or {}).get("promoted"))
        promo_igs = [str(g).strip().lower() for g in ((t_promo.get("result") or {}).get("selected_implementation_groups") or [])]
        self.assertNotIn("new_app", promo_igs)
        self.assertNotIn("new application profiling (to be built)", promo_igs)
        self.assertIn("existing_app", promo_igs)

    # ------------------------------------------------------------------
    # 14. Pre-Production Finding Suppression (c_planned vs explicit No)
    # ------------------------------------------------------------------

    def test_14_pre_production_planned_finding_suppression(self) -> None:
        """On a 'To be built' app, c_planned-only gaps must NOT raise Audit Findings, while explicit 'No' MUST."""
        app_name = "E2E-SbD-FindingSuppress"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        ca_id = created["compliance_assessment_id"]
        _answer_profiling(ca_id, conf_tier=3, avail_tier=3, delivery="c1", exposure="c1")

        # Activate baseline + infra so we can answer 2 requirements:
        # 1) data_in_transit -> c_planned (should be SUPPRESSED)
        # 2) stakeholder_identification -> explicit 'No' (should RAISE a finding)
        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        mgr.add_audit_implementation_groups(app_name, ["baseline", "infra"])

        # Find exact c_planned choice URN for data_in_transit from YML/appsec.yml
        with open(APPSEC_YAML, encoding="utf-8") as fp:
            y = yaml.safe_load(fp)
        nodes_by_ref = {
            n.get("ref_id"): n
            for n in y["objects"]["framework"]["requirement_nodes"]
            if isinstance(n, dict) and n.get("ref_id")
        }
        eit_node = nodes_by_ref["data_in_transit"]
        eit_planned_answers = {}
        for q_urn, q_cfg in (eit_node.get("questions") or {}).items():
            planned_choice = next(
                (c["urn"] for c in (q_cfg.get("choices") or []) if str(c.get("urn", "")).endswith(":c_planned")),
                None,
            )
            if planned_choice:
                eit_planned_answers[q_urn] = planned_choice
        self.assertTrue(eit_planned_answers, "Could not find c_planned choices on data_in_transit")

        _patch_ra_answers(ca_id, "data_in_transit", eit_planned_answers, result="partially_compliant")
        _patch_ra_answers(
            ca_id,
            "stakeholder_identification",
            {
                "urn:intuitem:risk:req_node:appsec:stakeholder_identification:q1": "urn:intuitem:risk:req_node:appsec:stakeholder_identification:q1:c2",
                "urn:intuitem:risk:req_node:appsec:stakeholder_identification:q2": "urn:intuitem:risk:req_node:appsec:stakeholder_identification:q2:c2",
                "urn:intuitem:risk:req_node:appsec:stakeholder_identification:q3": "urn:intuitem:risk:req_node:appsec:stakeholder_identification:q3:c2",
                "urn:intuitem:risk:req_node:appsec:stakeholder_identification:q4": "urn:intuitem:risk:req_node:appsec:stakeholder_identification:q4:c2",
            },
            result="non_compliant",
        )

        # Generate findings via orchestrator
        data = mgr._init_data(force_reload=True)
        ca_dict = data["compliance_assessment_dict"]
        ca_dict.create_findings_assessments(
            findings_assessment_dict=data["findings_assessment_dict"],
            finding_dict=data["finding_dict"],
            asset_dict=data["asset_dict"],
            compliance_assessment_id=ca_id,
        )

        all_findings = utils.get_all_results("/api/findings/", force_reload=True)
        # Filter findings belonging to this app's findings assessment
        fas = [
            fa for fa in utils.get_all_results("/api/findings-assessments/", force_reload=True)
            if app_name in str(fa.get("name") or "")
        ]
        fa_ids = {fa["id"] for fa in fas}
        app_findings = [
            f for f in all_findings
            if (f.get("findings_assessment", {}).get("id") if isinstance(f.get("findings_assessment"), dict) else f.get("findings_assessment")) in fa_ids
        ]
        finding_names = [f.get("name", "") for f in app_findings]
        self.assertTrue(
            any("stakeholder" in n.lower() for n in finding_names),
            f"Explicit 'No' on stakeholder_identification should have generated a Finding; got: {finding_names}",
        )
        self.assertFalse(
            any("transit" in n.lower() or "encryption in transit" in n.lower() for n in finding_names),
            f"FINDING SUPPRESSION BUG: c_planned-only gap on encryption_in_transit generated a false-positive Finding: {finding_names}",
        )

    # ------------------------------------------------------------------
    # 15. Reference YAML Profile Import (app_appsec_new_design) E2E
    # ------------------------------------------------------------------

    def test_15_yaml_profile_app_appsec_new_design_e2e(self) -> None:
        """Importing test_data/app_appsec_new_design.yml must land cleanly in pre-production ('To be built' / planned)."""
        app_name = "App-AppSec-New-Design"
        self.created_apps.append(app_name)

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        res = mgr.create_example_application("app_appsec_new_design", domain_name=E2E_DOMAIN_NAME)
        self.assertTrue(res.get("compliance_assessment_id"), f"Failed to import app_appsec_new_design: {res}")

        g2 = self._new_manager(SBD_GOVERNANCE_MODE_SOLO_HYBRID).check_go_live_readiness(app_name)
        self.assertTrue(
            g2["is_pre_production"],
            f"YAML PROFILE BUG: Imported 'app_appsec_new_design' was NOT recognized as pre-production ('To be built')! "
            f"lifecycle_stage={g2['lifecycle_stage']}, selected_igs={g2['selected_implementation_groups']} "
            "(likely test_data/app_appsec_new_design.yml still references old 'application_description' instead of 'application_lifecycle'!).",
        )
        self.assertEqual(
            str(g2.get("asset_lifecycle_stage") or "").lower(),
            "planned",
            f"Expected imported greenfield app asset stage 'planned', got '{g2.get('asset_lifecycle_stage')}'",
        )

    # ------------------------------------------------------------------
    # 16. Auto-Created Risk Assessment Folder / Domain Integrity
    # ------------------------------------------------------------------

    def test_16_risk_assessment_folder_and_perimeter_integrity(self) -> None:
        """Declining a control on a fresh SbD app (no prior Risk Assessment) must create a valid RA in the app's folder."""
        app_name = "E2E-SbD-RiskAssessFolder"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        perimeter_id = created["perimeter_id"]
        _answer_profiling(created["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c1", exposure="c1")

        # Verify no Risk Assessment exists yet
        ras_before = [
            r for r in utils.get_all_results("/api/risk-assessments/", force_reload=True)
            if (r.get("perimeter", {}).get("id") if isinstance(r.get("perimeter"), dict) else r.get("perimeter")) == perimeter_id
        ]
        self.assertEqual(ras_before, [])

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        prov = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30))
        enc = next(c for c in prov["controls"] if c["reference_control_urn"].endswith(":encrypt_data_at_rest"))

        dec = mgr.update_design_control_commitments(
            app_name,
            control_ids=[enc["id"]],
            commitment_state="declined",
            commitment_notes="Testing Risk Assessment auto-creation on fresh SbD app.",
        )
        self.assertEqual(dec["failed_count"], 0)
        self.assertTrue(
            dec["evaluation"] and len(dec["evaluation"]["risk_scenarios_created"]) >= 1,
            f"RISK ASSESSMENT CREATION BUG: evaluate_design_phase_controls failed to create Risk Assessment / Scenario "
            f"(check evaluate_design_phase_controls passing fw_id instead of folder_id as 'domain'!): {dec['evaluation']}",
        )

        # Verify the created Risk Assessment belongs to the app's perimeter & folder
        perim = utils.get_return(f"/api/perimeters/{perimeter_id}/")
        expected_folder_id = perim["folder"]["id"] if isinstance(perim.get("folder"), dict) else perim.get("folder")
        ras_after = [
            r for r in utils.get_all_results("/api/risk-assessments/", force_reload=True)
            if (r.get("perimeter", {}).get("id") if isinstance(r.get("perimeter"), dict) else r.get("perimeter")) == perimeter_id
        ]
        self.assertEqual(len(ras_after), 1, f"Expected exactly 1 Risk Assessment created, found {len(ras_after)}")
        ra_folder = ras_after[0].get("folder")
        ra_folder_id = ra_folder.get("id") if isinstance(ra_folder, dict) else ra_folder
        self.assertEqual(ra_folder_id, expected_folder_id)

    # ------------------------------------------------------------------
    # 17. Phantom risk_scenarios_removed & Impact/Residual Rescaling (1..4)
    # ------------------------------------------------------------------

    def test_17_evaluate_design_no_phantom_removed_and_impact_rescaling(self) -> None:
        """evaluate_design must NOT report non-existent scenarios as removed, and must rescale impact 2->4->1 cleanly."""
        app_name = "E2E-SbD-PhantomImpact"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        ca_id = created["compliance_assessment_id"]
        _answer_profiling(ca_id, conf_tier=2, avail_tier=2, delivery="c1", exposure="c1")

        def _extract_level(raw_val: Any) -> int | None:
            if isinstance(raw_val, dict):
                abbr = raw_val.get("abbreviation")
                if abbr is not None and str(abbr).isdigit():
                    return int(abbr)
                val = raw_val.get("value")
                if val is not None:
                    return int(val) + 1
                return None
            return int(raw_val) if raw_val is not None else None

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        prov = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30))
        enc = next(c for c in prov["controls"] if c["reference_control_urn"].endswith(":encrypt_data_at_rest"))

        # Decline 1 control on a brand-new app with ZERO pre-existing risk scenarios
        dec = mgr.update_design_control_commitments(
            app_name,
            control_ids=[enc["id"]],
            commitment_state="declined",
            commitment_notes="Testing phantom removed list and impact rescaling.",
        )
        self.assertEqual(dec["failed_count"], 0)
        ev1 = dec["evaluation"]
        self.assertEqual(
            ev1["risk_scenarios_removed"],
            [],
            f"PHANTOM PRUNE BUG: evaluate_design_phase_controls reported {len(ev1['risk_scenarios_removed'])} "
            f"non-existent scenarios as 'removed' (delete_risk_scenario returned True when not found!): "
            f"{ev1['risk_scenarios_removed'][:5]}",
        )

        # Verify initial impact == 2, proba == 4, residual_proba == 4
        sc_name = ev1["risk_scenarios_created"][0]
        sc = next(s for s in utils.get_all_results("/api/risk-scenarios/", force_reload=True) if s.get("name") == sc_name)
        sc_det = utils.get_return(f"/api/risk-scenarios/{sc['id']}/")
        self.assertEqual(_extract_level(sc_det.get("current_impact")), 2)
        self.assertEqual(_extract_level(sc_det.get("residual_impact")), 2)
        self.assertEqual(_extract_level(sc_det.get("current_proba")), 4)
        self.assertEqual(_extract_level(sc_det.get("residual_proba")), 4)

        # Escalate Data Classification from 2 -> 4 and re-evaluate
        _answer_profiling(ca_id, conf_tier=4, avail_tier=2, delivery="c1", exposure="c1")
        ev_up = mgr.evaluate_design_phase_controls(app_name)
        self.assertEqual(ev_up["risk_scenarios_removed"], [])
        sc_up = utils.get_return(f"/api/risk-scenarios/{sc['id']}/")
        self.assertEqual(_extract_level(sc_up.get("current_impact")), 4, f"Expected impact upgraded to 4, got {sc_up.get('current_impact')}")
        self.assertEqual(_extract_level(sc_up.get("residual_impact")), 4)

        # Downgrade Data Classification from 4 -> 1 (0-based API value 0!) and re-evaluate
        _answer_profiling(ca_id, conf_tier=1, avail_tier=1, delivery="c1", exposure="c1")
        mgr.evaluate_design_phase_controls(app_name)
        sc_down = utils.get_return(f"/api/risk-scenarios/{sc['id']}/")
        self.assertEqual(
            _extract_level(sc_down.get("current_impact")),
            1,
            f"0-BASED IMPACT BUG: Downgrading impact to 1 (API value 0) failed to update scenario: {sc_down.get('current_impact')}",
        )
        self.assertEqual(_extract_level(sc_down.get("residual_impact")), 1)

    # ------------------------------------------------------------------
    # 18. Pipeline create_risk_assessments Preserves Partial Decline & Treatment
    # ------------------------------------------------------------------

    def test_18_pipeline_create_risk_assessments_preserves_partial_decline_and_treatment(self) -> None:
        """Running pipeline create_risk_assessments on an SbD app must NOT delete partial-decline scenarios or wipe treatment='accept'."""
        app_name = "E2E-SbD-PipelineRisk"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        _answer_profiling(created["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c1", exposure="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        prov = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30))
        by_urn = {c["reference_control_urn"]: c for c in prov["controls"]}

        enc_id = by_urn["urn:intuitem:risk:control:appsec:encrypt_data_at_rest"]["id"]
        mfa_id = by_urn["urn:intuitem:risk:control:appsec:enforce_mfa_and_strong_auth"]["id"]

        # Full decline (encrypt_data_at_rest) + Partial decline (MFA declined, SSO stays to_do)
        mgr.update_design_control_commitments(
            app_name,
            control_ids=[enc_id, mfa_id],
            commitment_state="declined",
            commitment_notes="Testing pipeline interaction with full & partial declines.",
        )

        all_sc_before = utils.get_all_results("/api/risk-scenarios/", force_reload=True)
        enc_sc = next((s for s in all_sc_before if s.get("name") == "Exposure of unencrypted data at rest"), None)
        auth_sc = next((s for s in all_sc_before if s.get("name") == "Account takeover via weak authentication"), None)
        self.assertIsNotNone(enc_sc, "Full-decline scenario missing before pipeline")
        self.assertIsNotNone(auth_sc, "Partial-decline scenario missing before pipeline")

        # Mark full-decline scenario as accepted
        utils.get_return(f"/api/risk-scenarios/{enc_sc['id']}/", method="PATCH", payload={"treatment": "accept"})

        # Run ComplianceAssessmentDict.create_risk_assessments with AppSec FrameworkFile (exact pipeline risk pass)
        from classes.core.framework import FrameworkFile

        data = mgr._init_data(force_reload=True)
        data["compliance_assessment_dict"].create_risk_assessments(
            data["risk_assessment_dict"],
            data["risk_scenario_dict"],
            data["applied_control_dict"],
            data["asset_dict"],
            FrameworkFile(str(APPSEC_YAML)),
            data["compliance_assessment_dict"].requirement_assessments,
            data["risk_matrix_dict"],
            data["framework_dict"],
            vulnerability_dict=data["vulnerability_dict"],
            threat_dict=data["threat_dict"],
        )

        # Verify NO duplicate Risk Assessment or duplicate Risk Scenario was created on the perimeter!
        perim_ras = [
            r for r in utils.get_all_results("/api/risk-assessments/", force_reload=True)
            if (r.get("perimeter", {}).get("id") if isinstance(r.get("perimeter"), dict) else r.get("perimeter")) == created["perimeter_id"]
        ]
        self.assertEqual(
            len(perim_ras),
            1,
            f"DUPLICATE RISK ASSESSMENT BUG: create_risk_assessments() created a 2nd Risk Assessment on the same perimeter "
            f"instead of reusing evaluate_design's Risk Assessment: {[r.get('name') for r in perim_ras]}",
        )

        # Verify partial-decline scenario survived AND accepted treatment was preserved!
        all_sc_after = utils.get_all_results("/api/risk-scenarios/", force_reload=True)
        perim_ra_ids = {r["id"] for r in perim_ras}
        perim_scenarios = [
            s for s in all_sc_after
            if (s.get("risk_assessment", {}).get("id") if isinstance(s.get("risk_assessment"), dict) else s.get("risk_assessment")) in perim_ra_ids
        ]
        enc_copies = [s for s in perim_scenarios if s.get("name") == "Exposure of unencrypted data at rest"]
        self.assertEqual(
            len(enc_copies),
            1,
            f"DUPLICATE RISK SCENARIO BUG: Pipeline created {len(enc_copies)} copies of 'Exposure of unencrypted data at rest'!",
        )
        auth_after = next((s for s in perim_scenarios if s.get("name") == "Account takeover via weak authentication"), None)
        self.assertIsNotNone(
            auth_after,
            "PIPELINE PARTIAL-DECLINE BUG: ComplianceAssessmentDict.create_risk_assessments() DELETED the partial-decline "
            "Risk Scenario 'Account takeover via weak authentication' because is_design_declined ignored partial declines!",
        )
        enc_after = utils.get_return(f"/api/risk-scenarios/{enc_sc['id']}/")
        self.assertEqual(
            str(enc_after.get("treatment") or "").lower(),
            "accept",
            f"TREATMENT WIPE BUG: create_risk_assessments() reset treatment='accept' to '{enc_after.get('treatment')}'!",
        )

        # Re-running evaluate_design_phase_controls must also preserve treatment='accept'
        mgr.evaluate_design_phase_controls(app_name)
        enc_after_eval = utils.get_return(f"/api/risk-scenarios/{enc_sc['id']}/")
        self.assertEqual(
            str(enc_after_eval.get("treatment") or "").lower(),
            "accept",
            f"TREATMENT WIPE BUG: evaluate_design_phase_controls() reset treatment='accept' to '{enc_after_eval.get('treatment')}'!",
        )

    # ------------------------------------------------------------------
    # 19. Profiling Change: Architecture Expansion & Priority Escalation
    # ------------------------------------------------------------------

    def test_19_profiling_change_scope_expansion_and_priority_escalation(self) -> None:
        """Changing exposure (c1->c2) and escalating data classification (1->4) must add new controls AND escalate existing open priorities."""
        app_name = "E2E-SbD-ProfileChange"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        ca_id = created["compliance_assessment_id"]
        # Start low/internal -> all controls start at P4
        _answer_profiling(ca_id, conf_tier=1, avail_tier=1, delivery="c1", exposure="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        p1 = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30))
        self.assertNotIn("internet_facing", p1["implementation_groups"])
        enc_p1 = next(c for c in p1["controls"] if c["reference_control_urn"].endswith(":encrypt_data_at_rest"))
        self.assertEqual(enc_p1["priority"], 4, "Initial Impact 1 must produce P4")

        # Now change architecture to Internet-facing AND escalate Data Classification to Critical (4)!
        _answer_profiling(ca_id, conf_tier=4, avail_tier=1, delivery="c1", exposure="c2")
        p2 = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30))
        self.assertIn("internet_facing", p2["implementation_groups"])
        self.assertGreater(p2["created_count"], 0, "Scope expansion to internet_facing should provision new edge controls")

        # Existing open confidentiality control MUST be escalated from P4 -> P1 so it cannot bypass Conditional Go-Live!
        enc_live = utils.get_return(f"/api/applied-controls/{enc_p1['id']}/")
        raw_prio = enc_live.get("priority")
        norm_prio = int(str(raw_prio).strip().lstrip("Pp")) if raw_prio is not None else None
        self.assertEqual(
            norm_prio,
            1,
            f"STALE PRIORITY BUG: After escalating Data Classification from Impact 1 -> 4 and re-provisioning, "
            f"existing open control '{enc_live.get('name')}' stayed at priority P{norm_prio} (raw={raw_prio!r}) instead of P1 "
            "(allowing a Critical-data control to slip through Conditional Go-Live as P4!).",
        )

    # ------------------------------------------------------------------
    # 20. Web API Input Validation, ETA Clearing & Cross-App Isolation
    # ------------------------------------------------------------------

    def test_20_web_api_input_validation_eta_clearing_and_cross_app_isolation(self) -> None:
        """Test cross-app control_id rejection, ETA clearing via '', invalid query params (400 not 500), and 404 handling."""
        from web.app import create_app

        app_a = "E2E-SbD-WebIsoA"
        app_b = "E2E-SbD-WebIsoB"
        ca_a = self._create_sbd_app(app_a, governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        ca_b = self._create_sbd_app(app_b, governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        _answer_profiling(ca_a["compliance_assessment_id"], conf_tier=2, avail_tier=2, delivery="c3", saas_certified="c1")
        _answer_profiling(ca_b["compliance_assessment_id"], conf_tier=2, avail_tier=2, delivery="c3", saas_certified="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        pa = mgr.provision_design_phase_controls(app_a, eta=_iso_offset(30))
        pb = mgr.provision_design_phase_controls(app_b, eta=_iso_offset(30))
        ctrl_a = next(c for c in pa["controls"] if c["status"] != "active")
        ctrl_b = next(c for c in pb["controls"] if c["status"] != "active")

        client = create_app().test_client()
        client.post("/api/sbd-governance-mode", json={"governance_mode": "solo_status"})

        # 20a. Cross-app control_id must be rejected and NOT mutate App B
        r_cross = client.post(
            "/api/design-commitments",
            json={"app_name": app_a, "control_ids": [ctrl_b["id"]], "status": "active"},
        )
        self.assertEqual(r_cross.status_code, 200)
        cross_body = r_cross.get_json()
        self.assertEqual(cross_body["updated_count"], 0)
        self.assertEqual(cross_body["failed_count"], 1)
        b_live = utils.get_return(f"/api/applied-controls/{ctrl_b['id']}/")
        self.assertNotEqual(b_live.get("status"), "active", "Cross-app control update mutated sibling app!")

        # 20b. Clearing ETA via eta="" must succeed and set eta=None on live server
        r_clear = client.post(
            "/api/design-commitments",
            json={"app_name": app_a, "control_ids": [ctrl_a["id"]], "eta": ""},
        )
        self.assertEqual(
            r_clear.status_code,
            200,
            f"WEB API ETA CLEAR BUG: POST /api/design-commitments with eta='' returned HTTP {r_clear.status_code}: {r_clear.get_json()}",
        )
        a_live = utils.get_return(f"/api/applied-controls/{ctrl_a['id']}/")
        self.assertIsNone(
            a_live.get("eta"),
            f"WEB API ETA CLEAR BUG: eta='' did not clear eta on control {ctrl_a['id']} (still {a_live.get('eta')})",
        )

        # 20c. Invalid query params on GET /api/go-live-readiness must return 400 (NOT 500)
        r_bad_date = client.get(f"/api/go-live-readiness/{app_a}?as_of_date=not-a-date")
        self.assertEqual(
            r_bad_date.status_code,
            400,
            f"WEB API VALIDATION BUG: Invalid as_of_date returned HTTP {r_bad_date.status_code} instead of 400: {r_bad_date.get_json()}",
        )
        r_bad_days = client.get(f"/api/go-live-readiness/{app_a}?conditional_max_eta_days=abc")
        self.assertEqual(
            r_bad_days.status_code,
            400,
            f"WEB API VALIDATION BUG: Non-integer conditional_max_eta_days returned HTTP {r_bad_days.status_code} instead of 400: {r_bad_days.get_json()}",
        )

        # 20d. Non-existent app -> 404; invalid governance mode -> 400
        self.assertEqual(client.get("/api/design-commitments/NoSuchApp-XYZ-999").status_code, 404)
        self.assertEqual(client.get("/api/go-live-readiness/NoSuchApp-XYZ-999").status_code, 404)
        self.assertEqual(client.post("/api/sbd-governance-mode", json={"governance_mode": "invalid_mode"}).status_code, 400)

    # ------------------------------------------------------------------
    # 21. remove_example_application Prefix Isolation & Zero Orphans
    # ------------------------------------------------------------------

    def test_21_remove_application_prefix_isolation_and_zero_orphans(self) -> None:
        """Removing 'E2E-SbD-Rm' must leave zero orphans AND must NOT delete anything belonging to 'E2E-SbD-Rm-Child'."""
        app_parent = "E2E-SbD-Rm"
        app_child = "E2E-SbD-Rm-Child"
        c_p = self._create_sbd_app(app_parent, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        c_c = self._create_sbd_app(app_child, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        _answer_profiling(c_p["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c1", exposure="c1")
        _answer_profiling(c_c["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c1", exposure="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        pp = mgr.provision_design_phase_controls(app_parent, eta=_iso_offset(30))
        pc = mgr.provision_design_phase_controls(app_child, eta=_iso_offset(30))

        # Decline 1 control on EACH app so both have Risk Assessments, Risk Scenarios, and Vulnerabilities
        enc_p = next(c for c in pp["controls"] if c["reference_control_urn"].endswith(":encrypt_data_at_rest"))
        enc_c = next(c for c in pc["controls"] if c["reference_control_urn"].endswith(":encrypt_data_at_rest"))
        mgr.update_design_control_commitments(app_parent, control_ids=[enc_p["id"]], commitment_state="declined", commitment_notes="Parent decline")
        mgr.update_design_control_commitments(app_child, control_ids=[enc_c["id"]], commitment_state="declined", commitment_notes="Child decline")

        child_ctrl_count_before = pc["created_count"]

        # Remove ONLY app_parent
        mgr.remove_example_application(app_parent)

        # Verify app_child is 100% INTACT!
        child_ctrls = [
            c for c in utils.get_all_results("/api/applied-controls/", force_reload=True)
            if str(c.get("name") or "").endswith(f" on {app_child}")
        ]
        self.assertEqual(
            len(child_ctrls),
            child_ctrl_count_before,
            f"CRITICAL REMOVE PREFIX BUG: remove_example_application('{app_parent}') deleted "
            f"{child_ctrl_count_before - len(child_ctrls)} AppliedControls belonging to '{app_child}'!",
        )
        child_cas = [
            ca for ca in utils.get_all_results("/api/compliance-assessments/", force_reload=True)
            if (ca.get("perimeter", {}).get("id") if isinstance(ca.get("perimeter"), dict) else ca.get("perimeter")) == c_c["perimeter_id"]
        ]
        self.assertEqual(
            len(child_cas),
            1,
            f"CRITICAL REMOVE PREFIX BUG: remove_example_application('{app_parent}') deleted ComplianceAssessment of '{app_child}'!",
        )
        child_ras = [
            ra for ra in utils.get_all_results("/api/risk-assessments/", force_reload=True)
            if (ra.get("perimeter", {}).get("id") if isinstance(ra.get("perimeter"), dict) else ra.get("perimeter")) == c_c["perimeter_id"]
        ]
        self.assertEqual(
            len(child_ras),
            1,
            f"CRITICAL REMOVE PREFIX BUG: remove_example_application('{app_parent}') deleted RiskAssessment of '{app_child}'!",
        )

        # Verify app_parent left ZERO orphans
        parent_leftover_ctrls = [
            c for c in utils.get_all_results("/api/applied-controls/", force_reload=True)
            if str(c.get("name") or "").endswith(f" on {app_parent}")
        ]
        self.assertEqual(parent_leftover_ctrls, [], f"Orphan controls left for {app_parent}: {parent_leftover_ctrls}")

    # ------------------------------------------------------------------
    # 22. Post-Promotion Re-Provision Must NOT Downgrade Active Asset Stage
    # ------------------------------------------------------------------

    def test_22_post_promotion_reprovision_preserves_active_asset_stage(self) -> None:
        """Calling provision_design_phase_controls on an already-promoted production app must NOT downgrade Asset stage from 'active'."""
        app_name = "E2E-SbD-PostPromo"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        asset_id = created["asset_id"]
        _answer_profiling(created["compliance_assessment_id"], conf_tier=2, avail_tier=2, delivery="c3", saas_certified="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30))
        # Conditional Go-Live promotion (leaves controls open in to_do while Asset becomes 'active')
        promo = mgr.promote_to_production(app_name, activate_tracks=True)
        self.assertTrue(promo["promoted"])
        self.assertEqual(promo["asset_lifecycle_stage"], "active")

        # Now accidentally re-run provision_design_phase_controls on the promoted production app
        reprov = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30))
        asset_after = utils.get_return(f"/api/assets/{asset_id}/")
        stage_obj = asset_after.get("lifecycle_stage") or {}
        stage_name = stage_obj.get("name") if isinstance(stage_obj, dict) else stage_obj
        self.assertEqual(
            str(stage_name).lower(),
            "active",
            f"LIFECYCLE DOWNGRADE BUG: Re-running provision_design_phase_controls on promoted production app "
            f"downgraded Asset lifecycle_stage from 'active' to '{stage_name}' (returned: '{reprov.get('asset_lifecycle_stage')}')!",
        )

    # ------------------------------------------------------------------
    # 23. Multi-Control Partial N/A vs All N/A & Active+Declined Residual Math
    # ------------------------------------------------------------------

    def test_23_multi_control_partial_na_vs_all_na_and_active_declined_residual(self) -> None:
        """Test 2-control requirement: Active+Declined residual math, Partial N/A (must NOT mark RA N/A), and All N/A (MUST mark RA N/A)."""
        def _extract_level(raw_val: Any) -> int | None:
            if isinstance(raw_val, dict):
                abbr = raw_val.get("abbreviation")
                if abbr is not None and str(abbr).isdigit():
                    return int(abbr)
                val = raw_val.get("value")
                if val is not None:
                    return int(val) + 1
                return None
            return int(raw_val) if raw_val is not None else None

        # App 1: Active + Declined residual math, then Partial N/A (1 N/A + 1 Active -> RA stays NOT not_applicable)
        app1 = "E2E-SbD-MultiCtrl1"
        c1 = self._create_sbd_app(app1, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        _answer_profiling(c1["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c3", saas_certified="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        p1 = mgr.provision_design_phase_controls(app1, eta=_iso_offset(30))
        by_urn1 = {c["reference_control_urn"]: c for c in p1["controls"]}
        sso1 = by_urn1["urn:intuitem:risk:control:appsec:centralized_identity_sso"]["id"]
        mfa1 = by_urn1["urn:intuitem:risk:control:appsec:enforce_mfa_and_strong_auth"]["id"]

        # SSO = active (existing), MFA = declined -> L3 current, L3 residual (no planned left), existing=[sso1], planned=[]
        mgr.update_design_control_commitments(app1, control_ids=[sso1], commitment_state="committed", eta=_iso_offset(30))
        mgr.update_design_control_commitments(app1, control_ids=[sso1], commitment_state="fulfilled")
        mgr.update_design_control_commitments(
            app1, control_ids=[mfa1], commitment_state="declined", commitment_notes="No interactive login."
        )
        # Filter to app1's own Risk Assessment so sibling tests cannot collide on scenario name
        app1_ra_ids = {
            r["id"]
            for r in utils.get_all_results("/api/risk-assessments/", force_reload=True)
            if (r.get("perimeter", {}).get("id") if isinstance(r.get("perimeter"), dict) else r.get("perimeter")) == c1["perimeter_id"]
        }
        auth_sc = next(
            s for s in utils.get_all_results("/api/risk-scenarios/", force_reload=True)
            if s.get("name") == "Account takeover via weak authentication"
            and (s.get("risk_assessment", {}).get("id") if isinstance(s.get("risk_assessment"), dict) else s.get("risk_assessment")) in app1_ra_ids
        )
        auth_det = utils.get_return(f"/api/risk-scenarios/{auth_sc['id']}/")
        self.assertEqual(_extract_level(auth_det.get("current_proba")), 3)
        self.assertEqual(_extract_level(auth_det.get("residual_proba")), 3)
        existing_ids = [x.get("id") if isinstance(x, dict) else x for x in (auth_det.get("existing_applied_controls") or [])]
        planned_ids = [x.get("id") if isinstance(x, dict) else x for x in (auth_det.get("applied_controls") or [])]
        self.assertIn(sso1, existing_ids)
        self.assertEqual(planned_ids, [])

        # Now flip MFA -> active, SSO -> N/A (Partial N/A on authentication_and_mfa), activate rest, promote!
        mgr.update_design_control_commitments(app1, control_ids=[mfa1], commitment_state="committed", eta=_iso_offset(30))
        mgr.update_design_control_commitments(app1, control_ids=[mfa1], commitment_state="fulfilled")
        mgr.update_design_control_commitments(app1, control_ids=[sso1], not_applicable=True, commitment_notes="SSO N/A.")
        mgr.evaluate_design_phase_controls(app1)
        mgr.update_design_control_commitments(app1, commitment_state="committed", eta=_iso_offset(30))
        mgr.update_design_control_commitments(app1, commitment_state="fulfilled")
        promo1 = mgr.promote_to_production(app1, activate_tracks=True)
        self.assertTrue(promo1["promoted"])
        ra_auth1 = _live_get_ra_by_ref(c1["compliance_assessment_id"], "authentication_and_mfa")
        self.assertIsNotNone(ra_auth1)
        self.assertNotEqual(
            ra_auth1.get("result"),
            "not_applicable",
            "PARTIAL N/A BUG: authentication_and_mfa was marked 'not_applicable' even though MFA is active!",
        )

        # App 2: BOTH SSO and MFA marked N/A -> on promotion authentication_and_mfa MUST become 'not_applicable'!
        app2 = "E2E-SbD-MultiCtrl2"
        c2 = self._create_sbd_app(app2, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        _answer_profiling(c2["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c3", saas_certified="c1")
        p2 = mgr.provision_design_phase_controls(app2, eta=_iso_offset(30))
        by_urn2 = {c["reference_control_urn"]: c for c in p2["controls"]}
        sso2 = by_urn2["urn:intuitem:risk:control:appsec:centralized_identity_sso"]["id"]
        mfa2 = by_urn2["urn:intuitem:risk:control:appsec:enforce_mfa_and_strong_auth"]["id"]
        mgr.update_design_control_commitments(
            app2, control_ids=[sso2, mfa2], not_applicable=True, commitment_notes="Public read-only static portal."
        )
        mgr.update_design_control_commitments(app2, commitment_state="committed", eta=_iso_offset(30))
        mgr.update_design_control_commitments(app2, commitment_state="fulfilled")
        promo2 = mgr.promote_to_production(app2, activate_tracks=True)
        self.assertTrue(promo2["promoted"])
        ra_auth2 = _live_get_ra_by_ref(c2["compliance_assessment_id"], "authentication_and_mfa")
        self.assertIsNotNone(ra_auth2)
        self.assertEqual(
            ra_auth2.get("result"),
            "not_applicable",
            f"ALL-N/A SYNC BUG: authentication_and_mfa should be 'not_applicable' when both SSO & MFA are N/A, got {ra_auth2.get('result')}",
        )

    # ------------------------------------------------------------------
    # 24. CLI Subprocess E2E Workflow & Respondent/Control-Owner Separation
    # ------------------------------------------------------------------

    def test_24_cli_e2e_sbd_workflow_and_control_owner_separation(self) -> None:
        """Exercise real main.py CLI flags end-to-end and verify distinct Respondent vs Control Owner ownership."""
        import subprocess

        app_name = "E2E-SbD-CLITest"
        created = self._create_sbd_app(
            app_name,
            user_email=self.ciso_email,
            control_owner_email=self.pm_email,
            governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS,
        )
        _answer_profiling(created["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c3", saas_certified="c1")

        def _run_cli(*cli_args: str) -> subprocess.CompletedProcess:
            return subprocess.run(
                [sys.executable, str(REPO_ROOT / "main.py"), *cli_args],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=120,
            )

        # 24a. --design-controls (no --control-owner passed -> must inherit perimeter's Control Owner = pm@gmail.com!)
        r_prov = _run_cli("--design-controls", app_name, "--eta", _iso_offset(30), "--governance-mode", "solo_status")
        self.assertEqual(r_prov.returncode, 0, f"CLI --design-controls failed:\n{r_prov.stdout}\n{r_prov.stderr}")
        self.assertNotIn("[ERROR]", r_prov.stdout)

        # Verify owners of provisioned controls are pm@gmail.com (NOT ciso@gmail.com)
        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        g1 = mgr.get_design_commitments(app_name)
        self.assertGreater(g1["total_controls"], 5)
        for ctrl in g1["controls"]:
            owners_str = " ".join(ctrl.get("owners") or []).lower()
            self.assertIn(
                self.pm_email.lower(),
                owners_str,
                f"OWNER SEPARATION BUG: Control '{ctrl['name']}' expected owner '{self.pm_email}', got {ctrl.get('owners')}",
            )

        # 24b. --check-design-gate
        r_g1 = _run_cli("--check-design-gate", app_name, "--governance-mode", "solo_status")
        self.assertEqual(r_g1.returncode, 0, f"CLI --check-design-gate failed:\n{r_g1.stdout}\n{r_g1.stderr}")
        self.assertIn("READY", r_g1.stdout.upper())

        # 24c. --commit-controls with --commitment-state not_applicable & declined
        open_ctrls = [c for c in g1["controls"] if c["status"] != "active"]
        na_id = open_ctrls[0]["id"]
        dec_id = open_ctrls[1]["id"]

        r_na = _run_cli(
            "--commit-controls", app_name,
            "--commitment-state", "not_applicable",
            "--control-ids", na_id,
            "--commitment-notes", "CLI N/A justification",
            "--governance-mode", "solo_status",
        )
        self.assertEqual(r_na.returncode, 0, f"CLI --commit-controls not_applicable failed:\n{r_na.stdout}\n{r_na.stderr}")
        self.assertNotIn("[ERROR]", r_na.stdout)
        g1_na = mgr.get_design_commitments(app_name)
        self.assertEqual(g1_na["not_applicable_count"], 1, f"CLI N/A did not apply:\n{r_na.stdout}")

        r_dec = _run_cli(
            "--commit-controls", app_name,
            "--commitment-state", "declined",
            "--control-ids", dec_id,
            "--commitment-notes", "CLI decline justification",
            "--governance-mode", "solo_status",
        )
        self.assertEqual(r_dec.returncode, 0, f"CLI --commit-controls declined failed:\n{r_dec.stdout}\n{r_dec.stderr}")
        self.assertNotIn("[ERROR]", r_dec.stdout)

        # 24d. --check-go-live and --promote-to-production --dry-run (should report BLOCKED, not crash)
        r_g2 = _run_cli("--check-go-live", app_name, "--governance-mode", "solo_status")
        self.assertEqual(r_g2.returncode, 0, f"CLI --check-go-live failed:\n{r_g2.stdout}\n{r_g2.stderr}")
        self.assertIn("BLOCKED", r_g2.stdout.upper())

        r_dry = _run_cli("--promote-to-production", app_name, "--dry-run", "--governance-mode", "solo_status")
        self.assertEqual(r_dry.returncode, 0, f"CLI --promote-to-production --dry-run failed:\n{r_dry.stdout}\n{r_dry.stderr}")
        self.assertIn("BLOCKED", r_dry.stdout.upper())

        # 24e. Assigning nonexistent owner_email must return clean error without crashing
        bad_owner = mgr.update_design_control_commitments(
            app_name, control_ids=[open_ctrls[2]["id"]], owner_email="nobody-does-not-exist@invalid.local"
        )
        self.assertEqual(bad_owner["failed_count"], 1)

    # ------------------------------------------------------------------
    # 25. link_controls_for_application Preserves SbD Declines & Excludes N/A
    # ------------------------------------------------------------------

    def test_25_link_controls_preserves_sbd_declined_scenarios_and_excludes_na(self) -> None:
        """Running link_controls_for_application on an SbD app must NOT delete design-declined scenarios or link declined/N/A controls."""
        app_name = "E2E-SbD-LinkCtrls"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        _answer_profiling(created["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c1", exposure="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        prov = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30))
        by_urn = {c["reference_control_urn"]: c for c in prov["controls"]}

        enc_id = by_urn["urn:intuitem:risk:control:appsec:encrypt_data_at_rest"]["id"]
        mfa_id = by_urn["urn:intuitem:risk:control:appsec:enforce_mfa_and_strong_auth"]["id"]
        sso_id = by_urn["urn:intuitem:risk:control:appsec:centralized_identity_sso"]["id"]
        sec_id = by_urn["urn:intuitem:risk:control:appsec:centralized_secrets_management"]["id"]

        # SSO active, MFA declined (partial), Enc declined (full), Secrets N/A
        mgr.update_design_control_commitments(app_name, control_ids=[sso_id], commitment_state="committed", eta=_iso_offset(30))
        mgr.update_design_control_commitments(app_name, control_ids=[sso_id], commitment_state="fulfilled")
        mgr.update_design_control_commitments(app_name, control_ids=[sec_id], not_applicable=True, commitment_notes="No secrets used.")
        mgr.update_design_control_commitments(
            app_name,
            control_ids=[enc_id, mfa_id],
            commitment_state="declined",
            commitment_notes="Declined for link_controls verification.",
        )

        # Now run link_controls_for_application (mirrors CLI --link-controls / POST /api/link-controls)
        mgr.link_controls_for_application(app_name)

        perim_ra_ids = {
            r["id"]
            for r in utils.get_all_results("/api/risk-assessments/", force_reload=True)
            if (r.get("perimeter", {}).get("id") if isinstance(r.get("perimeter"), dict) else r.get("perimeter")) == created["perimeter_id"]
        }
        scenarios = [
            s for s in utils.get_all_results("/api/risk-scenarios/", force_reload=True)
            if (s.get("risk_assessment", {}).get("id") if isinstance(s.get("risk_assessment"), dict) else s.get("risk_assessment")) in perim_ra_ids
        ]
        sc_names = {s.get("name") for s in scenarios}
        self.assertIn(
            "Exposure of unencrypted data at rest",
            sc_names,
            f"LINK CONTROLS BUG: link_controls_for_application() DELETED full-decline scenario on SbD app! Remaining: {sc_names}",
        )
        self.assertIn(
            "Account takeover via weak authentication",
            sc_names,
            f"LINK CONTROLS BUG: link_controls_for_application() DELETED partial-decline scenario on SbD app! Remaining: {sc_names}",
        )
        # Ensure declined MFA was NOT linked as existing or planned mitigation
        auth_sc = next(s for s in scenarios if s.get("name") == "Account takeover via weak authentication")
        auth_det = utils.get_return(f"/api/risk-scenarios/{auth_sc['id']}/")
        linked_all = [
            x.get("id") if isinstance(x, dict) else x
            for x in ((auth_det.get("existing_applied_controls") or []) + (auth_det.get("applied_controls") or []))
        ]
        self.assertNotIn(mfa_id, linked_all, "Declined control must NEVER be linked as mitigation on Risk Scenario!")
        self.assertNotIn(sec_id, linked_all, "N/A control must NEVER be linked as mitigation on Risk Scenario!")

    # ------------------------------------------------------------------
    # 26. generate_controls_and_risks_for_application on SbD App
    # ------------------------------------------------------------------

    def test_26_generate_risks_on_sbd_app_preserves_declines_ignores_na_and_no_na_tasks(self) -> None:
        """Running --generate-risks on an SbD app must preserve full/partial declines, ignore N/A, and not create tasks for declined/N/A controls."""
        app_name = "E2E-SbD-GenRisks"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        _answer_profiling(created["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c1", exposure="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        prov = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30))
        by_urn = {c["reference_control_urn"]: c for c in prov["controls"]}

        enc_id = by_urn["urn:intuitem:risk:control:appsec:encrypt_data_at_rest"]["id"]
        mfa_id = by_urn["urn:intuitem:risk:control:appsec:enforce_mfa_and_strong_auth"]["id"]
        # Pick a recurrent control with a risk scenario for N/A test (centralized_secrets_management or regular_penetration_testing)
        na_ctrl = by_urn.get("urn:intuitem:risk:control:appsec:regular_penetration_testing") or by_urn["urn:intuitem:risk:control:appsec:centralized_secrets_management"]
        na_id = na_ctrl["id"]

        mgr.update_design_control_commitments(app_name, control_ids=[na_id], not_applicable=True, commitment_notes="N/A for static internal demo.")
        mgr.update_design_control_commitments(
            app_name,
            control_ids=[enc_id, mfa_id],
            commitment_state="declined",
            commitment_notes="Declined for generate_risks test.",
        )

        # Run generate_controls_and_risks_for_application (mirrors CLI --generate-risks / POST /api/generate-risks)
        mgr.generate_controls_and_risks_for_application(app_name)

        perim_ra_ids = {
            r["id"]
            for r in utils.get_all_results("/api/risk-assessments/", force_reload=True)
            if (r.get("perimeter", {}).get("id") if isinstance(r.get("perimeter"), dict) else r.get("perimeter")) == created["perimeter_id"]
        }
        scenarios = [
            s for s in utils.get_all_results("/api/risk-scenarios/", force_reload=True)
            if (s.get("risk_assessment", {}).get("id") if isinstance(s.get("risk_assessment"), dict) else s.get("risk_assessment")) in perim_ra_ids
        ]
        sc_names = {s.get("name") for s in scenarios}
        self.assertIn(
            "Exposure of unencrypted data at rest",
            sc_names,
            f"GENERATE-RISKS BUG: Full-decline scenario lost after generate_controls_and_risks_for_application! Got: {sc_names}",
        )
        self.assertIn(
            "Account takeover via weak authentication",
            sc_names,
            f"GENERATE-RISKS BUG: Partial-decline scenario lost after generate_controls_and_risks_for_application! Got: {sc_names}",
        )
        # N/A control (regular_penetration_testing -> OS patching / vuln scanning) must NOT have raised a Risk Scenario
        self.assertFalse(
            any("penetration" in str(n).lower() or "unpatched" in str(n).lower() for n in sc_names),
            f"GENERATE-RISKS N/A BUG: N/A control '{na_ctrl['name']}' falsely raised a Risk Scenario! Scenarios: {sc_names}",
        )

        # Recurring Task Templates must NOT be created for declined or N/A controls!
        task_templates = utils.get_all_results("/api/task-templates/", force_reload=True)
        bad_tasks = []
        for tt in task_templates:
            tt_ctrls = [
                c.get("id") if isinstance(c, dict) else c
                for c in (tt.get("applied_controls") or [])
            ]
            if any(cid in (enc_id, mfa_id, na_id) for cid in tt_ctrls):
                bad_tasks.append((tt.get("name"), tt_ctrls))
        self.assertEqual(
            bad_tasks,
            [],
            f"RECURRING TASK BUG: create_tasks_for_applied_controls scheduled recurring tasks for declined/N/A controls: {bad_tasks}",
        )

    # ------------------------------------------------------------------
    # 27. get_status() & GET /api/status Prefix Collision Isolation
    # ------------------------------------------------------------------

    def test_27_get_status_prefix_collision_isolation(self) -> None:
        """get_status() and GET /api/status must NEVER bleed E2E-SbD-Stat-Extra's controls or risks into E2E-SbD-Stat."""
        from web.app import create_app

        app_short = "E2E-SbD-Stat"
        app_long = "E2E-SbD-Stat-Extra"
        c1 = self._create_sbd_app(app_short, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        c2 = self._create_sbd_app(app_long, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        _answer_profiling(c1["compliance_assessment_id"], conf_tier=2, avail_tier=2, delivery="c3", saas_certified="c1")
        _answer_profiling(c2["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c1", exposure="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        p1 = mgr.provision_design_phase_controls(app_short, eta=_iso_offset(30))
        p2 = mgr.provision_design_phase_controls(app_long, eta=_iso_offset(30))
        # Decline 1 control ONLY on app_long (app_short has ZERO risks!)
        enc_long = next(c for c in p2["controls"] if c["reference_control_urn"].endswith(":encrypt_data_at_rest"))
        mgr.update_design_control_commitments(
            app_long, control_ids=[enc_long["id"]], commitment_state="declined", commitment_notes="Only on long app."
        )

        # Check both Python API get_status() and Web API GET /api/status
        statuses = mgr.get_status()
        short_row = next((r for r in statuses if r.get("name") == app_short), None)
        self.assertIsNotNone(short_row, f"Status row missing for {app_short}")
        self.assertEqual(
            short_row["applied_controls_count"],
            p1["created_count"],
            f"GET_STATUS PREFIX COLLISION BUG: '{app_short}' reported {short_row['applied_controls_count']} controls "
            f"(expected {p1['created_count']}; bled from '{app_long}'!).",
        )
        self.assertFalse(
            short_row["risks_created"],
            f"GET_STATUS PREFIX COLLISION BUG: '{app_short}' reported risks_created=True "
            f"(scenarios={short_row.get('risk_scenarios_count')}) bled from '{app_long}'!",
        )

        client = create_app().test_client()
        r_api = client.get("/api/status")
        self.assertEqual(r_api.status_code, 200)
        api_rows = (r_api.get_json() or {}).get("applications") or []
        api_short = next((r for r in api_rows if r.get("name") == app_short), None)
        self.assertIsNotNone(api_short)
        self.assertEqual(api_short["applied_controls_count"], p1["created_count"])

    # ------------------------------------------------------------------
    # 28. Architecture Pivot (Internet-Facing -> Internal) Risk Pruning
    # ------------------------------------------------------------------

    def test_28_architecture_pivot_prunes_out_of_scope_risks_and_gates_stay_consistent(self) -> None:
        """Pivoting from Internet-Facing (c2) -> Internal (c1) must prune internet_facing declined risks without blocking gates."""
        app_name = "E2E-SbD-Pivot"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        ca_id = created["compliance_assessment_id"]
        _answer_profiling(ca_id, conf_tier=3, avail_tier=3, delivery="c1", exposure="c2")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        prov = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30))
        # Find an internet_facing-only control (e.g. waf_ddos_protection or api_rate_limiting)
        inet_ctrl = next(
            (c for c in prov["controls"] if set(c.get("implementation_groups") or []) == {"internet_facing"}),
            None,
        )
        self.assertIsNotNone(inet_ctrl, "Expected at least one internet_facing-only control")

        # Commit all, then decline the internet_facing control -> raises internet_facing Risk Scenario
        mgr.update_design_control_commitments(app_name, commitment_state="committed", eta=_iso_offset(30))
        dec = mgr.update_design_control_commitments(
            app_name, control_ids=[inet_ctrl["id"]], commitment_state="declined", commitment_notes="WAF deferred."
        )
        self.assertGreaterEqual(len(dec["evaluation"]["risk_scenarios_created"]), 1)
        raised_sc_names = list(dec["evaluation"]["risk_scenarios_created"])

        # Now pivot architecture to Internal-Only (c1) and re-evaluate!
        _answer_profiling(ca_id, conf_tier=3, avail_tier=3, delivery="c1", exposure="c1")
        ev_pivot = mgr.evaluate_design_phase_controls(app_name)
        for sc_name in raised_sc_names:
            self.assertIn(
                sc_name,
                ev_pivot["risk_scenarios_removed"],
                f"Architecture pivot failed to prune out-of-scope scenario '{sc_name}': {ev_pivot}",
            )
        self.assertEqual(
            len(ev_pivot["risk_scenarios_removed"]),
            len(raised_sc_names),
            f"Expected ONLY the {len(raised_sc_names)} out-of-scope scenario(s) pruned, got {ev_pivot['risk_scenarios_removed']}",
        )

        # Gate 1 & Gate 2 must NOT falsely claim the pivoted-out control is an 'unevaluated declined control'!
        g1 = mgr.get_design_commitments(app_name)
        g2 = mgr.check_go_live_readiness(app_name)
        self.assertTrue(
            g1["commitment_ready"],
            f"PIVOT GATE 1 BUG: After pivoting out of internet_facing and pruning its scenario, Gate 1 is still blocked: {g1['blockers']}",
        )
        self.assertEqual(
            g2.get("unevaluated_declined_controls") or [],
            [],
            f"PIVOT GATE 2 BUG: Out-of-scope declined control flagged as unevaluated: {g2.get('unevaluated_declined_controls')}",
        )

    # ------------------------------------------------------------------
    # 29. Mixed Batch updates=[...] Partial Success & Unicode App Name
    # ------------------------------------------------------------------

    def test_29_batch_mixed_updates_partial_success_and_unicode_app_name(self) -> None:
        """Batch updates=[...] with mixed valid/invalid items on a Unicode/punctuation app name must succeed partially & URL-route cleanly."""
        from urllib.parse import quote
        from web.app import create_app

        app_name = "E2E-SbD Café & Co (v2)"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        _answer_profiling(created["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c1", exposure="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        prov = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(30))
        open_ctrls = [c for c in prov["controls"] if c["status"] != "active"]
        self.assertGreaterEqual(len(open_ctrls), 4)
        c_a, c_b, c_c, c_d = open_ctrls[0]["id"], open_ctrls[1]["id"], open_ctrls[2]["id"], open_ctrls[3]["id"]

        client = create_app().test_client()
        client.post("/api/sbd-governance-mode", json={"governance_mode": "solo_hybrid"})

        r_batch = client.post(
            "/api/design-commitments",
            json={
                "app_name": app_name,
                "updates": [
                    {"control_id": c_a, "commitment_state": "committed", "eta": _iso_offset(30), "commitment_notes": "Batch commit"},
                    {"control_id": c_b, "commitment_state": "declined", "commitment_notes": "Batch decline rationale"},
                    {"control_id": c_c, "not_applicable": True, "commitment_notes": "Batch N/A rationale"},
                    {"control_id": c_d, "commitment_state": "declined"},  # missing justification -> must fail!
                    {"control_id": "00000000-0000-0000-0000-000000000000", "commitment_state": "committed"},  # unknown ID -> must fail!
                ],
            },
        )
        self.assertEqual(r_batch.status_code, 200, f"Batch update failed: {r_batch.get_json()}")
        body = r_batch.get_json()
        self.assertEqual(body["updated_count"], 3, f"Expected 3 successes in mixed batch: {body}")
        self.assertEqual(body["failed_count"], 2, f"Expected 2 failures in mixed batch: {body}")
        self.assertIsNotNone(body.get("evaluation"), "Decline inside mixed batch must trigger auto-evaluation")

        # URL-encoded GET endpoints must handle Unicode/spaces/ampersands cleanly
        encoded_name = quote(app_name, safe="")
        r_g1 = client.get(f"/api/design-commitments/{encoded_name}")
        self.assertEqual(r_g1.status_code, 200, f"Unicode app_name failed GET /api/design-commitments: {r_g1.get_json()}")
        self.assertEqual(r_g1.get_json()["declined_count"], 1)
        self.assertEqual(r_g1.get_json()["not_applicable_count"], 1)

        r_g2 = client.get(f"/api/go-live-readiness/{encoded_name}")
        self.assertEqual(r_g2.status_code, 200, f"Unicode app_name failed GET /api/go-live-readiness: {r_g2.get_json()}")
        self.assertEqual(r_g2.get_json()["total_controls"], prov["created_count"])

    # ------------------------------------------------------------------
    # 30. Web API POST Endpoints Malformed Inputs Must Return 400 (Not 500)
    # ------------------------------------------------------------------

    def test_30_web_api_post_endpoints_malformed_inputs_return_400_not_500(self) -> None:
        """Malformed conditional_max_eta_days or as_of_date on POST /api/go-live-readiness & /api/promote-to-production must return 400, never 500."""
        from web.app import create_app

        app_name = "E2E-SbD-WebFuzz"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        _answer_profiling(created["compliance_assessment_id"], conf_tier=2, avail_tier=2, delivery="c3", saas_certified="c1")

        client = create_app().test_client()
        # Disable propagation so Flask returns 500 responses instead of raising directly if unhandled
        client.application.config["TESTING"] = False

        cases = [
            ("POST", "/api/go-live-readiness", {"app_name": app_name, "conditional_max_eta_days": "not-an-int"}),
            ("POST", "/api/go-live-readiness", {"app_name": app_name, "as_of_date": "99-99-9999"}),
            ("POST", "/api/promote-to-production", {"app_name": app_name, "conditional_max_eta_days": "not-an-int"}),
            ("POST", "/api/promote-to-production", {"app_name": app_name, "as_of_date": "invalid-date"}),
            ("GET", f"/api/design-commitments/{app_name}?as_of_date=not-a-date", None),
            ("POST", "/api/design-commitments", {"app_name": app_name, "updates": []}),
        ]
        for method, path, payload in cases:
            resp = client.post(path, json=payload) if method == "POST" else client.get(path)
            self.assertEqual(
                resp.status_code,
                400,
                f"WEB API INPUT VALIDATION BUG: {method} {path} payload={payload} returned HTTP {resp.status_code} "
                f"(expected 400): {resp.get_data(as_text=True)[:300]}",
            )

    # ------------------------------------------------------------------
    # 31. Workspace Snapshot & Framework Answers Snapshot Round-Trip on SbD App
    # ------------------------------------------------------------------

    def test_31_sbd_workspace_and_framework_snapshot_roundtrip(self) -> None:
        """Workspace & Framework snapshots must capture SbD commitments/N/A/lifecycle and detect live answer drift cleanly."""
        import json
        import tempfile

        app_name = "E2E-SbD-Snapshot"
        created = self._create_sbd_app(app_name, governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        ca_id = created["compliance_assessment_id"]
        _answer_profiling(ca_id, conf_tier=3, avail_tier=3, delivery="c1", exposure="c1")

        mgr = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_HYBRID)
        prov = mgr.provision_design_phase_controls(app_name, eta=_iso_offset(45))
        by_urn = {c["reference_control_urn"]: c for c in prov["controls"]}
        enc_id = by_urn["urn:intuitem:risk:control:appsec:encrypt_data_at_rest"]["id"]
        sec_id = by_urn["urn:intuitem:risk:control:appsec:centralized_secrets_management"]["id"]

        mgr.update_design_control_commitments(app_name, control_ids=[sec_id], not_applicable=True, commitment_notes="Snap N/A")
        mgr.update_design_control_commitments(app_name, control_ids=[enc_id], commitment_state="declined", commitment_notes="Snap Decline")
        mgr.update_design_control_commitments(app_name, commitment_state="committed", eta=_iso_offset(45))

        with tempfile.TemporaryDirectory() as tmpdir:
            # Mutate a control directly via REST API (simulating external UI edit) right before snapshot
            # on the SAME manager instance to catch stale-cache snapshots.
            other_ctrl = next(c for c in prov["controls"] if c["id"] not in (enc_id, sec_id) and c["status"] != "active")
            utils.get_return(f"/api/applied-controls/{other_ctrl['id']}/", method="PATCH", payload={"status": "in_progress"})

            ws_path = mgr.create_workspace_snapshot(output_dir=tmpdir, filename="e2e_sbd_ws.json")
            self.assertTrue(Path(ws_path).exists(), f"Workspace snapshot not written: {ws_path}")
            ws_data = json.loads(Path(ws_path).read_text(encoding="utf-8"))
            snap_ctrls = [
                c for c in (ws_data.get("data", {}).get("applied_controls") or ws_data.get("applied_controls") or [])
                if str(c.get("name") or "").endswith(f" on {app_name}")
            ]
            self.assertEqual(len(snap_ctrls), prov["created_count"], "Workspace snapshot missing SbD applied controls")
            snap_other = next(c for c in snap_ctrls if c.get("id") == other_ctrl["id"])
            self.assertEqual(
                snap_other.get("status"),
                "in_progress",
                f"SNAPSHOT STALE CACHE BUG: create_workspace_snapshot() called _init_data() without force_reload=True "
                f"and backed up stale status '{snap_other.get('status')}' instead of live 'in_progress'!",
            )
            snap_enc = next(c for c in snap_ctrls if c.get("id") == enc_id)
            snap_sec = next(c for c in snap_ctrls if c.get("id") == sec_id)
            self.assertEqual(snap_enc.get("status"), "deprecated")
            self.assertTrue(snap_sec.get("filtering_labels"), "Workspace snapshot dropped N/A filtering_labels")

            # Framework snapshot + zero-drift diff + post-change drift detection
            fw_path = mgr.create_framework_snapshot(
                framework_id_or_ref="appsec",
                output_dir=tmpdir,
                filename="e2e_sbd_fw.json",
                notes="E2E SbD snapshot",
            )
            self.assertTrue(Path(fw_path).exists(), f"Framework snapshot not written: {fw_path}")
            diff_clean = mgr.diff_framework_snapshots(str(fw_path), "live")
            self.assertFalse(
                diff_clean.get("has_differences"),
                f"Expected has_differences=False immediately after snapshot, got: {diff_clean}",
            )

            # Mutate a profiling answer and verify diff detects drift
            _answer_profiling(ca_id, conf_tier=4, avail_tier=3, delivery="c1", exposure="c1")
            diff_dirty = mgr.diff_framework_snapshots(str(fw_path), "live")
            self.assertTrue(
                diff_dirty.get("has_differences"),
                f"Framework snapshot diff failed to detect profiling answer change: {diff_dirty}",
            )
            self.assertGreater(
                len(diff_dirty.get("applications_diff") or []),
                0,
                f"Expected application answer diff entry after profiling change: {diff_dirty}",
            )

    # ------------------------------------------------------------------
    # 32. Two-User Promotion SoD Auto-Fulfill Warning & Solo-Status Decline->Reopen
    # ------------------------------------------------------------------

    def test_32_two_user_promotion_sod_warning_and_solo_status_decline_reopen(self) -> None:
        """Verify two_user promotion gracefully records SoD auto-fulfill warnings, and solo_status decline->reopen prunes risks cleanly."""
        # Part A: two_user promotion when owner == API user (auto-fulfill triggers SoD, promotion must still succeed with warning!)
        app_a = "E2E-SbD-TwoUserPromo"
        ca_a = self._create_sbd_app(app_a, governance_mode=SBD_GOVERNANCE_MODE_TWO_USER)
        _answer_profiling(ca_a["compliance_assessment_id"], conf_tier=2, avail_tier=2, delivery="c3", saas_certified="c1")

        mgr_2u = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_TWO_USER)
        p_a = mgr_2u.provision_design_phase_controls(app_a, eta=_iso_offset(30), owner_email=self.admin_email)
        mgr_2u.update_design_control_commitments(app_a, commitment_state="committed", eta=_iso_offset(30))
        # Directly mark controls status='active' (leaving commitment_state='committed' -> unfulfilled_active_controls > 0)
        for ctrl in p_a["controls"]:
            if ctrl["status"] != "active":
                utils.get_return(f"/api/applied-controls/{ctrl['id']}/", method="PATCH", payload={"status": "active"})

        g2_a = mgr_2u.check_go_live_readiness(app_a)
        self.assertTrue(g2_a["ready"], f"Active controls in two_user should pass Go-Live with warning: {g2_a['blockers']}")
        self.assertGreater(len(g2_a["unfulfilled_active_controls"]), 0)

        promo_a = mgr_2u.promote_to_production(app_a, activate_tracks=True)
        self.assertTrue(promo_a["promoted"], f"Two-user promotion crashed on SoD auto-fulfill: {promo_a}")
        self.assertGreater(
            len(promo_a.get("fulfilled_sync_warnings") or []),
            0,
            "Expected Four-Eyes SoD warnings recorded in fulfilled_sync_warnings when owner == API user",
        )
        self.assertEqual(promo_a["asset_lifecycle_stage"], "active")

        # Part B: solo_status decline -> reopen -> set ETA cycle
        app_b = "E2E-SbD-SoloReopen"
        ca_b = self._create_sbd_app(app_b, governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        _answer_profiling(ca_b["compliance_assessment_id"], conf_tier=3, avail_tier=3, delivery="c1", exposure="c1")

        mgr_ss = self._new_manager(governance_mode=SBD_GOVERNANCE_MODE_SOLO_STATUS)
        p_b = mgr_ss.provision_design_phase_controls(app_b, eta=_iso_offset(30))
        enc_b = next(c for c in p_b["controls"] if c["reference_control_urn"].endswith(":encrypt_data_at_rest"))

        # Decline in solo_status -> raises Risk Scenario
        d_b = mgr_ss.update_design_control_commitments(
            app_b, control_ids=[enc_b["id"]], commitment_state="declined", commitment_notes="Solo status decline."
        )
        self.assertEqual(d_b["failed_count"], 0)
        self.assertIn("Exposure of unencrypted data at rest", d_b["evaluation"]["risk_scenarios_created"])

        # Reopen in solo_status via commitment_state='in_negotiation' -> status='to_do', eta=None, stale Risk Scenario pruned!
        ro_b = mgr_ss.update_design_control_commitments(
            app_b, control_ids=[enc_b["id"]], commitment_state="in_negotiation"
        )
        self.assertEqual(ro_b["failed_count"], 0, f"Solo status reopen failed: {ro_b['errors']}")
        self.assertIsNotNone(ro_b["evaluation"], "Reopening declined control in solo_status must auto-prune stale risk")
        self.assertIn("Exposure of unencrypted data at rest", ro_b["evaluation"]["risk_scenarios_removed"])
        self.assertEqual(ro_b["commitment_summary"]["commitment_gate_status"], "in_negotiation")

        # Set ETA again -> Gate 1 back to ready, commitment_state still '--'
        eta_b = mgr_ss.update_design_control_commitments(app_b, control_ids=[enc_b["id"]], eta=_iso_offset(30))
        self.assertTrue(eta_b["commitment_summary"]["commitment_ready"])
        enc_entry = next(c for c in eta_b["commitment_summary"]["controls"] if c["id"] == enc_b["id"])
        self.assertEqual(enc_entry["commitment_state"], "--")


if __name__ == "__main__":
    os.environ["RUN_LIVE_E2E"] = "1"
    RUN_LIVE = True
    # Re-evaluate skip decorator on class when invoked directly
    TestSbDEndToEndLive.__unittest_skip__ = False
    unittest.main(verbosity=2)
