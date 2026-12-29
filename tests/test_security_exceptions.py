"""Unit tests for SecurityException models, phased-enforcement SbD Go-Live waivers, and Web API endpoints.

Covers the ESB replacement scenario where M2M authentication capability is implemented
and active at Go-Live (`m2m_auth_capability` = active), while consumer-wide enforcement
(`m2m_auth_enforcement` = in_progress + committed) is rolled out in phases under an
approved, time-bound CISO Assistant Security Exception.
"""

import unittest
from unittest.mock import MagicMock, patch

from classes.controls.applied import AppliedControl
from classes.controls.security_exception import (
    HIGH_RISK_ACCEPTANCE_THRESHOLD,
    SecurityException,
    SecurityExceptionDict,
    is_high_or_critical_risk_level,
    parse_risk_level,
)
from classes.core.risk_acceptance import RiskAcceptanceDict
from classes.examples_manager import ExamplesManager

try:
    from web.app import HAS_FLASK, create_app
except ImportError:
    HAS_FLASK = False
    create_app = None


class TestSecurityExceptionModel(unittest.TestCase):
    """Tests for SecurityException lifecycle helpers and matching logic."""

    def test_active_waiver_requires_approved_time_bound_non_expired_justified(self):
        valid = SecurityException({
            "id": "exc-1",
            "name": "ESB Legacy Consumer Migration Waiver",
            "status": "approved",
            "expiration_date": "2027-06-30",
            "description": "Compensating VLAN isolation + IP allow-listing + SIEM logging of unauthenticated calls.",
            "applied_controls": ["ctrl-enf"],
            "requirement_assessments": ["ra-m2m"],
            "assets": ["asset-esb"],
        })
        self.assertTrue(valid.is_approved())
        self.assertFalse(valid.is_pending())
        self.assertFalse(valid.is_expired(as_of_date="2027-01-15"))
        self.assertTrue(valid.is_active_waiver(as_of_date="2027-01-15"))
        self.assertTrue(valid.covers_control("ctrl-enf"))
        # When applied_controls is explicitly populated, do NOT silently waive unapproved sibling controls via shared RA
        self.assertFalse(valid.covers_control("other-ctrl", requirement_assessment_ids=["ra-m2m"]))
        self.assertFalse(valid.covers_control("other-ctrl", requirement_assessment_ids=["ra-other"]))

        # Pure requirement-level exception (applied_controls=[]) still covers controls under that RA
        ra_only = SecurityException({
            "id": "exc-ra",
            "name": "Requirement-Level Waiver",
            "status": "approved",
            "expiration_date": "2027-06-30",
            "description": "Waives entire requirement.",
            "applied_controls": [],
            "requirement_assessments": ["ra-m2m"],
        })
        self.assertTrue(ra_only.covers_control("other-ctrl", requirement_assessment_ids=["ra-m2m"]))

        # Past expiration date -> expired & not active waiver
        self.assertTrue(valid.is_expired(as_of_date="2027-07-01"))
        self.assertFalse(valid.is_active_waiver(as_of_date="2027-07-01"))

    def test_pending_missing_expiry_and_unjustified_are_not_active_waivers(self):
        pending = SecurityException({
            "id": "exc-p",
            "name": "Pending",
            "status": "in_review",
            "expiration_date": "2027-06-30",
            "description": "Pending CISO review",
        })
        self.assertTrue(pending.is_pending())
        self.assertFalse(pending.is_active_waiver(as_of_date="2027-01-15"))

        no_expiry = SecurityException({
            "id": "exc-ne",
            "name": "No Expiry",
            "status": "approved",
            "expiration_date": None,
            "description": "Indefinite waiver not allowed",
        })
        self.assertFalse(no_expiry.is_active_waiver(as_of_date="2027-01-15"))

        no_reason = SecurityException({
            "id": "exc-nr",
            "name": "No Justification",
            "status": "approved",
            "expiration_date": "2027-06-30",
            "description": "",
            "observation": "",
        })
        self.assertFalse(no_reason.is_active_waiver(as_of_date="2027-01-15"))


class TestEsbPhasedEnforcementSbDGates(unittest.TestCase):
    """End-to-end SbD tests for ESB phased authentication enforcement with Security Exceptions."""

    def _build_mock_esb_env(
        self,
        exceptions_list=None,
        existing_scenarios=None,
        enforcement_eta="2027-06-01",
        enforcement_status="in_progress",
        enforcement_commitment="committed",
        enforcement_priority=1,
    ):
        app_name = "Enterprise-ESB-Next"
        mgr = ExamplesManager(folder_name="Example Applications")

        perimeter_dict = MagicMock()
        perimeter_dict.get_id_from_name.return_value = "perim-esb"
        perimeter_dict.get_folder_uuid_from_perimeter_id.return_value = "folder-1"
        perimeter_dict.get_owner_id_from_perimeter_id.return_value = "actor-owner"

        asset_obj = MagicMock()
        asset_obj.get_lifecycle_stage.return_value = "implementing"
        asset_dict = MagicMock()
        asset_dict.get_asset_id_from_perimeter_id.return_value = "asset-esb"
        asset_dict.get_asset_by_id.return_value = asset_obj

        # Requirement Assessments (design-phase new_app + Secret data classification + m2m_api_authentication)
        ra_lifecycle = MagicMock()
        ra_lifecycle.get_id.return_value = "ra-desc"
        ra_lifecycle.get_compliance_assessment_id.return_value = "ca-esb"
        ra_lifecycle.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:application_description"
        ra_lifecycle.get_requirement_ref_id.return_value = "application_description"
        ra_lifecycle.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:application_description:q3": "urn:intuitem:risk:req_node:appsec:application_description:q3:c1",
        }
        ra_lifecycle.get_requirement_json.return_value = {
            "requirement": {"urn": "urn:intuitem:risk:req_node:appsec:application_description"},
            "observation": "",
        }
        ra_lifecycle.get_applied_control_ids.return_value = []
        ra_lifecycle.has_selected_answer.return_value = True

        ra_design_hosting = MagicMock()
        ra_design_hosting.get_id.return_value = "ra-dh"
        ra_design_hosting.get_compliance_assessment_id.return_value = "ca-esb"
        ra_design_hosting.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:design_hosting"
        ra_design_hosting.get_requirement_ref_id.return_value = "design_hosting"
        ra_design_hosting.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:design_hosting:q1": "urn:intuitem:risk:req_node:appsec:design_hosting:q1:c2",
            "urn:intuitem:risk:req_node:appsec:design_hosting:q2": "urn:intuitem:risk:req_node:appsec:design_hosting:q2:c1",
        }
        ra_design_hosting.get_requirement_json.return_value = {
            "requirement": {"urn": "urn:intuitem:risk:req_node:appsec:design_hosting"},
        }
        ra_design_hosting.get_applied_control_ids.return_value = []
        ra_design_hosting.has_selected_answer.return_value = True

        ra_hosting = MagicMock()
        ra_hosting.get_id.return_value = "ra-h"
        ra_hosting.get_compliance_assessment_id.return_value = "ca-esb"
        ra_hosting.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:hosting"
        ra_hosting.get_requirement_ref_id.return_value = "hosting"
        ra_hosting.get_answers.return_value = {}
        ra_hosting.get_requirement_json.return_value = {
            "requirement": {"urn": "urn:intuitem:risk:req_node:appsec:hosting"},
        }
        ra_hosting.get_applied_control_ids.return_value = []
        ra_hosting.has_selected_answer.return_value = False

        ra_data_class = MagicMock()
        ra_data_class.get_id.return_value = "ra-dc"
        ra_data_class.get_compliance_assessment_id.return_value = "ca-esb"
        ra_data_class.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:data_classification"
        ra_data_class.get_requirement_ref_id.return_value = "data_classification"
        ra_data_class.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:data_classification:q1": "urn:intuitem:risk:req_node:appsec:data_classification:q1:c4",
            "urn:intuitem:risk:req_node:appsec:data_classification:q2": "urn:intuitem:risk:req_node:appsec:data_classification:q2:c4",
        }
        ra_data_class.get_requirement_json.return_value = {
            "requirement": {"urn": "urn:intuitem:risk:req_node:appsec:data_classification"},
        }
        ra_data_class.get_applied_control_ids.return_value = []
        ra_data_class.has_selected_answer.return_value = True

        ra_m2m = MagicMock()
        ra_m2m.get_id.return_value = "ra-m2m"
        ra_m2m.get_compliance_assessment_id.return_value = "ca-esb"
        ra_m2m.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:m2m_api_authentication"
        ra_m2m.get_requirement_ref_id.return_value = "m2m_api_authentication"
        ra_m2m.get_answers.return_value = {}
        ra_m2m.get_requirement_json.return_value = {
            "requirement": {"urn": "urn:intuitem:risk:req_node:appsec:m2m_api_authentication"},
        }
        ra_m2m.get_applied_control_ids.return_value = ["ctrl-cap", "ctrl-enf"]
        ra_m2m.has_selected_answer.return_value = False

        ca_obj = MagicMock()
        ca_obj.get_id.return_value = "ca-esb"
        ca_obj.get_perimeter_id.return_value = "perim-esb"
        ca_obj.get_framework_id.return_value = "fw-appsec"
        ca_obj.get_selected_implementation_groups.return_value = ["info", "new_app"]
        ca_obj.json_object = {"selected_implementation_groups": ["info", "new_app"]}

        compliance_dict = MagicMock()
        compliance_dict.get_compliance_assessments.return_value = {"ca-esb": ca_obj}
        compliance_dict.requirement_assessments.get_requirement_assessments.return_value = {
            "ra-desc": ra_lifecycle,
            "ra-dh": ra_design_hosting,
            "ra-h": ra_hosting,
            "ra-dc": ra_data_class,
            "ra-m2m": ra_m2m,
        }
        compliance_dict._is_pre_production_lifecycle.return_value = True

        # Controls: M2M Capability is ACTIVE (built for Day 1), M2M Enforcement is P1 IN_PROGRESS + COMMITTED
        ctrl_cap = AppliedControl({
            "id": "ctrl-cap",
            "name": f"Support strong Machine-to-Machine (M2M) / ESB client authentication on {app_name}",
            "status": "active",
            "priority": 1,
            "commitment_state": "fulfilled",
            "eta": "2027-01-10",
            "committed_eta": "2027-01-10",
            "assets": ["asset-esb"],
            "requirement_assessments": ["ra-m2m"],
            "reference_control": {"id": "rc-cap"},
        })
        ctrl_enf = AppliedControl({
            "id": "ctrl-enf",
            "name": f"Enforce M2M / ESB client authentication across all consuming applications on {app_name}",
            "status": enforcement_status,
            "priority": enforcement_priority,
            "commitment_state": enforcement_commitment,
            "eta": enforcement_eta,
            "committed_eta": enforcement_eta,
            "assets": ["asset-esb"],
            "requirement_assessments": ["ra-m2m"],
            "reference_control": {"id": "rc-enf"},
        })
        applied_control_dict = MagicMock()
        applied_control_dict.get_controls.return_value = {"ctrl-cap": ctrl_cap, "ctrl-enf": ctrl_enf}

        rc_cap = MagicMock()
        rc_cap.get_id.return_value = "rc-cap"
        rc_enf = MagicMock()
        rc_enf.get_id.return_value = "rc-enf"
        reference_control_dict = MagicMock()

        def _get_rc(ident):
            s = str(ident or "")
            if "m2m_auth_capability" in s:
                return rc_cap
            if "m2m_auth_enforcement" in s:
                return rc_enf
            return None

        reference_control_dict.get_control_from_id.side_effect = _get_rc

        fw_obj = MagicMock()
        fw_obj.json_object = {"ref_id": "appsec"}
        fw_obj.get_name.return_value = "appsec"
        framework_dict = MagicMock()
        framework_dict.get_framework_by_identifier.return_value = fw_obj

        ra_risk = MagicMock()
        ra_risk.get_id.return_value = "risk-a-esb"
        ra_risk.get_perimeter_id.return_value = "perim-esb"
        risk_assessment_dict = MagicMock()
        risk_assessment_dict.get_risk_assessments.return_value = {"risk-a-esb": ra_risk}

        risk_scenario_dict = MagicMock()
        risk_scenario_dict.get_risk_scenarios.return_value = existing_scenarios or {}
        risk_scenario_dict.delete_risk_scenario.return_value = False

        sec_exc_dict = SecurityExceptionDict(exceptions_list=exceptions_list or [])

        mock_data = {
            "perimeter_dict": perimeter_dict,
            "asset_dict": asset_dict,
            "compliance_assessment_dict": compliance_dict,
            "compliance_dict": compliance_dict,
            "applied_control_dict": applied_control_dict,
            "reference_control_dict": reference_control_dict,
            "framework_dict": framework_dict,
            "risk_assessment_dict": risk_assessment_dict,
            "risk_scenario_dict": risk_scenario_dict,
            "risk_matrix_dict": MagicMock(),
            "security_exception_dict": sec_exc_dict,
            "user_dict": MagicMock(),
            "vulnerability_dict": None,
            "threat_dict": None,
        }
        mgr._init_data = MagicMock(return_value=mock_data)
        mgr._sync_asset_lifecycle_stage = MagicMock(return_value="active")
        return mgr, mock_data, app_name

    def test_p1_enforcement_without_exception_blocks_gate2(self):
        mgr, _, app_name = self._build_mock_esb_env(exceptions_list=[])
        res = mgr.check_go_live_readiness(app_name, as_of_date="2027-01-15")
        self.assertFalse(res["ready"])
        self.assertEqual(res["gate_status"], "blocked")
        self.assertEqual(res["blocking_open_count"], 1)
        self.assertEqual(res["exception_waived_count"], 0)

    def test_pending_security_exception_blocks_with_clear_message(self):
        mgr, _, app_name = self._build_mock_esb_env(
            exceptions_list=[{
                "id": "exc-pend",
                "name": "ESB Phased Auth Migration",
                "status": "in_review",
                "expiration_date": "2027-06-30",
                "description": "VLAN isolation + SIEM alerting while legacy apps onboard.",
                "applied_controls": ["ctrl-enf"],
            }]
        )
        res = mgr.check_go_live_readiness(app_name, as_of_date="2027-01-15")
        self.assertFalse(res["ready"])
        self.assertEqual(res["gate_status"], "blocked")
        self.assertEqual(len(res["pending_security_exceptions"]), 1)
        self.assertTrue(any("pending approval" in b for b in res["blockers"]))

    def test_expired_security_exception_blocks_gate2(self):
        mgr, _, app_name = self._build_mock_esb_env(
            exceptions_list=[{
                "id": "exc-exp",
                "name": "Expired ESB Waiver",
                "status": "approved",
                "expiration_date": "2027-01-01",
                "description": "Previously approved waiver.",
                "applied_controls": ["ctrl-enf"],
            }]
        )
        res = mgr.check_go_live_readiness(app_name, as_of_date="2027-01-15")
        self.assertFalse(res["ready"])
        self.assertEqual(len(res["expired_security_exceptions"]), 1)
        self.assertTrue(any("expired" in b.lower() for b in res["blockers"]))

    def test_eta_exceeding_exception_expiration_blocks_gate2(self):
        mgr, _, app_name = self._build_mock_esb_env(
            enforcement_eta="2027-09-01",
            exceptions_list=[{
                "id": "exc-short",
                "name": "Too-Short ESB Waiver",
                "status": "approved",
                "expiration_date": "2027-06-30",
                "description": "VLAN isolation + IP allow-listing.",
                "applied_controls": ["ctrl-enf"],
            }],
        )
        res = mgr.check_go_live_readiness(app_name, as_of_date="2027-01-15")
        self.assertFalse(res["ready"])
        self.assertEqual(len(res["invalid_security_exceptions"]), 1)
        self.assertEqual(res["invalid_security_exceptions"][0]["reason"], "eta_exceeds_expiration")
        self.assertTrue(any("exceeds Security Exception expiration_date" in b for b in res["blockers"]))

    def test_approved_exception_raises_interim_risk_and_enables_conditional_go_live_and_promotion(self):
        approved_exc = {
            "id": "exc-ok",
            "name": "ESB Phased M2M Authentication Rollout",
            "status": "approved",
            "severity": 3,
            "expiration_date": "2027-06-30",
            "description": "ESB supports mTLS & OAuth2 on Day 1. Legacy consumers migrate in 3 waves; VLAN segmentation, IP allow-listing, and SIEM alerting on unauthenticated calls enforced as compensating controls.",
            "applied_controls": ["ctrl-enf"],
            "requirement_assessments": ["ra-m2m"],
            "assets": ["asset-esb"],
        }
        mgr, mock_data, app_name = self._build_mock_esb_env(
            enforcement_eta="2027-06-01",
            exceptions_list=[approved_exc],
        )

        # 1. evaluate_design_phase_controls raises an interim Risk Scenario for the waived control
        eval_res = mgr.evaluate_design_phase_controls(app_name)
        self.assertEqual(eval_res["waived_count"], 1)
        self.assertEqual(
            eval_res["waived_scenarios"],
            ["Unauthorized access or lateral movement via unauthenticated M2M / ESB endpoints"],
        )
        mock_data["risk_scenario_dict"].create_risk_scenario.assert_called_once()
        call_args = mock_data["risk_scenario_dict"].create_risk_scenario.call_args
        # Current likelihood = 3 (1/2 controls waived = 50%), Impact = 4 (Secret), Residual proba = 1 (planned mitigation linked!)
        self.assertEqual(call_args.args[3], 3)
        self.assertEqual(call_args.args[4], 4)
        self.assertEqual(call_args.args[5], 1)
        self.assertEqual(call_args.args[7], ["ctrl-cap"])  # existing_applied_controls
        self.assertEqual(call_args.args[8], ["ctrl-enf"])  # applied_controls (committed phased rollout!)

        # 2. If interim Risk Scenario is still 'open', Gate 2 blocks until leadership treats/accepts it
        mock_data["risk_scenario_dict"].get_risk_scenarios.return_value = {
            "sc-1": {
                "id": "sc-1",
                "name": "Unauthorized access or lateral movement via unauthenticated M2M / ESB endpoints",
                "risk_assessment": {"id": "risk-a-esb"},
                "treatment": "open",
                "current_level": 3,
            }
        }
        blocked_open_risk = mgr.check_go_live_readiness(app_name, as_of_date="2027-01-15")
        self.assertFalse(blocked_open_risk["ready"])
        self.assertEqual(blocked_open_risk["exception_waived_count"], 1)
        self.assertEqual(blocked_open_risk["blocking_open_count"], 0)
        self.assertTrue(any("Risk Scenario(s) are still open" in b for b in blocked_open_risk["blockers"]))

        # 3. Once leadership sets Risk Scenario treatment to 'mitigate' (or 'accept'), Gate 2 -> CONDITIONAL GO-LIVE
        mock_data["risk_scenario_dict"].get_risk_scenarios.return_value = {
            "sc-1": {
                "id": "sc-1",
                "name": "Unauthorized access or lateral movement via unauthenticated M2M / ESB endpoints",
                "risk_assessment": {"id": "risk-a-esb"},
                "treatment": "mitigate",
                "current_level": 3,
            }
        }
        cond_res = mgr.check_go_live_readiness(app_name, as_of_date="2027-01-15")
        self.assertTrue(cond_res["ready"])
        self.assertTrue(cond_res["conditional_go_live"])
        self.assertEqual(cond_res["gate_status"], "conditional")
        self.assertEqual(cond_res["exception_waived_count"], 1)
        self.assertEqual(cond_res["blocking_open_count"], 0)
        self.assertEqual(cond_res["exception_waived_controls"][0]["security_exception"]["id"], "exc-ok")

        # 4. Strict gate mode still blocks even with an approved Security Exception
        strict_res = mgr.check_go_live_readiness(app_name, as_of_date="2027-01-15", strict=True)
        self.assertFalse(strict_res["ready"])
        self.assertEqual(strict_res["gate_status"], "blocked")

        # 5. Promote to production succeeds cleanly WITHOUT --force and records the exception waiver
        promo = mgr.promote_to_production(app_name, as_of_date="2027-01-15", force=False)
        self.assertTrue(promo["promoted"])
        self.assertTrue(promo["conditional_go_live"])
        self.assertFalse(promo["forced"])
        self.assertEqual(promo["gate_status"], "conditional")
        self.assertEqual(promo["preserved_controls_count"], 2)
        self.assertTrue(any("Security Exception" in a for a in promo["actions"]))
        self.assertIn("Security-Exception-waived", promo["message"])

    @unittest.skipUnless(HAS_FLASK, "Flask is required for Web API tests")
    def test_web_api_design_exceptions_endpoints(self):
        mock_mgr = MagicMock()
        mock_mgr.get_design_security_exceptions.return_value = {
            "app_name": "Enterprise-ESB-Next",
            "total": 1,
            "active_waivers_count": 1,
            "pending_count": 0,
            "expired_count": 0,
            "security_exceptions": [{"id": "exc-1", "name": "ESB Waiver", "status": "approved"}],
        }
        mock_mgr.create_design_security_exception.return_value = {
            "app_name": "Enterprise-ESB-Next",
            "created": True,
            "security_exception": {"id": "exc-2", "name": "New Waiver", "status": "approved"},
        }
        mock_mgr.update_design_security_exception.return_value = {
            "app_name": "Enterprise-ESB-Next",
            "updated": True,
            "security_exception": {"id": "exc-2", "status": "resolved"},
        }

        app = create_app(manager=mock_mgr)
        client = app.test_client()

        resp_get = client.get("/api/design-exceptions/Enterprise-ESB-Next")
        self.assertEqual(resp_get.status_code, 200)
        self.assertEqual(resp_get.get_json()["active_waivers_count"], 1)

        resp_post = client.post(
            "/api/design-exceptions",
            json={
                "app_name": "Enterprise-ESB-Next",
                "name": "New Waiver",
                "control_ids": ["ctrl-enf"],
                "expiration_date": "2027-06-30",
                "description": "Compensating VLAN ACLs",
                "status": "approved",
            },
        )
        self.assertEqual(resp_post.status_code, 200)
        self.assertTrue(resp_post.get_json()["created"])

        resp_upd = client.post(
            "/api/design-exceptions",
            json={
                "app_name": "Enterprise-ESB-Next",
                "exception_id": "exc-2",
                "status": "resolved",
            },
        )
        self.assertEqual(resp_upd.status_code, 200)
        self.assertTrue(resp_upd.get_json()["updated"])

    def test_create_design_security_exception_updates_existing_non_closed_same_name_for_same_control(self):
        mgr, mock_data, app_name = self._build_mock_esb_env(
            exceptions_list=[{
                "id": "exc-existing",
                "name": "Phased Rollout Exception: Enforce M2M",
                "folder": {"id": "folder-1"},
                "status": "in_review",
                "expiration_date": "2027-06-30",
                "description": "Initial draft",
                "applied_controls": ["ctrl-enf"],
                "requirement_assessments": ["ra-m2m"],
                "assets": ["asset-esb"],
            }]
        )

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            if endpoint == "/api/security-exceptions/exc-existing/" and method == "PATCH":
                return {
                    "id": "exc-existing",
                    "name": "Phased Rollout Exception: Enforce M2M",
                    "folder": {"id": "folder-1"},
                    "status": payload["status"],
                    "expiration_date": payload["expiration_date"],
                    "description": payload["description"],
                    "applied_controls": payload["applied_controls"],
                }
            raise AssertionError(f"Unexpected API call: {method} {endpoint}")

        with patch("classes.controls.security_exception.utils.get_return", side_effect=_fake_api):
            res = mgr.create_design_security_exception(
                app_name=app_name,
                name="Phased Rollout Exception: Enforce M2M",
                control_ids=["ctrl-enf"],
                expiration_date="2027-08-15",
                description="Approved compensating controls",
                status="approved",
                evaluate_after=False,
            )

        self.assertFalse(res["created"])
        self.assertTrue(res["updated"])
        self.assertEqual(res["security_exception"]["id"], "exc-existing")
        self.assertEqual(res["security_exception"]["status"], "approved")
        self.assertEqual(res["security_exception"]["expiration_date"], "2027-08-15")

    def test_create_design_security_exception_disambiguates_name_when_closed_or_other_control_exists(self):
        mgr, _, app_name = self._build_mock_esb_env(
            exceptions_list=[{
                "id": "exc-old",
                "name": "Phased Rollout Exception: Enforce M2M",
                "folder": {"id": "folder-1"},
                "status": "expired",
                "expiration_date": "2026-12-31",
                "description": "Old expired waiver",
                "applied_controls": ["ctrl-enf"],
            }]
        )
        posted_names = []

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            if endpoint == "/api/security-exceptions/" and method == "POST":
                posted_names.append(payload["name"])
                return {
                    "id": "exc-new",
                    "name": payload["name"],
                    "folder": {"id": "folder-1"},
                    "status": payload["status"],
                    "expiration_date": payload["expiration_date"],
                    "description": payload["description"],
                    "applied_controls": payload["applied_controls"],
                }
            raise AssertionError(f"Unexpected API call: {method} {endpoint}")

        with patch("classes.controls.security_exception.utils.get_return", side_effect=_fake_api):
            res = mgr.create_design_security_exception(
                app_name=app_name,
                name="Phased Rollout Exception: Enforce M2M",
                control_ids=["ctrl-enf"],
                expiration_date="2027-06-30",
                description="Renewed waiver",
                status="approved",
                evaluate_after=False,
            )

        self.assertTrue(res["created"])
        self.assertFalse(res["updated"])
        self.assertEqual(posted_names, ["Phased Rollout Exception: Enforce M2M (2027-06-30)"])

    def test_create_design_security_exception_retries_on_api_400_duplicate_scope_name(self):
        mgr, _, app_name = self._build_mock_esb_env(exceptions_list=[])
        posted_names = []

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            if endpoint == "/api/security-exceptions/" and method == "POST":
                posted_names.append(payload["name"])
                if len(posted_names) == 1:
                    return {
                        "error": 400,
                        "details": {
                            "name": f"{payload['name']} is already used in this scope. Please choose another value."
                        },
                    }
                return {
                    "id": "exc-retried",
                    "name": payload["name"],
                    "folder": {"id": "folder-1"},
                    "status": payload["status"],
                    "expiration_date": payload["expiration_date"],
                    "description": payload["description"],
                    "applied_controls": payload["applied_controls"],
                }
            raise AssertionError(f"Unexpected API call: {method} {endpoint}")

        with patch("classes.controls.security_exception.utils.get_return", side_effect=_fake_api):
            res = mgr.create_design_security_exception(
                app_name=app_name,
                name="Phased Rollout Exception: Enforce M2M",
                control_ids=["ctrl-enf"],
                expiration_date="2027-06-30",
                description="Compensating controls",
                status="approved",
                evaluate_after=False,
            )

        self.assertTrue(res["created"])
        self.assertEqual(
            posted_names,
            [
                "Phased Rollout Exception: Enforce M2M",
                "Phased Rollout Exception: Enforce M2M (2027-06-30)",
            ],
        )

    def test_hydrate_reverse_links_restores_applied_controls_and_ras_from_read_serializer(self):
        # Simulate CISO Assistant v4.4+ SecurityExceptionReadSerializer omitting applied_controls / requirement_assessments
        exc_dict = SecurityExceptionDict(
            exceptions_list=[{
                "id": "exc-1",
                "name": "Phased Rollout Exception: SAST/DAST",
                "status": "approved",
                "expiration_date": "2027-03-31",
                "description": "Not in place company-wide yet",
                "associated_objects_count": 2,
            }]
        )
        self.assertEqual(exc_dict.get_exceptions_for_control("ctrl-1"), [])

        ctrl = AppliedControl({
            "id": "ctrl-1",
            "name": "Automate SAST and DAST",
            "status": "to_do",
            "security_exceptions": [{"id": "exc-1", "str": "Phased Rollout Exception: SAST/DAST"}],
        })
        ac_dict = MagicMock()
        ac_dict.get_controls.return_value = {"ctrl-1": ctrl}

        ra = MagicMock()
        ra.get_id.return_value = "ra-1"
        ra.get_requirement_json.return_value = {
            "id": "ra-1",
            "security_exceptions": [{"id": "exc-1", "str": "Phased Rollout Exception: SAST/DAST"}],
        }
        ca_dict = MagicMock()
        ca_dict.requirement_assessments.get_requirement_assessments.return_value = {"ra-1": ra}

        exc_dict.hydrate_reverse_links(applied_control_dict=ac_dict, compliance_assessment_dict=ca_dict)

        matched = exc_dict.get_exceptions_for_control("ctrl-1")
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0].get_id(), "exc-1")
        self.assertEqual(matched[0].get_applied_control_ids(), ["ctrl-1"])
        self.assertEqual(matched[0].get_requirement_assessment_ids(), ["ra-1"])
        self.assertTrue(matched[0].is_active_waiver(as_of_date="2026-12-29"))

    def test_security_exception_dict_resolves_missing_links_via_filtered_endpoints(self):
        def _fake_get_all(endpoint, force_reload=False, **kwargs):
            if endpoint == "/api/security-exceptions/":
                return [{
                    "id": "exc-live-1",
                    "name": "Phased Rollout Exception: SAST/DAST",
                    "status": "approved",
                    "expiration_date": "2027-03-31",
                    "description": "Not in place company-wide yet",
                    "associated_objects_count": 2,
                }]
            if endpoint == "/api/applied-controls/?security_exceptions=exc-live-1":
                return [{"id": "ctrl-live-1", "name": "Automate SAST and DAST"}]
            if endpoint == "/api/requirement-assessments/?security_exceptions=exc-live-1":
                return [{"id": "ra-live-1"}]
            return []

        with patch("classes.controls.security_exception.utils.get_all_results", side_effect=_fake_get_all):
            exc_dict = SecurityExceptionDict()

        matched = exc_dict.get_exceptions_for_control("ctrl-live-1")
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0].get_id(), "exc-live-1")
        self.assertEqual(matched[0].get_applied_control_ids(), ["ctrl-live-1"])
        self.assertEqual(matched[0].get_requirement_assessment_ids(), ["ra-live-1"])
        self.assertTrue(matched[0].is_active_waiver(as_of_date="2026-12-29"))

    def test_delete_security_exception_and_remove_application_cleans_up_exceptions(self):
        exc_dict = SecurityExceptionDict(
            exceptions_list=[
                {
                    "id": "exc-app-ctrl",
                    "name": "Phased Rollout Exception: Enforce M2M",
                    "status": "approved",
                    "applied_controls": ["ctrl-enf"],
                    "assets": [],
                },
                {
                    "id": "exc-app-asset",
                    "name": "Legacy Exception",
                    "status": "approved",
                    "applied_controls": [],
                    "assets": ["asset-esb"],
                },
                {
                    "id": "exc-other-app",
                    "name": "Phased Rollout Exception: Something on OtherApp",
                    "status": "approved",
                    "applied_controls": ["ctrl-other"],
                    "assets": ["asset-other"],
                },
            ]
        )

        deleted_urls = []

        def _fake_delete(endpoint, method="GET", **kwargs):
            if method == "DELETE":
                deleted_urls.append(endpoint)
                return True
            return {}

        mgr, mock_data, app_name = self._build_mock_esb_env()
        mock_data["security_exception_dict"] = exc_dict
        mock_data["entity_dict"] = MagicMock(get_id_from_name=MagicMock(return_value=None))
        mock_data["entity_assessment_dict"] = MagicMock(get_entity_assessments=MagicMock(return_value=[]))
        mock_data["entity_representative_dict"] = MagicMock()
        mock_data["findings_assessment_dict"] = None
        mock_data["finding_dict"] = None
        mock_data["task_template_dict"] = None
        mock_data["risk_acceptance_dict"] = None
        mock_data["asset_dict"].get_asset_id_from_perimeter_name.return_value = "asset-esb"
        mock_data["asset_dict"].delete_asset.return_value = True
        mock_data["perimeter_dict"].delete_perimeter.return_value = True
        mock_data["applied_control_dict"].delete_applied_control.return_value = True
        mock_data["compliance_assessment_dict"].delete_compliance_assessment.return_value = True
        mock_data["risk_assessment_dict"].delete_risk_assessment.return_value = True
        mock_data["risk_scenario_dict"].delete_scenarios_for_risk_assessment.return_value = 0

        with patch("classes.controls.security_exception.utils.get_return", side_effect=_fake_delete):
            res = mgr.remove_example_application(app_name)

        self.assertEqual(res["security_exceptions_deleted"], 2)
        self.assertEqual(
            sorted(deleted_urls),
            [
                "/api/security-exceptions/exc-app-asset/",
                "/api/security-exceptions/exc-app-ctrl/",
            ],
        )
        self.assertNotIn("exc-app-ctrl", exc_dict.get_security_exceptions())
        self.assertNotIn("exc-app-asset", exc_dict.get_security_exceptions())
        self.assertIn("exc-other-app", exc_dict.get_security_exceptions())

    def test_parse_risk_level_and_high_risk_threshold_helpers(self):
        self.assertEqual(HIGH_RISK_ACCEPTANCE_THRESHOLD, 3)
        self.assertEqual(parse_risk_level(1), 1)
        self.assertEqual(parse_risk_level(2), 2)
        self.assertEqual(parse_risk_level(3), 3)
        self.assertEqual(parse_risk_level(4), 4)
        self.assertEqual(parse_risk_level("Medium"), 2)
        self.assertEqual(parse_risk_level("High"), 3)
        self.assertEqual(parse_risk_level("Critical"), 4)
        # CISO Assistant 0-based matrix dicts with semantic names
        self.assertEqual(parse_risk_level({"id": 0, "name": "Low"}), 1)
        self.assertEqual(parse_risk_level({"id": 1, "name": "Medium"}), 2)
        self.assertEqual(parse_risk_level({"id": 2, "name": "High"}), 3)
        self.assertEqual(parse_risk_level({"id": 3, "name": "Critical"}), 4)
        self.assertIsNone(parse_risk_level(None))

        self.assertFalse(is_high_or_critical_risk_level(1))
        self.assertFalse(is_high_or_critical_risk_level({"id": 1, "name": "Medium"}))
        self.assertTrue(is_high_or_critical_risk_level(3))
        self.assertTrue(is_high_or_critical_risk_level({"id": 2, "name": "High"}))
        # Fail-safe: unknown risk level requires formal acceptance
        self.assertTrue(is_high_or_critical_risk_level(None))

    def test_low_medium_interim_risk_delegated_under_approved_security_exception(self):
        """Low/Medium open interim Risk Scenario linked to an approved time-bound Security Exception
        is temporarily accepted under CISO delegated appetite without requiring a separate RiskAcceptance."""
        approved_exc = {
            "id": "exc-med",
            "name": "ESB Phased M2M Rollout (Medium Risk)",
            "status": "approved",
            "severity": 2,
            "expiration_date": "2027-06-30",
            "description": "VLAN segmentation + IP allow-listing while legacy apps migrate.",
            "applied_controls": ["ctrl-enf"],
            "requirement_assessments": ["ra-m2m"],
            "assets": ["asset-esb"],
        }
        existing_scenarios = {
            "sc-med": {
                "id": "sc-med",
                "name": "Unauthorized access or lateral movement via unauthenticated M2M / ESB endpoints",
                "risk_assessment": {"id": "risk-a-esb"},
                "treatment": "open",
                "current_level": {"id": 1, "name": "Medium"},
                "existing_applied_controls": [{"id": "ctrl-cap"}],
                "applied_controls": [{"id": "ctrl-enf"}],
            }
        }
        mgr, _, app_name = self._build_mock_esb_env(
            enforcement_eta="2027-06-01",
            exceptions_list=[approved_exc],
            existing_scenarios=existing_scenarios,
        )
        res = mgr.check_go_live_readiness(app_name, as_of_date="2027-01-15")
        self.assertTrue(res["ready"])
        self.assertEqual(res["gate_status"], "conditional")
        self.assertEqual(len(res["delegated_exception_risk_scenarios"]), 1)
        self.assertEqual(len(res["high_risk_waived_scenarios_requiring_acceptance"]), 0)
        self.assertEqual(len(res["unaccepted_risk_scenarios"]), 0)
        self.assertTrue(res["accepted_risk_scenarios"][0]["accepted_via_security_exception"])
        self.assertFalse(res["accepted_risk_scenarios"][0]["requires_formal_risk_acceptance"])
        self.assertTrue(any("Delegated Temporary Risk Acceptance" in w for w in res["warnings"]))
        # Security exception summary reflects delegated temp acceptance & linked scenario
        self.assertEqual(len(res["security_exceptions"][0]["linked_risk_scenarios"]), 1)
        self.assertTrue(res["security_exceptions"][0]["delegated_temp_acceptance"])
        self.assertFalse(res["security_exceptions"][0]["requires_formal_risk_acceptance"])

    def test_high_critical_interim_risk_requires_formal_risk_acceptance_and_checks_expiry_alignment(self):
        """High/Critical open interim Risk Scenario linked to a Security Exception blocks Go-Live
        until paired with a formal business RiskAcceptance, and warns if RA expiry doesn't cover exception expiry."""
        approved_exc = {
            "id": "exc-high",
            "name": "ESB Phased M2M Rollout (High Risk)",
            "status": "approved",
            "severity": 3,
            "expiration_date": "2027-06-30",
            "description": "VLAN segmentation + SIEM alerting during migration.",
            "applied_controls": ["ctrl-enf"],
            "requirement_assessments": ["ra-m2m"],
            "assets": ["asset-esb"],
        }
        existing_scenarios = {
            "sc-high": {
                "id": "sc-high",
                "name": "Unauthorized access or lateral movement via unauthenticated M2M / ESB endpoints",
                "risk_assessment": {"id": "risk-a-esb"},
                "treatment": "open",
                "current_level": 3,
                "existing_applied_controls": ["ctrl-cap"],
                "applied_controls": ["ctrl-enf"],
            }
        }
        mgr, mock_data, app_name = self._build_mock_esb_env(
            enforcement_eta="2027-06-01",
            exceptions_list=[approved_exc],
            existing_scenarios=existing_scenarios,
        )

        # 1. Without a formal RiskAcceptance -> blocked with explicit High/Critical blocker
        blocked = mgr.check_go_live_readiness(app_name, as_of_date="2027-01-15")
        self.assertFalse(blocked["ready"])
        self.assertEqual(blocked["gate_status"], "blocked")
        self.assertEqual(len(blocked["high_risk_waived_scenarios_requiring_acceptance"]), 1)
        self.assertEqual(len(blocked["delegated_exception_risk_scenarios"]), 0)
        self.assertTrue(blocked["unaccepted_risk_scenarios"][0]["requires_formal_risk_acceptance"])
        self.assertTrue(any("exceed CISO delegated appetite" in b for b in blocked["blockers"]))
        self.assertTrue(blocked["security_exceptions"][0]["requires_formal_risk_acceptance"])

        # 2. With an active RiskAcceptance whose expiry_date is earlier than exception expiration -> ready + alignment warning
        mock_data["risk_acceptance_dict"] = RiskAcceptanceDict(
            acceptances_list=[
                {
                    "id": "ra-short",
                    "name": "Short Temp Risk Acceptance",
                    "state": "accepted",
                    "expiry_date": "2027-03-31",
                    "risk_scenarios": ["sc-high"],
                }
            ]
        )
        warned = mgr.check_go_live_readiness(app_name, as_of_date="2027-01-15")
        self.assertTrue(warned["ready"])
        self.assertEqual(warned["gate_status"], "conditional")
        self.assertEqual(len(warned["risk_acceptance_expiry_mismatches"]), 1)
        self.assertTrue(any("Expiry Alignment" in w for w in warned["warnings"]))

        # 3. With matching RiskAcceptance expiry_date (>= exception expiration) -> clean conditional Go-Live
        mock_data["risk_acceptance_dict"] = RiskAcceptanceDict(
            acceptances_list=[
                {
                    "id": "ra-aligned",
                    "name": "Aligned Temp Risk Acceptance",
                    "state": "accepted",
                    "expiry_date": "2027-06-30",
                    "risk_scenarios": ["sc-high"],
                }
            ]
        )
        aligned = mgr.check_go_live_readiness(app_name, as_of_date="2027-01-15")
        self.assertTrue(aligned["ready"])
        self.assertEqual(aligned["gate_status"], "conditional")
        self.assertEqual(len(aligned["risk_acceptance_expiry_mismatches"]), 0)
        self.assertFalse(any("Expiry Alignment" in w for w in aligned["warnings"]))

    def test_unevaluated_p1_waived_control_blocks_while_p3_warns(self):
        """A P1/P2 waived control with no interim Risk Scenario blocks Go-Live until evaluated."""
        approved_exc = {
            "id": "exc-p1",
            "name": "ESB Phased M2M Rollout",
            "status": "approved",
            "expiration_date": "2027-06-30",
            "description": "Compensating VLAN ACLs.",
            "applied_controls": ["ctrl-enf"],
        }
        mgr, _, app_name = self._build_mock_esb_env(
            enforcement_eta="2027-06-01",
            enforcement_priority=1,
            exceptions_list=[approved_exc],
            existing_scenarios={},
        )
        res_p1 = mgr.check_go_live_readiness(app_name, as_of_date="2027-01-15")
        self.assertFalse(res_p1["ready"])
        self.assertTrue(any("P1/P2 Security-Exception-waived control(s) have no interim Risk Scenario" in b for b in res_p1["blockers"]))

    def test_create_design_security_exception_auto_pairs_risk_acceptance_for_high_risk(self):
        """When auto_create_risk_acceptance=True and linked interim scenario is High/Critical,
        create_design_security_exception automatically creates a paired time-bound Risk Acceptance."""
        existing_scenarios = {
            "sc-high": {
                "id": "sc-high",
                "name": "Unauthorized access or lateral movement via unauthenticated M2M / ESB endpoints",
                "risk_assessment": {"id": "risk-a-esb"},
                "treatment": "open",
                "current_level": 3,
                "applied_controls": ["ctrl-enf"],
            }
        }
        mgr, mock_data, app_name = self._build_mock_esb_env(
            enforcement_eta="2027-06-01",
            exceptions_list=[],
            existing_scenarios=existing_scenarios,
        )
        mock_data["risk_acceptance_dict"] = RiskAcceptanceDict(acceptances_list=[])
        mgr.evaluate_design_phase_controls = MagicMock(return_value={"waived_scenarios": ["sc-high"]})
        mgr.create_risk_acceptance = MagicMock(
            return_value={"created": True, "risk_acceptance": {"id": "ra-auto", "expiry_date": "2027-06-30"}}
        )

        def _fake_post(endpoint, method="GET", payload=None, **kwargs):
            if endpoint == "/api/security-exceptions/" and method == "POST":
                return {
                    "id": "exc-new",
                    "name": payload["name"],
                    "folder": {"id": "folder-1"},
                    "status": payload["status"],
                    "expiration_date": payload["expiration_date"],
                    "description": payload["description"],
                    "applied_controls": payload["applied_controls"],
                }
            raise AssertionError(f"Unexpected API call: {method} {endpoint}")

        with patch("classes.controls.security_exception.utils.get_return", side_effect=_fake_post):
            res = mgr.create_design_security_exception(
                app_name=app_name,
                name="ESB High-Risk Phased Waiver",
                control_ids=["ctrl-enf"],
                expiration_date="2027-06-30",
                description="VLAN isolation + SIEM monitoring.",
                status="approved",
                evaluate_after=True,
                auto_create_risk_acceptance=True,
                risk_approver_email="exec@company.com",
            )

        self.assertTrue(res["requires_formal_risk_acceptance"])
        self.assertFalse(res["delegated_temp_acceptance"])
        self.assertEqual(len(res["linked_risk_scenarios"]), 1)
        self.assertIsNotNone(res["risk_acceptance"])
        mgr.create_risk_acceptance.assert_called_once()
        ra_kwargs = mgr.create_risk_acceptance.call_args.kwargs
        self.assertEqual(ra_kwargs["scenario_ids"], ["sc-high"])
        self.assertEqual(ra_kwargs["expiry_date"], "2027-06-30")
        self.assertEqual(ra_kwargs["approver_email"], "exec@company.com")
        self.assertTrue(ra_kwargs["submit"])


if __name__ == "__main__":
    unittest.main()
