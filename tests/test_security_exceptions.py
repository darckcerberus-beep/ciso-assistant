"""Unit tests for SecurityException models, phased-enforcement SbD Go-Live waivers, and Web API endpoints.

Covers the ESB replacement scenario where M2M authentication capability is implemented
and active at Go-Live (`m2m_auth_capability` = active), while consumer-wide enforcement
(`m2m_auth_enforcement` = in_progress + committed) is rolled out in phases under an
approved, time-bound CISO Assistant Security Exception.
"""

import unittest
from unittest.mock import MagicMock, patch

from classes.controls.applied import AppliedControl
from classes.controls.security_exception import SecurityException, SecurityExceptionDict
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


if __name__ == "__main__":
    unittest.main()
