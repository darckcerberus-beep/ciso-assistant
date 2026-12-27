"""Unit tests for RiskAcceptance models, workflow transitions, Go-Live gate integration, and Web API endpoints."""

import unittest
from unittest.mock import MagicMock, patch

from classes.controls.applied import AppliedControl
from classes.core.risk_acceptance import (
    RISK_ACCEPTANCE_ACTIONS,
    RISK_ACCEPTANCE_STATES,
    RiskAcceptance,
    RiskAcceptanceDict,
)
from classes.core.user import User, UserDict
from classes.examples_manager import ExamplesManager

try:
    from web.app import HAS_FLASK, create_app
except ImportError:
    HAS_FLASK = False
    create_app = None


class TestRiskAcceptanceModel(unittest.TestCase):
    """Tests for RiskAcceptance model helpers, expiry checks, and collection queries."""

    def test_state_predicates_and_expiry(self):
        acc = RiskAcceptance({
            "id": "ra-1",
            "name": "Accept Legacy ESB Unauth Risk",
            "state": "accepted",
            "folder": {"id": "folder-1", "str": "Example Applications"},
            "approver": {"id": "user-ciso", "str": "ciso@example.com"},
            "expiry_date": "2027-06-30",
            "justification": "Temporary risk acceptance during phased legacy consumer cutover.",
            "risk_scenarios": [{"id": "sc-1", "str": "unauthorized_m2m_api_access"}],
        })
        self.assertEqual(acc.get_id(), "ra-1")
        self.assertEqual(acc.get_state(), "accepted")
        self.assertEqual(acc.get_folder_id(), "folder-1")
        self.assertEqual(acc.get_approver_id(), "user-ciso")
        self.assertEqual(acc.get_approver_label(), "ciso@example.com")
        self.assertEqual(acc.get_risk_scenario_ids(), ["sc-1"])
        self.assertTrue(acc.is_accepted())
        self.assertFalse(acc.is_pending())
        self.assertFalse(acc.is_closed())
        self.assertFalse(acc.is_expired(as_of_date="2027-06-30"))
        self.assertTrue(acc.is_active_acceptance(as_of_date="2027-06-30"))
        self.assertTrue(acc.covers_scenario("sc-1"))
        self.assertFalse(acc.covers_scenario("sc-other"))

        # Expired past expiry_date
        self.assertTrue(acc.is_expired(as_of_date="2027-07-01"))
        self.assertFalse(acc.is_active_acceptance(as_of_date="2027-07-01"))

    def test_pending_and_closed_states(self):
        for state in ("created", "submitted"):
            obj = RiskAcceptance({"id": f"ra-{state}", "name": state, "state": state})
            self.assertTrue(obj.is_pending())
            self.assertFalse(obj.is_accepted())
            self.assertFalse(obj.is_active_acceptance())

        for state in ("rejected", "revoked"):
            obj = RiskAcceptance({"id": f"ra-{state}", "name": state, "state": state})
            self.assertTrue(obj.is_closed())
            self.assertFalse(obj.is_pending())
            self.assertFalse(obj.is_active_acceptance())

        # Accepted without expiry_date remains active indefinitely
        no_exp = RiskAcceptance({"id": "ra-noexp", "name": "Permanent", "state": "accepted", "expiry_date": None})
        self.assertFalse(no_exp.is_expired(as_of_date="2099-01-01"))
        self.assertTrue(no_exp.is_active_acceptance(as_of_date="2099-01-01"))

    def test_collection_create_transition_and_delete(self):
        coll = RiskAcceptanceDict(acceptances_list=[])

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            if endpoint == "/api/risk-acceptances/" and method == "POST":
                return {
                    "id": "ra-new",
                    "name": payload["name"],
                    "folder": payload["folder"],
                    "risk_scenarios": payload["risk_scenarios"],
                    "state": "submitted" if payload.get("submit") else "created",
                    "expiry_date": payload.get("expiry_date"),
                    "justification": payload.get("justification", ""),
                }
            if endpoint == "/api/risk-acceptances/ra-new/" and method == "GET":
                existing = coll.get_by_id("ra-new")
                if existing:
                    return existing.get_json()
                return {
                    "id": "ra-new",
                    "name": "Q3 Risk Acceptance",
                    "folder": "folder-1",
                    "risk_scenarios": ["sc-1"],
                    "state": "created",
                    "expiry_date": "2027-06-30",
                    "justification": "Accepted by Risk Committee",
                }
            if endpoint == "/api/risk-acceptances/ra-new/submit/" and method == "POST":
                coll.risk_acceptances["ra-new"].json_object["state"] = "submitted"
                return {}
            if endpoint == "/api/risk-acceptances/ra-new/accept/" and method == "POST":
                coll.risk_acceptances["ra-new"].json_object["state"] = "accepted"
                return {}
            if endpoint == "/api/risk-acceptances/ra-new/revoke/" and method == "POST":
                coll.risk_acceptances["ra-new"].json_object["state"] = "revoked"
                return {}
            if endpoint == "/api/risk-acceptances/ra-new/" and method == "DELETE":
                return True
            raise AssertionError(f"Unexpected call: {method} {endpoint}")

        with patch("classes.core.risk_acceptance.utils.get_return", side_effect=_fake_api):
            created = coll.create_risk_acceptance(
                name="Q3 Risk Acceptance",
                folder="folder-1",
                risk_scenarios=["sc-1"],
                expiry_date="2027-06-30",
                justification="Accepted by Risk Committee",
                submit=False,
            )
            self.assertEqual(created["id"], "ra-new")
            self.assertEqual(len(coll.get_acceptances_for_scenario("sc-1")), 1)

            submitted = coll.submit_risk_acceptance("ra-new")
            self.assertEqual(submitted["state"], "submitted")

            accepted = coll.accept_risk_acceptance("ra-new")
            self.assertEqual(accepted["state"], "accepted")

            revoked = coll.revoke_risk_acceptance("ra-new")
            self.assertEqual(revoked["state"], "revoked")

            with self.assertRaises(ValueError):
                coll.transition_risk_acceptance("ra-new", "invalid_action")

            self.assertTrue(coll.delete_risk_acceptance("ra-new"))
            self.assertIsNone(coll.get_by_id("ra-new"))

    def test_validation_guards(self):
        coll = RiskAcceptanceDict(acceptances_list=[])
        with self.assertRaises(ValueError):
            coll.create_risk_acceptance(name="", folder="f1", risk_scenarios=["sc-1"])
        with self.assertRaises(ValueError):
            coll.create_risk_acceptance(name="Valid", folder="f1", risk_scenarios=[])
        with self.assertRaises(ValueError):
            coll.create_risk_acceptance(name="Valid", folder="f1", risk_scenarios=["sc-1"], justification="x" * 501)


class TestRiskAcceptanceGoLiveIntegration(unittest.TestCase):
    """Tests for ExamplesManager Risk Acceptance workflows and SbD Go-Live gate checks."""

    def _build_mock_env(self, scenarios=None, acceptances=None):
        app_name = "App-Design-RiskAccept"
        mgr = ExamplesManager(folder_name="Example Applications")

        perimeter_dict = MagicMock()
        perimeter_dict.get_id_from_name.return_value = "perim-1"
        perimeter_dict.get_folder_uuid_from_perimeter_id.return_value = "folder-1"

        asset_obj = MagicMock()
        asset_obj.get_lifecycle_stage.return_value = "implementing"
        asset_dict = MagicMock()
        asset_dict.get_asset_id_from_perimeter_id.return_value = "asset-1"
        asset_dict.get_assets.return_value = {"asset-1": asset_obj}

        ra_lifecycle = MagicMock()
        ra_lifecycle.get_compliance_assessment_id.return_value = "ca-1"
        ra_lifecycle.get_id.return_value = "req-lc"
        ra_lifecycle.get_requirement_ref_id.return_value = "application_lifecycle"
        ra_lifecycle.get_answers.return_value = {"q1": "To be built"}

        ca_obj = MagicMock()
        ca_obj.get_id.return_value = "ca-1"
        ca_obj.get_perimeter_id.return_value = "perim-1"
        ca_obj.get_selected_implementation_groups.return_value = ["info", "new_app"]
        ca_obj.get_framework_id.return_value = "fw-appsec"

        compliance_dict = MagicMock()
        compliance_dict.get_compliance_assessments.return_value = {"ca-1": ca_obj}
        compliance_dict.requirement_assessments.get_requirement_assessments.return_value = {
            "req-lc": ra_lifecycle,
        }

        ctrl_active = AppliedControl({
            "id": "ctrl-1",
            "name": f"{app_name} - Centralized Auth",
            "status": "active",
            "priority": 1,
            "eta": "2027-03-01",
            "commitment_state": "fulfilled",
            "assets": ["asset-1"],
            "reference_control": {"id": "rc-1"},
            "requirement_assessments": ["req-lc"],
        })
        applied_control_dict = MagicMock()
        applied_control_dict.get_controls.return_value = {"ctrl-1": ctrl_active}

        risk_assessment_obj = MagicMock()
        risk_assessment_obj.get_id.return_value = "risk-assess-1"
        risk_assessment_obj.get_perimeter_id.return_value = "perim-1"
        risk_assessment_dict = MagicMock()
        risk_assessment_dict.get_risk_assessments.return_value = {"risk-assess-1": risk_assessment_obj}

        sc_map = {}
        for sc in (scenarios or []):
            sc_mock = MagicMock()
            sc_mock.get_json.return_value = sc
            sc_map[sc["id"]] = sc_mock
        risk_scenario_dict = MagicMock()
        risk_scenario_dict.get_risk_scenarios.return_value = sc_map

        risk_acceptance_dict = RiskAcceptanceDict(acceptances_list=acceptances or [])

        ciso_user = MagicMock()
        ciso_user.get_id.return_value = "user-ciso"
        ciso_user.get_email.return_value = "ciso@example.com"
        ciso_user.get_full_name.return_value = "Chief Security Officer"
        ciso_user.is_admin.return_value = True

        user_dict = MagicMock()
        user_dict.get_id_from_email.side_effect = lambda e: "user-ciso" if str(e).lower() == "ciso@example.com" else None
        user_dict.get_id_from_name.return_value = None
        user_dict.get_users.return_value = [ciso_user]

        data = {
            "perimeter_dict": perimeter_dict,
            "asset_dict": asset_dict,
            "compliance_assessment_dict": compliance_dict,
            "applied_control_dict": applied_control_dict,
            "security_exception_dict": MagicMock(get_exceptions_for_control=MagicMock(return_value=[]), get_exceptions_for_app=MagicMock(return_value=[])),
            "risk_assessment_dict": risk_assessment_dict,
            "risk_scenario_dict": risk_scenario_dict,
            "risk_acceptance_dict": risk_acceptance_dict,
            "reference_control_dict": MagicMock(),
            "framework_dict": MagicMock(),
            "user_dict": user_dict,
        }
        return app_name, mgr, data

    def test_go_live_gate_blocks_open_and_pending_then_passes_when_accepted(self):
        open_scenario = {
            "id": "sc-1",
            "name": "unauthorized_m2m_api_access",
            "risk_assessment": {"id": "risk-assess-1"},
            "treatment": "open",
            "current_level": 3,
        }

        # 1) Open scenario without Risk Acceptance -> BLOCKED
        app_name, mgr, data = self._build_mock_env(scenarios=[open_scenario], acceptances=[])
        with patch.object(mgr, "_init_data", return_value=data):
            res = mgr.check_go_live_readiness(app_name, as_of_date="2027-02-01")
        self.assertFalse(res["ready"])
        self.assertEqual(len(res["unaccepted_risk_scenarios"]), 1)
        self.assertEqual(len(res["accepted_risk_scenarios"]), 0)

        # 2) Pending ('submitted') Risk Acceptance -> STILL BLOCKED with explicit pending blocker
        pending_ra = {
            "id": "ra-1",
            "name": "ESB Phased Risk Acceptance",
            "state": "submitted",
            "folder": "folder-1",
            "approver": "user-ciso",
            "expiry_date": "2027-06-30",
            "justification": "Waiting for CISO signature",
            "risk_scenarios": ["sc-1"],
        }
        app_name, mgr, data = self._build_mock_env(scenarios=[open_scenario], acceptances=[pending_ra])
        with patch.object(mgr, "_init_data", return_value=data):
            res = mgr.check_go_live_readiness(app_name, as_of_date="2027-02-01")
        self.assertFalse(res["ready"])
        self.assertEqual(len(res["pending_risk_acceptances"]), 1)
        self.assertTrue(any("pending approval" in b.lower() for b in res["blockers"]))

        # 3) Accepted & non-expired Risk Acceptance -> READY FOR GO-LIVE (even before treatment patch)
        accepted_ra = {**pending_ra, "state": "accepted"}
        app_name, mgr, data = self._build_mock_env(scenarios=[open_scenario], acceptances=[accepted_ra])
        with patch.object(mgr, "_init_data", return_value=data):
            res = mgr.check_go_live_readiness(app_name, as_of_date="2027-02-01")
        self.assertTrue(res["ready"], f"Expected READY, got blockers: {res['blockers']}")
        self.assertEqual(len(res["accepted_risk_scenarios"]), 1)
        self.assertTrue(res["accepted_risk_scenarios"][0]["accepted_via_risk_acceptance"])
        self.assertEqual(len(res["risk_acceptances"]), 1)

        # 4) Expired Risk Acceptance (even if scenario treatment says 'accept') -> BLOCKED
        accepted_scenario = {**open_scenario, "treatment": "accept"}
        app_name, mgr, data = self._build_mock_env(scenarios=[accepted_scenario], acceptances=[accepted_ra])
        with patch.object(mgr, "_init_data", return_value=data):
            res = mgr.check_go_live_readiness(app_name, as_of_date="2027-07-05")
        self.assertFalse(res["ready"])
        self.assertEqual(len(res["expired_risk_acceptances"]), 1)
        self.assertTrue(any("expired" in b.lower() for b in res["blockers"]))

    def test_create_risk_acceptance_defaults_to_open_scenarios_and_auto_accept(self):
        scenarios = [
            {
                "id": "sc-open",
                "name": "unauthorized_m2m_api_access",
                "risk_assessment": {"id": "risk-assess-1"},
                "treatment": "open",
                "current_level": 3,
            },
            {
                "id": "sc-done",
                "name": "sql_injection",
                "risk_assessment": {"id": "risk-assess-1"},
                "treatment": "mitigate",
                "current_level": 2,
            },
        ]
        app_name, mgr, data = self._build_mock_env(scenarios=scenarios, acceptances=[])

        def _fake_post(endpoint, method="GET", payload=None, **kwargs):
            if endpoint == "/api/risk-acceptances/" and method == "POST":
                return {
                    "id": "ra-auto",
                    "name": payload["name"],
                    "folder": payload["folder"],
                    "approver": payload.get("approver"),
                    "risk_scenarios": payload["risk_scenarios"],
                    "state": "submitted" if payload.get("submit") else "created",
                    "expiry_date": payload.get("expiry_date"),
                    "justification": payload.get("justification", ""),
                }
            if endpoint == "/api/risk-acceptances/ra-auto/accept/" and method == "POST":
                data["risk_acceptance_dict"].risk_acceptances["ra-auto"].json_object["state"] = "accepted"
                return {}
            if endpoint == "/api/risk-acceptances/ra-auto/" and method == "GET":
                existing = data["risk_acceptance_dict"].get_by_id("ra-auto")
                return existing.get_json() if existing else {"error": 404}
            return {}

        with patch.object(mgr, "_init_data", return_value=data), \
             patch("classes.core.risk_acceptance.utils.get_return", side_effect=_fake_post):
            created = mgr.create_risk_acceptance(
                app_name=app_name,
                approver_email="ciso@example.com",
                expiry_date="2027-09-30",
                justification="Approved interim M2M risk during consumer onboarding.",
                auto_accept=True,
            )

        self.assertTrue(created["created"])
        self.assertEqual([s["id"] for s in created["targeted_scenarios"]], ["sc-open"])
        self.assertEqual(created["risk_acceptance"]["state"], "accepted")
        self.assertEqual(created["risk_acceptance"]["approver_id"], "user-ciso")
        self.assertEqual(created["risk_acceptance"]["expiry_date"], "2027-09-30")

    def test_create_risk_acceptance_auto_grants_approver_role_or_raises_clearly(self):
        scenarios = [
            {
                "id": "sc-open",
                "name": "unauthorized_m2m_api_access",
                "risk_assessment": {"id": "risk-assess-1"},
                "treatment": "open",
                "current_level": 3,
            }
        ]
        app_name, mgr, data = self._build_mock_env(scenarios=scenarios, acceptances=[])
        data["user_dict"].user_can_approve_in_folder.return_value = False
        data["user_dict"].ensure_user_is_risk_approver.return_value = True
        data["user_dict"].get_approvers_for_folder.return_value = [
            {"id": "user-admin", "email": "admin@example.com", "full_name": "Admin", "is_admin": True}
        ]

        def _fake_post(endpoint, method="GET", payload=None, **kwargs):
            if endpoint == "/api/risk-acceptances/" and method == "POST":
                return {
                    "id": "ra-granted",
                    "name": payload["name"],
                    "folder": payload["folder"],
                    "approver": payload.get("approver"),
                    "risk_scenarios": payload["risk_scenarios"],
                    "state": "created",
                }
            if endpoint == "/api/risk-acceptances/ra-granted/" and method == "GET":
                existing = data["risk_acceptance_dict"].get_by_id("ra-granted")
                return existing.get_json() if existing else {"error": 404}
            return {}

        # 1) grant_approver_role=True -> provisions domain Approver group and creates RA
        with patch.object(mgr, "_init_data", return_value=data), \
             patch("classes.core.risk_acceptance.utils.get_return", side_effect=_fake_post):
            created = mgr.create_risk_acceptance(
                app_name=app_name,
                approver_email="ciso@example.com",
                grant_approver_role=True,
            )
        self.assertTrue(created["created"])
        self.assertTrue(created["approver_role_granted"])
        data["user_dict"].ensure_user_is_risk_approver.assert_called_once_with(
            "user-ciso",
            folder_id="folder-1",
        )

        # 2) grant_approver_role=False -> raises actionable ValueError listing eligible approvers
        with patch.object(mgr, "_init_data", return_value=data):
            with self.assertRaises(ValueError) as ctx:
                mgr.create_risk_acceptance(
                    app_name=app_name,
                    approver_email="ciso@example.com",
                    grant_approver_role=False,
                )
        self.assertIn("not allowed to approve", str(ctx.exception).lower())
        self.assertIn("admin@example.com", str(ctx.exception))

        # 3) Backend 400 approver rejection is cleanly formatted
        def _fake_400(endpoint, method="GET", payload=None, **kwargs):
            return {
                "error": 400,
                "details": {"approver": ["The approver is not allowed to approve risk acceptances in this domain."]},
            }

        data["user_dict"].user_can_approve_in_folder.return_value = True
        with patch.object(mgr, "_init_data", return_value=data), \
             patch("classes.core.risk_acceptance.utils.get_return", side_effect=_fake_400):
            with self.assertRaises(RuntimeError) as ctx2:
                mgr.create_risk_acceptance(
                    app_name=app_name,
                    approver_email="ciso@example.com",
                )
        self.assertIn("ciso@example.com", str(ctx2.exception))
        self.assertIn("admin@example.com", str(ctx2.exception))


class TestUserDictApproverHelpers(unittest.TestCase):
    """Tests for UserDict domain Approver inspection and auto-provisioning."""

    def _sample_groups(self):
        return [
            {"id": "grp-global-admin", "name": "Global - Administrator", "folder": {"id": "f-global", "str": "Global"}},
            {"id": "grp-global-analyst", "name": "Global - Analyst", "folder": {"id": "f-global", "str": "Global"}},
            {"id": "grp-global-approver", "name": "Global - Approver", "folder": {"id": "f-global", "str": "Global"}},
            {"id": "grp-dom-dm", "name": "Example Applications - Domain manager", "folder": {"id": "f-dom1", "str": "Example Applications"}},
            {"id": "grp-dom-approver", "name": "Example Applications - Approver", "folder": {"id": "f-dom1", "str": "Example Applications"}},
            {"id": "grp-dom-reader", "name": "Example Applications - Reader", "folder": {"id": "f-dom1", "str": "Example Applications"}},
            {"id": "grp-dom-resp", "name": "Example Applications - Respondent", "folder": {"id": "f-dom1", "str": "Example Applications"}},
            {"id": "grp-other-approver", "name": "Other Domain - Approver", "folder": {"id": "f-dom2", "str": "Other Domain"}},
        ]

    def _build_user_dict(self):
        ud = UserDict.__new__(UserDict)
        ud.users = [
            User({
                "id": "u-admin",
                "email": "admin@example.com",
                "first_name": "Super",
                "last_name": "Admin",
                "is_superuser": True,
                "user_groups": [{"id": "grp-global-admin", "str": "Global - Administrator"}],
            }),
            User({
                "id": "u-ciso",
                "email": "ciso@gmail.com",
                "first_name": "Jane",
                "last_name": "CISO",
                "is_superuser": False,
                "user_groups": [
                    {"id": "grp-dom-reader", "str": "Example Applications - Reader"},
                    {"id": "grp-dom-resp", "str": "Example Applications - Respondent"},
                ],
            }),
            User({
                "id": "u-other-approver",
                "email": "other@example.com",
                "first_name": "Other",
                "last_name": "Approver",
                "is_superuser": False,
                "user_groups": [{"id": "grp-other-approver", "str": "Other Domain - Approver"}],
            }),
        ]
        return ud

    def test_user_can_approve_and_get_approvers_for_folder(self):
        ud = self._build_user_dict()
        groups = self._sample_groups()

        self.assertTrue(ud.user_can_approve_in_folder("u-admin", folder_id="f-dom1", user_groups=groups))
        self.assertFalse(ud.user_can_approve_in_folder("u-ciso", folder_id="f-dom1", user_groups=groups))
        # Approver in another domain cannot approve in f-dom1, but can in f-dom2
        self.assertFalse(ud.user_can_approve_in_folder("u-other-approver", folder_id="f-dom1", user_groups=groups))
        self.assertTrue(ud.user_can_approve_in_folder("u-other-approver", folder_id="f-dom2", user_groups=groups))

        dom1_approvers = ud.get_approvers_for_folder(folder_id="f-dom1", user_groups=groups)
        self.assertEqual([a["email"] for a in dom1_approvers], ["admin@example.com"])

    def test_ensure_user_is_risk_approver_patches_domain_approver_group(self):
        ud = self._build_user_dict()
        groups = self._sample_groups()
        patch_calls = []

        def _fake_get_return(endpoint, method="GET", payload=None, **kwargs):
            if endpoint == "/api/users/u-ciso/" and method == "GET":
                return ud.get_user_by_id("u-ciso").get_json()
            if endpoint == "/api/users/u-ciso/" and method == "PATCH":
                patch_calls.append(payload)
                return {"id": "u-ciso", "user_groups": payload["user_groups"]}
            if endpoint == "/api/users/u-admin/" and method == "GET":
                return ud.get_user_by_id("u-admin").get_json()
            raise AssertionError(f"Unexpected API call: {method} {endpoint}")

        with patch("classes.core.user.utils.get_return", side_effect=_fake_get_return), \
             patch("classes.core.user.utils.get_all_results", return_value=groups), \
             patch.object(ud, "reload"):
            # Admin is already allowed -> no PATCH needed
            self.assertTrue(ud.ensure_user_is_risk_approver("u-admin", folder_id="f-dom1"))
            self.assertEqual(patch_calls, [])

            # CISO lacks Approver -> PATCH adds grp-dom-approver while preserving Reader & Respondent
            self.assertTrue(ud.ensure_user_is_risk_approver("u-ciso", folder_id="f-dom1"))
            self.assertEqual(len(patch_calls), 1)
            self.assertEqual(
                patch_calls[0]["user_groups"],
                ["grp-dom-reader", "grp-dom-resp", "grp-dom-approver"],
            )

    def test_ensure_user_role_profile_ciso_and_global_ciso(self):
        ud = self._build_user_dict()
        groups = self._sample_groups()
        patch_calls = []

        def _fake_get_return(endpoint, method="GET", payload=None, **kwargs):
            if endpoint == "/api/users/u-ciso/" and method == "GET":
                return {**ud.get_user_by_id("u-ciso").get_json(), "is_third_party": True}
            if endpoint == "/api/users/u-ciso/" and method == "PATCH":
                patch_calls.append(payload)
                return {"id": "u-ciso", "user_groups": payload["user_groups"]}
            raise AssertionError(f"Unexpected API call: {method} {endpoint}")

        with patch("classes.core.user.utils.get_return", side_effect=_fake_get_return), \
             patch("classes.core.user.utils.get_all_results", return_value=groups), \
             patch.object(ud, "reload"):
            # 'ciso' grants Domain manager + Approver and clears is_third_party
            res_ciso = ud.ensure_user_role_profile("u-ciso", folder_id="f-dom1", role_profile="ciso")
            self.assertTrue(res_ciso["success"])
            self.assertEqual(
                res_ciso["added_groups"],
                ["Example Applications - Domain manager", "Example Applications - Approver"],
            )
            self.assertEqual(
                patch_calls[0]["user_groups"],
                ["grp-dom-reader", "grp-dom-resp", "grp-dom-dm", "grp-dom-approver"],
            )
            self.assertFalse(patch_calls[0]["is_third_party"])

            # 'global_ciso' grants Global Analyst + Global Approver
            res_global = ud.ensure_user_role_profile("u-ciso", folder_id="f-dom1", role_profile="global_ciso")
            self.assertTrue(res_global["success"])
            self.assertEqual(
                res_global["added_groups"],
                ["Global - Analyst", "Global - Approver"],
            )
            self.assertEqual(
                patch_calls[1]["user_groups"],
                ["grp-dom-reader", "grp-dom-resp", "grp-global-analyst", "grp-global-approver"],
            )

            with self.assertRaises(ValueError):
                ud.ensure_user_role_profile("u-ciso", folder_id="f-dom1", role_profile="invalid_role")

    def test_provision_risk_approver_creates_missing_user_and_grants_ciso_role(self):
        mgr = ExamplesManager(folder_name="Example Applications")
        user_dict = MagicMock()
        user_dict.get_id_from_email.side_effect = [None, "u-new-ciso"]
        user_dict.create_user_if_missing.return_value = {"id": "u-new-ciso", "email": "newciso@gmail.com"}
        user_dict.ensure_user_role_profile.return_value = {
            "success": True,
            "role_profile": "ciso",
            "added_groups": ["Example Applications - Domain manager", "Example Applications - Approver"],
            "can_approve": True,
        }
        user_dict.get_approvers_for_folder.return_value = [
            {"id": "u-new-ciso", "email": "newciso@gmail.com", "full_name": "", "is_admin": False}
        ]
        domain_dict = MagicMock()
        domain_dict.get_name_from_id.return_value = "Example Applications"
        data = {"user_dict": user_dict, "domain_dict": domain_dict, "perimeter_dict": MagicMock()}

        with patch.object(mgr, "_init_data", return_value=data), \
             patch.object(mgr, "get_or_create_folder", return_value="f-dom1"):
            res = mgr.provision_risk_approver(
                user_email="NewCISO@gmail.com",
                domain_name="Example Applications",
                role_profile="ciso",
            )

        self.assertTrue(res["provisioned"])
        self.assertTrue(res["user_created"])
        self.assertEqual(res["user_email"], "newciso@gmail.com")
        self.assertEqual(res["role_profile"], "ciso")
        user_dict.ensure_user_role_profile.assert_called_once_with(
            user_id="u-new-ciso",
            folder_id="f-dom1",
            role_profile="ciso",
        )

    def test_ensure_approver_skips_grant_when_user_can_already_approve(self):
        mgr = ExamplesManager(folder_name="Example Applications")
        user_dict = MagicMock()
        user_dict.user_can_approve_in_folder.return_value = True

        granted = mgr._ensure_approver_permissions_for_acceptance(
            user_dict=user_dict,
            approver_id="u-bo",
            folder_id="f-dom1",
            approver_email="bo@gmail.com",
            grant_approver_role=True,
            approver_role_profile="ciso",
        )
        self.assertFalse(granted)
        user_dict.user_can_approve_in_folder.assert_called_once_with("u-bo", folder_id="f-dom1")
        user_dict.ensure_user_role_profile.assert_not_called()
        user_dict.ensure_user_is_risk_approver.assert_not_called()

    def test_ensure_approver_grants_ciso_only_when_user_cannot_already_approve(self):
        mgr = ExamplesManager(folder_name="Example Applications")
        user_dict = MagicMock()
        user_dict.user_can_approve_in_folder.return_value = False
        user_dict.ensure_user_role_profile.return_value = {
            "success": True,
            "added_groups": ["Example Applications - Domain manager", "Example Applications - Approver"],
        }

        granted = mgr._ensure_approver_permissions_for_acceptance(
            user_dict=user_dict,
            approver_id="u-new",
            folder_id="f-dom1",
            approver_email="new@gmail.com",
            grant_approver_role=True,
            approver_role_profile="ciso",
        )
        self.assertTrue(granted)
        user_dict.ensure_user_role_profile.assert_called_once_with(
            "u-new",
            folder_id="f-dom1",
            role_profile="ciso",
        )


@unittest.skipUnless(HAS_FLASK, "Flask is not installed")
class TestRiskAcceptanceWebApi(unittest.TestCase):
    """Tests for Flask REST API endpoints under /api/risk-acceptances."""

    def test_risk_acceptance_endpoints(self):
        mock_manager = MagicMock()
        mock_manager.get_risk_acceptances.return_value = {
            "app_name": "ESB-Next",
            "total": 1,
            "active_count": 0,
            "pending_count": 1,
            "expired_count": 0,
            "closed_count": 0,
            "open_scenarios_count": 1,
            "risk_acceptances": [{"id": "ra-1", "name": "ESB RA", "state": "submitted"}],
            "risk_scenarios": [{"id": "sc-1", "name": "unauthorized_m2m_api_access", "is_accepted": False}],
        }
        mock_manager.create_risk_acceptance.return_value = {
            "app_name": "ESB-Next",
            "created": True,
            "risk_acceptance": {"id": "ra-1", "name": "ESB RA", "state": "submitted"},
            "targeted_scenarios": [{"id": "sc-1", "name": "unauthorized_m2m_api_access"}],
        }
        mock_manager.transition_risk_acceptance.return_value = {
            "app_name": "ESB-Next",
            "action": "accept",
            "transitioned": True,
            "risk_acceptance": {"id": "ra-1", "name": "ESB RA", "state": "accepted"},
        }
        mock_manager.delete_risk_acceptance.return_value = {
            "app_name": "ESB-Next",
            "deleted": True,
            "id": "ra-1",
        }

        app = create_app(manager=mock_manager)
        client = app.test_client()

        # GET workspace & app-scoped
        r_list = client.get("/api/risk-acceptances")
        self.assertEqual(r_list.status_code, 200)
        self.assertEqual(r_list.get_json()["total"], 1)

        r_app = client.get("/api/risk-acceptances/ESB-Next?as_of_date=2027-01-15")
        self.assertEqual(r_app.status_code, 200)
        mock_manager.get_risk_acceptances.assert_called_with(app_name="ESB-Next", as_of_date="2027-01-15")

        # Invalid as_of_date -> 400
        r_bad_date = client.get("/api/risk-acceptances/ESB-Next?as_of_date=bad-date")
        self.assertEqual(r_bad_date.status_code, 400)

        # POST create
        r_create = client.post(
            "/api/risk-acceptances",
            json={
                "app_name": "ESB-Next",
                "name": "ESB RA",
                "scenario_ids": ["sc-1"],
                "approver_email": "ciso@example.com",
                "expiry_date": "2027-06-30",
                "justification": "Accepted during migration",
                "submit": True,
            },
        )
        self.assertEqual(r_create.status_code, 200)
        self.assertTrue(r_create.get_json()["created"])

        # POST transition
        r_acc = client.post("/api/risk-acceptances/ra-1/accept", json={"app_name": "ESB-Next"})
        self.assertEqual(r_acc.status_code, 200)
        self.assertEqual(r_acc.get_json()["risk_acceptance"]["state"], "accepted")

        # DELETE
        r_del = client.delete("/api/risk-acceptances/ra-1?app_name=ESB-Next")
        self.assertEqual(r_del.status_code, 200)
        self.assertTrue(r_del.get_json()["deleted"])

    def test_risk_approvers_endpoints_and_ui_modals(self):
        mock_manager = MagicMock()
        mock_manager.folder_name = "Example Applications"
        mock_manager.get_domain_approvers.return_value = {
            "domain_name": "Example Applications",
            "folder_id": "f-dom1",
            "eligible_approvers": [{"id": "u-ciso", "email": "ciso@gmail.com", "is_admin": False}],
            "all_users": [{"id": "u-ciso", "email": "ciso@gmail.com", "can_approve": True, "groups": []}],
        }
        mock_manager.provision_risk_approver.return_value = {
            "provisioned": True,
            "user_id": "u-ciso",
            "user_email": "ciso@gmail.com",
            "user_created": False,
            "domain_name": "Example Applications",
            "folder_id": "f-dom1",
            "role_profile": "ciso",
            "added_groups": ["Example Applications - Domain manager", "Example Applications - Approver"],
            "can_approve": True,
            "eligible_approvers": [{"id": "u-ciso", "email": "ciso@gmail.com", "is_admin": False}],
        }

        app = create_app(manager=mock_manager)
        client = app.test_client()

        # GET /api/risk-approvers
        r_get = client.get("/api/risk-approvers?app_name=ESB-Next")
        self.assertEqual(r_get.status_code, 200)
        self.assertEqual(r_get.get_json()["eligible_approvers"][0]["email"], "ciso@gmail.com")
        mock_manager.get_domain_approvers.assert_called_with(domain_name=None, app_name="ESB-Next")

        # POST /api/risk-approvers (valid)
        r_post = client.post(
            "/api/risk-approvers",
            json={"email": "ciso@gmail.com", "app_name": "ESB-Next", "role_profile": "ciso"},
        )
        self.assertEqual(r_post.status_code, 200)
        self.assertTrue(r_post.get_json()["provisioned"])
        mock_manager.provision_risk_approver.assert_called_with(
            user_email="ciso@gmail.com",
            domain_name=None,
            app_name="ESB-Next",
            role_profile="ciso",
            first_name="",
            last_name="",
        )

        # POST /api/risk-approvers (invalid email -> 400)
        r_bad = client.post("/api/risk-approvers", json={"email": "not-an-email"})
        self.assertEqual(r_bad.status_code, 400)

        # POST /api/audit-demo invalid risk_approver_role -> 400
        r_bad_role = client.post(
            "/api/audit-demo",
            json={
                "app_name": "App-CISO",
                "user_email": "ciso@gmail.com",
                "risk_approver_email": "ciso@gmail.com",
                "risk_approver_role": "bad_role",
            },
        )
        self.assertEqual(r_bad_role.status_code, 400)

        # GET / renders new modals and intake approver controls
        html = client.get("/").get_data(as_text=True)
        self.assertIn("create-risk-acceptance-modal", html)
        self.assertIn("grant-approver-modal", html)
        self.assertIn("audit-risk-approver-email", html)
        self.assertIn("sbd-ra-grant-approver-btn", html)
        self.assertIn('<option value="approver" selected>', html)


if __name__ == "__main__":
    unittest.main()
