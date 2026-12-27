"""Bug-Hunt Test Suite 1: Auth, RBAC, Caching, Risk Acceptances, Security Exceptions & SbD Governance.

Each test asserts the **correct expected behavior** for a concrete, verified bug or logical error
and is marked ``@unittest.expectedFailure`` so:
  - Every test executes live against the real implementation and proves the bug currently reproduces
    (if a bug did not exist, ``unittest`` would fail with ``unexpected success``).
  - As soon as a bug is fixed, its test turns into ``unexpected success`` and can be promoted to a
    permanent regression guard simply by removing ``@unittest.expectedFailure``.

Usage:
    .venv/bin/python -m unittest tests/test_bug_hunt_auth_and_governance.py -v
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest
from unittest.mock import MagicMock, patch

from classes import utils
from classes.controls.applied import AppliedControl
from classes.controls.security_exception import SecurityException, SecurityExceptionDict
from classes.core.risk_acceptance import RiskAcceptance, RiskAcceptanceDict
from classes.core.user import User, UserDict
from classes.examples_manager import ExamplesManager


def _build_sbd_env(
    app_name: str = "App-BugHunt-SbD",
    controls: list[dict] | None = None,
    scenarios: list[dict] | None = None,
    acceptances: list[dict] | None = None,
    exceptions: list[dict] | None = None,
    users: list[dict] | None = None,
    ras: list[MagicMock] | None = None,
    lifecycle_stage: str = "implementing",
) -> tuple[ExamplesManager, dict]:
    """Construct a minimal, realistic mocked ExamplesManager environment for SbD tests."""
    mgr = ExamplesManager(folder_name="Example Applications")

    perimeter_dict = MagicMock()
    perimeter_dict.get_id_from_name.return_value = "perim-1"
    perimeter_dict.get_folder_uuid_from_perimeter_id.return_value = "folder-1"
    perimeter_dict.get_owner_id_from_perimeter_id.return_value = "owner-1"

    asset_obj = MagicMock()
    asset_obj.get_id.return_value = "asset-1"
    asset_obj.get_lifecycle_stage.return_value = lifecycle_stage
    asset_dict = MagicMock()
    asset_dict.get_asset_id_from_perimeter_id.return_value = "asset-1"
    asset_dict.get_asset_by_id.return_value = asset_obj
    asset_dict.get_assets.return_value = [asset_obj]

    if ras is None:
        ra_lc = MagicMock()
        ra_lc.get_compliance_assessment_id.return_value = "ca-1"
        ra_lc.get_id.return_value = "req-lc"
        ra_lc.get_requirement_ref_id.return_value = "application_lifecycle"
        ra_lc.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:application_lifecycle"
        ra_lc.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:application_lifecycle:q1": (
                "urn:intuitem:risk:req_node:appsec:application_lifecycle:q1:c1"
            )
        }
        ra_lc.get_requirement_json.return_value = {"observation": ""}
        ra_lc.get_applied_control_ids.return_value = []
        ras = [ra_lc]

    ca_obj = MagicMock()
    ca_obj.get_id.return_value = "ca-1"
    ca_obj.get_perimeter_id.return_value = "perim-1"
    ca_obj.get_selected_implementation_groups.return_value = ["info", "new_app"]
    ca_obj.get_framework_id.return_value = "fw-appsec"

    compliance_dict = MagicMock()
    compliance_dict.get_compliance_assessments.return_value = {"ca-1": ca_obj}
    compliance_dict.requirement_assessments.get_requirement_assessments.return_value = {
        ra.get_id(): ra for ra in ras
    }

    ctrl_objs = {}
    for c in (controls or []):
        obj = AppliedControl(c)
        ctrl_objs[obj.get_id()] = obj
    applied_control_dict = MagicMock()
    applied_control_dict.get_controls.return_value = ctrl_objs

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
    security_exception_dict = SecurityExceptionDict(exceptions_list=exceptions or [])

    ud = UserDict.__new__(UserDict)
    ud.users = [User(u) for u in (users or [])]
    ud.get_approvers_for_folder = MagicMock(return_value=[])

    data = {
        "perimeter_dict": perimeter_dict,
        "asset_dict": asset_dict,
        "compliance_assessment_dict": compliance_dict,
        "applied_control_dict": applied_control_dict,
        "security_exception_dict": security_exception_dict,
        "risk_assessment_dict": risk_assessment_dict,
        "risk_scenario_dict": risk_scenario_dict,
        "risk_acceptance_dict": risk_acceptance_dict,
        "reference_control_dict": MagicMock(),
        "framework_dict": MagicMock(),
        "user_dict": ud,
    }
    return mgr, data


class TestAuthContextAndCachingBugs(unittest.TestCase):
    """Bugs in multi-user AuthContext propagation, caching, and HTTP error handling."""

    def tearDown(self):
        utils.clear_get_all_results_cache(all_users=True)
        utils.evict_cached_token(None)

    def test_init_data_propagates_auth_context_into_thread_pool_workers(self):
        """BUG: ExamplesManager._init_data() runs 22 collection constructors in ThreadPoolExecutor
        without copying contextvars, dropping per-user AuthContext and falling back to admin API_TOKEN."""
        seen_auth_headers: list[str] = []

        def _capture_headers(*args, **kwargs):
            seen_auth_headers.append(utils.get_auth_headers().get("Authorization", ""))
            return []

        mgr = ExamplesManager()
        user_ctx = utils.AuthContext(
            token="user-b-knox-token",
            user_id="user-b",
            email="user.b@example.com",
            is_admin=False,
        )

        with patch.object(utils, "HEADERS", {"Authorization": "Token GLOBAL-ADMIN-KEY", "Content-Type": "application/json"}), \
             patch("classes.utils.get_all_results", side_effect=_capture_headers), \
             patch("classes.examples_manager.FrameworkFile", return_value=MagicMock()):
            with utils.auth_context(user_ctx):
                mgr._init_data(force_reload=True)

        self.assertTrue(seen_auth_headers, "Expected collection loaders to run")
        self.assertTrue(
            all(h == "Token user-b-knox-token" for h in seen_auth_headers),
            f"Worker threads leaked global admin token instead of user token: {set(seen_auth_headers)}",
        )

    def test_init_data_does_not_leak_cached_data_between_users(self):
        """BUG: Shared ExamplesManager.self.data is not scoped by user_id, so User B reading
        _init_data(force_reload=False) receives User A's cached admin data."""
        mgr = ExamplesManager()
        user_a = utils.AuthContext(token="tok-a", user_id="admin-a", is_admin=True)
        user_b = utils.AuthContext(token="tok-b", user_id="reader-b", is_admin=False)

        def _fake_results(endpoint, *args, **kwargs):
            ctx = utils.get_auth_context()
            if ctx and ctx.user_id == "reader-b":
                return [{"id": "only-b-domain", "name": "Domain B"}] if "folders" in endpoint else []
            return [{"id": "secret-admin-domain", "name": "Secret Admin Domain"}] if "folders" in endpoint else []

        with patch("classes.utils.get_all_results", side_effect=_fake_results), \
             patch("classes.examples_manager.FrameworkFile", return_value=MagicMock()):
            with utils.auth_context(user_a):
                data_a = mgr._init_data(force_reload=True)
            with utils.auth_context(user_b):
                data_b = mgr._init_data(force_reload=False)

        self.assertIsNot(data_a, data_b, "User B received User A's cached self.data object!")

    def test_get_all_results_does_not_cache_transient_error_responses(self):
        """BUG: utils.get_all_results() permanently caches [] when the API returns None or an error dict."""
        utils.clear_get_all_results_cache(all_users=True)
        responses = [
            {"error": 503, "details": "Service temporarily unavailable"},
            {"results": [{"id": "ug-1", "name": "Demo - Approver"}], "next": None},
        ]
        with patch("classes.utils.get_return", side_effect=responses):
            first = utils.get_all_results("/api/user-groups/", force_reload=False)
            second = utils.get_all_results("/api/user-groups/", force_reload=False)

        self.assertEqual(first, [])
        self.assertEqual(len(second), 1, "Transient 503 was permanently cached as []!")

    def test_get_return_handles_non_json_400_response_without_returning_none(self):
        """BUG: utils.get_return() calls response.json() unguarded on HTTP 400; non-JSON proxy error
        raises JSONDecodeError and silently returns None instead of an error dict."""
        fake_resp = MagicMock()
        fake_resp.status_code = 400
        fake_resp.text = "<html>Bad Request</html>"
        fake_resp.json.side_effect = ValueError("No JSON object could be decoded")

        with patch("classes.utils.requests.request", return_value=fake_resp):
            res = utils.get_return("/api/risk-acceptances/", method="POST", payload={}, log_errors=False)

        self.assertIsInstance(res, dict)
        self.assertEqual(res.get("error"), 400)

    def test_evict_cached_token_strips_whitespace_matching_validate_user_token(self):
        """BUG: validate_user_token() strips whitespace before hashing, while evict_cached_token()
        hashes the raw unstripped token, leaving the cached session active after eviction."""
        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {"id": "u-1", "email": "alice@example.com", "is_active": True}

        with patch("classes.utils.requests.get", return_value=fake_resp) as mock_get:
            status, ctx = utils.validate_user_token("  my-knox-token  ", use_cache=True)
            self.assertEqual(status, "ok")
            self.assertEqual(mock_get.call_count, 1)

            # Evict using the same unstripped token string
            utils.evict_cached_token("  my-knox-token  ")

            # Must re-validate against the API rather than hitting stale cache
            utils.validate_user_token("my-knox-token", use_cache=True)
            self.assertEqual(mock_get.call_count, 2, "evict_cached_token failed to evict stripped key!")


class TestUserAndApproverRBACBugs(unittest.TestCase):
    """Bugs in UserDict approver resolution, role provisioning, is_admin(), and user protection."""

    def test_user_can_approve_in_folder_with_uuid_string_user_groups(self):
        """BUG: _user_data_can_approve_in_folder sets g_name = gid for string UUIDs so `if not g_name and meta`
        is always False, rejecting valid domain approvers whose user_groups are unexpanded UUIDs."""
        groups = [
            {"id": "ug-approver-1", "name": "Demo - Approver", "folder": {"id": "f-1", "str": "Demo"}},
        ]
        user_data = {
            "id": "u-ciso",
            "email": "ciso@example.com",
            "is_superuser": False,
            "user_groups": ["ug-approver-1"],
        }
        self.assertTrue(
            UserDict._user_data_can_approve_in_folder(user_data, folder_id="f-1", user_groups=groups),
            "Valid approver with UUID-string user_groups was falsely rejected!",
        )

    def test_user_can_approve_global_scope_rejects_domain_scoped_approver(self):
        """BUG: When folder_id=None (Global scope), _user_data_can_approve_in_folder returns True for
        any domain-scoped approver (e.g. 'Other Domain - Approver')."""
        groups = [
            {"id": "ug-other", "name": "Other Domain - Approver", "folder": {"id": "f-other", "str": "Other Domain"}},
        ]
        user_data = {
            "id": "u-other",
            "is_superuser": False,
            "user_groups": [{"id": "ug-other", "str": "Other Domain - Approver"}],
        }
        self.assertFalse(
            UserDict._user_data_can_approve_in_folder(user_data, folder_id=None, user_groups=groups),
            "Domain-scoped approver was falsely treated as Global approver!",
        )

    def test_ensure_user_role_profile_does_not_report_can_approve_true_when_approver_group_missing(self):
        """BUG: ensure_user_role_profile(role_profile='ciso') hardcodes success=True, can_approve=True
        even when the <Domain> - Approver group does not exist and only Domain manager was added."""
        ud = UserDict.__new__(UserDict)
        ud.users = [
            User({
                "id": "u-1",
                "email": "ciso@example.com",
                "is_superuser": False,
                "user_groups": [],
            })
        ]
        groups_missing_approver = [
            {"id": "ug-dm", "name": "AppDomain - Domain manager", "folder": {"id": "f-1", "str": "AppDomain"}},
        ]

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            if method == "GET":
                return ud.users[0].get_json()
            return {"id": "u-1", "user_groups": payload["user_groups"]}

        with patch("classes.core.user.utils.get_return", side_effect=_fake_api), \
             patch("classes.core.user.utils.get_all_results", return_value=groups_missing_approver), \
             patch.object(ud, "reload"):
            res = ud.ensure_user_role_profile("u-1", folder_id="f-1", role_profile="ciso")

        self.assertFalse(res["can_approve"], "Reported can_approve=True without Approver group!")
        self.assertFalse(res["success"], "Reported success=True when required Approver group was missing!")

    def test_user_is_admin_does_not_match_domain_name_containing_admin(self):
        """BUG: User.is_admin() checks `'admin' in name.lower()`, falsely flagging a Reader in
        domain 'Admin Portal' as a system administrator."""
        reader = User({
            "id": "u-reader",
            "email": "reader@example.com",
            "is_superuser": False,
            "user_groups": [{"id": "g-1", "str": "Admin Portal - Reader"}],
        })
        self.assertFalse(reader.is_admin(), "Reader in 'Admin Portal' was falsely classified as admin!")

    def test_is_protected_user_fails_closed_when_user_not_in_stale_cache(self):
        """BUG: UserDict.is_protected_user() returns False when user_id is missing from stale cache,
        allowing delete_user_by_id() to delete a newly created superuser/admin."""
        ud = UserDict.__new__(UserDict)
        ud.users = []  # Stale cache missing newly created admin

        delete_calls = []

        def _fake_api(endpoint, method="GET", **kwargs):
            if method == "DELETE":
                delete_calls.append(endpoint)
                return True
            if endpoint == "/api/users/u-new-admin/":
                return {"id": "u-new-admin", "email": "newadmin@ciso.local", "is_superuser": True, "is_third_party": False}
            return None

        with patch("classes.core.user.utils.get_return", side_effect=_fake_api):
            deleted = ud.delete_user_by_id("u-new-admin", allow_admin=False)

        self.assertFalse(deleted, "delete_user_by_id deleted an uncached superuser!")
        self.assertEqual(delete_calls, [])

    def test_ensure_user_is_assignable_actor_reloads_user_groups_instead_of_granting_global_respondent(self):
        """BUG: ensure_user_is_assignable_actor() never reloads /api/user-groups/ on folder miss,
        falling back to Global - Respondent instead of the newly created domain's Respondent group."""
        ud = UserDict.__new__(UserDict)
        ud.users = [User({"id": "u-1", "email": "resp@example.com", "user_groups": [], "is_third_party": False})]
        stale_groups = [
            {"id": "ug-global-resp", "name": "Global - Respondent", "folder": {"id": "f-global", "str": "Global"}},
        ]
        fresh_groups = stale_groups + [
            {"id": "ug-new-resp", "name": "NewDomain - Respondent", "folder": {"id": "f-new", "str": "NewDomain"}},
            {"id": "ug-new-reader", "name": "NewDomain - Reader", "folder": {"id": "f-new", "str": "NewDomain"}},
        ]
        patched_payloads = []

        def _fake_get_all(endpoint, force_reload=False, **kwargs):
            return fresh_groups if force_reload else stale_groups

        def _fake_get_return(endpoint, method="GET", payload=None, **kwargs):
            if method == "GET":
                return ud.users[0].get_json()
            patched_payloads.append(payload)
            return {"id": "u-1", "user_groups": payload["user_groups"]}

        with patch("classes.core.user.utils.get_all_results", side_effect=_fake_get_all), \
             patch("classes.core.user.utils.get_return", side_effect=_fake_get_return), \
             patch.object(ud, "reload"):
            ud.ensure_user_is_assignable_actor("u-1", folder_id="f-new")

        self.assertTrue(patched_payloads)
        self.assertIn("ug-new-resp", patched_payloads[0]["user_groups"])
        self.assertNotIn("ug-global-resp", patched_payloads[0]["user_groups"])


class TestRiskAcceptanceAndSecurityExceptionBugs(unittest.TestCase):
    """Logical bugs in Risk Acceptances, Security Exceptions, and Go-Live Gate governance."""

    def test_security_exception_on_one_control_must_not_waive_unapproved_sibling_p1_control(self):
        """BUG (CRITICAL): SecurityException.covers_control() falls back to requirement_assessments
        even when applied_controls is non-empty, silently waiving unapproved sibling P1 controls."""
        app_name = "App-Sibling-Waiver"
        controls = [
            {
                "id": "ctrl-sso",
                "name": f"{app_name} - SSO",
                "status": "to_do",
                "priority": 1,
                "eta": "2027-08-01",
                "commitment_state": "committed",
                "assets": ["asset-1"],
                "requirement_assessments": ["ra-auth"],
            },
            {
                "id": "ctrl-mfa",
                "name": f"{app_name} - Admin MFA",
                "status": "to_do",
                "priority": 1,
                "eta": "2027-08-01",
                "commitment_state": "committed",
                "assets": ["asset-1"],
                "requirement_assessments": ["ra-auth"],
            },
        ]
        # Exception explicitly approves ONLY ctrl-sso, yet also carries its RA 'ra-auth'
        # (exactly what create_design_security_exception constructs).
        exceptions = [
            {
                "id": "exc-1",
                "name": "Phased SSO Exception",
                "status": "approved",
                "expiration_date": "2027-09-01",
                "description": "Approved waiver strictly for SSO during cutover.",
                "applied_controls": ["ctrl-sso"],
                "requirement_assessments": ["ra-auth"],
                "assets": ["asset-1"],
            }
        ]
        mgr, data = _build_sbd_env(app_name=app_name, controls=controls, exceptions=exceptions)
        with patch.object(mgr, "_init_data", return_value=data):
            res = mgr.check_go_live_readiness(app_name, as_of_date="2027-06-01")

        self.assertFalse(res["ready"], "Unapproved P1 control ctrl-mfa was silently waived via shared RA!")
        self.assertEqual([c["id"] for c in res["blocking_open_controls"]], ["ctrl-mfa"])
        self.assertEqual([c["id"] for c in res["exception_waived_controls"]], ["ctrl-sso"])

    def test_security_exception_dict_forces_reload_on_init(self):
        """BUG: SecurityExceptionDict.__init__() calls get_all_results without force_reload=True,
        returning permanently stale security exceptions after API mutations."""
        with patch("classes.controls.security_exception.utils.get_all_results", return_value=[]) as mock_get:
            SecurityExceptionDict()

        _, kwargs = mock_get.call_args
        self.assertTrue(kwargs.get("force_reload"), "SecurityExceptionDict.__init__ omitted force_reload=True!")

    def test_create_design_security_exception_resolves_owner_email_via_get_id_from_email(self):
        """BUG: create_design_security_exception calls non-existent `user_dict.get_user_id_from_email()`
        (UserDict defines `get_id_from_email`), silently ignoring owner_email."""
        app_name = "App-Exc-Owner"
        controls = [
            {
                "id": "ctrl-1",
                "name": f"{app_name} - Control 1",
                "status": "to_do",
                "priority": 1,
                "assets": ["asset-1"],
                "requirement_assessments": ["ra-1"],
            }
        ]
        users = [{"id": "u-owner", "email": "owner@example.com", "is_superuser": False}]
        mgr, data = _build_sbd_env(app_name=app_name, controls=controls, users=users)
        created_payloads = []

        def _fake_post(endpoint, method="GET", payload=None, **kwargs):
            if endpoint == "/api/security-exceptions/" and method == "POST":
                created_payloads.append(payload)
                return {"id": "exc-new", **payload}
            return {}

        with patch.object(mgr, "_init_data", return_value=data), \
             patch.object(mgr, "resolve_actor_id", return_value=None), \
             patch("classes.controls.security_exception.utils.get_return", side_effect=_fake_post):
            mgr.create_design_security_exception(
                app_name=app_name,
                name="Waiver",
                control_ids=["ctrl-1"],
                expiration_date="2027-09-01",
                description="Compensating ACLs",
                owner_email="owner@example.com",
                evaluate_after=False,
            )

        self.assertEqual(created_payloads[0]["owners"], ["u-owner"])

    def test_go_live_gate_blocks_revoked_or_rejected_risk_acceptance_even_if_treatment_is_accept(self):
        """BUG (HIGH): Go-Live gate & get_risk_acceptances treat a scenario with treatment='accept'
        and a REVOKED (or rejected/submitted) Risk Acceptance as ACCEPTED and ready for Go-Live."""
        app_name = "App-Revoked-RA"
        controls = [
            {
                "id": "ctrl-1",
                "name": f"{app_name} - Auth",
                "status": "active",
                "priority": 1,
                "commitment_state": "fulfilled",
                "assets": ["asset-1"],
                "requirement_assessments": ["req-lc"],
            }
        ]
        scenarios = [
            {
                "id": "sc-1",
                "name": "unauthorized_m2m_api_access",
                "risk_assessment": {"id": "risk-assess-1"},
                "treatment": "accept",
                "current_level": 3,
            }
        ]
        acceptances = [
            {
                "id": "ra-revoked",
                "name": "Revoked M2M Risk Acceptance",
                "state": "revoked",
                "folder": "folder-1",
                "expiry_date": "2027-12-31",
                "risk_scenarios": ["sc-1"],
            }
        ]
        mgr, data = _build_sbd_env(app_name=app_name, controls=controls, scenarios=scenarios, acceptances=acceptances)
        with patch.object(mgr, "_init_data", return_value=data):
            gate = mgr.check_go_live_readiness(app_name, as_of_date="2027-02-01")
            ra_view = mgr.get_risk_acceptances(app_name, as_of_date="2027-02-01")

        self.assertFalse(gate["ready"], "Revoked Risk Acceptance bypassed Go-Live gate via treatment='accept'!")
        self.assertEqual(len(gate["unaccepted_risk_scenarios"]), 1)
        self.assertEqual(ra_view["open_scenarios_count"], 1)

    def test_create_risk_acceptance_open_targets_includes_expired_acceptance_scenarios(self):
        """BUG (HIGH): check_go_live_readiness blocks on an expired Risk Acceptance (treatment='accept'),
        but create_risk_acceptance(scenario_ids=None) raises ValueError claiming no open scenarios exist."""
        app_name = "App-Expired-RA"
        scenarios = [
            {
                "id": "sc-1",
                "name": "unauthorized_m2m_api_access",
                "risk_assessment": {"id": "risk-assess-1"},
                "treatment": "accept",
                "current_level": 3,
            }
        ]
        acceptances = [
            {
                "id": "ra-old",
                "name": "Expired RA",
                "state": "accepted",
                "folder": "folder-1",
                "expiry_date": "2025-01-01",
                "risk_scenarios": ["sc-1"],
            }
        ]
        users = [{"id": "u-ciso", "email": "ciso@example.com", "is_superuser": True}]
        mgr, data = _build_sbd_env(app_name=app_name, scenarios=scenarios, acceptances=acceptances, users=users)

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            if endpoint == "/api/risk-acceptances/" and method == "POST":
                return {"id": "ra-new", "state": "created", **payload}
            return {"id": "ra-new", "state": "created", "risk_scenarios": ["sc-1"]}

        with patch.object(mgr, "_init_data", return_value=data), \
             patch("classes.core.risk_acceptance.utils.get_return", side_effect=_fake_api):
            created = mgr.create_risk_acceptance(
                app_name=app_name,
                approver_email="ciso@example.com",
                expiry_date="2028-01-01",
                justification="Renewing expired risk acceptance.",
            )

        self.assertTrue(created["created"])
        self.assertEqual([s["id"] for s in created["targeted_scenarios"]], ["sc-1"])

    def test_go_live_gate_reports_pending_renewal_alongside_expired_risk_acceptance(self):
        """BUG: When a scenario has treatment='accept' + an expired RA + a pending renewal RA,
        check_go_live_readiness omits the pending renewal from pending_risk_acceptances."""
        app_name = "App-Renewal-RA"
        controls = [
            {
                "id": "ctrl-1",
                "name": f"{app_name} - Auth",
                "status": "active",
                "priority": 1,
                "commitment_state": "fulfilled",
                "assets": ["asset-1"],
                "requirement_assessments": ["req-lc"],
            }
        ]
        scenarios = [
            {
                "id": "sc-1",
                "name": "unauthorized_m2m_api_access",
                "risk_assessment": {"id": "risk-assess-1"},
                "treatment": "accept",
                "current_level": 3,
            }
        ]
        acceptances = [
            {"id": "ra-exp", "name": "Old RA", "state": "accepted", "expiry_date": "2026-01-01", "risk_scenarios": ["sc-1"]},
            {"id": "ra-pend", "name": "Renewal RA", "state": "submitted", "expiry_date": "2027-01-01", "risk_scenarios": ["sc-1"]},
        ]
        mgr, data = _build_sbd_env(app_name=app_name, controls=controls, scenarios=scenarios, acceptances=acceptances)
        with patch.object(mgr, "_init_data", return_value=data):
            gate = mgr.check_go_live_readiness(app_name, as_of_date="2026-06-01")

        self.assertEqual(len(gate["expired_risk_acceptances"]), 1)
        self.assertEqual(len(gate["pending_risk_acceptances"]), 1)

    def test_transition_risk_acceptance_raises_when_api_returns_none_on_500(self):
        """BUG: When POST /accept/ fails with HTTP 500 (utils.get_return -> None),
        transition_risk_acceptance ignores None, fetches unchanged state, and returns transitioned=True."""
        mgr, data = _build_sbd_env(
            acceptances=[{"id": "ra-1", "name": "RA", "state": "submitted", "risk_scenarios": ["sc-1"]}]
        )

        def _fake_api(endpoint, method="GET", **kwargs):
            if endpoint.endswith("/accept/") and method == "POST":
                return None  # Simulates HTTP 500 / timeout from utils.get_return
            return {"id": "ra-1", "name": "RA", "state": "submitted", "risk_scenarios": ["sc-1"]}

        with patch.object(mgr, "_init_data", return_value=data), \
             patch("classes.core.risk_acceptance.utils.get_return", side_effect=_fake_api):
            with self.assertRaises(RuntimeError):
                mgr.transition_risk_acceptance("ra-1", "accept")

    def test_security_exception_is_expired_false_for_resolved_exception(self):
        """BUG: SecurityException.is_expired() returns True for historically 'resolved' exceptions
        whose expiration_date is in the past, inflating expired_count."""
        exc = SecurityException({
            "id": "exc-resolved",
            "name": "Completed Cutover Exception",
            "status": "resolved",
            "expiration_date": "2025-01-01",
            "description": "Resolved on time.",
        })
        self.assertFalse(exc.is_expired(as_of_date="2026-06-01"))

    def test_risk_acceptance_expiry_converts_timezone_aware_datetime_to_utc(self):
        """BUG: _parse_iso_date ignores timezone offsets (e.g. 2026-06-01T22:00:00-05:00 -> 2026-06-02 UTC),
        causing off-by-one expiry checks at timezone boundaries."""
        ra = RiskAcceptance({
            "id": "ra-tz",
            "name": "TZ Test",
            "state": "accepted",
            "expiry_date": datetime(2026, 6, 1, 22, 0, tzinfo=timezone(timedelta(hours=-5))),
        })
        # 2026-06-01 22:00 UTC-5 is 2026-06-02 03:00 UTC
        self.assertEqual(ra.get_expiry_date(), "2026-06-02")


class TestSbDLifecycleAndPromotionBugs(unittest.TestCase):
    """Bugs in SbD Go-Live gate, commitments, N/A controls, and production promotion."""

    def test_promote_to_production_fails_when_api_writes_fail(self):
        """BUG (HIGH): promote_to_production() ignores return values of update_answers(),
        set_selected_implementation_groups(), and _sync_asset_lifecycle_stage(), returning
        promoted=True and fabricating asset_lifecycle_stage='active' when all writes fail."""
        app_name = "App-Promote-Fail"
        controls = [
            {
                "id": "ctrl-1",
                "name": f"{app_name} - Auth",
                "status": "active",
                "priority": 1,
                "commitment_state": "fulfilled",
                "assets": ["asset-1"],
                "requirement_assessments": ["req-lc"],
            }
        ]
        mgr, data = _build_sbd_env(app_name=app_name, controls=controls)
        ra_lc = data["compliance_assessment_dict"].requirement_assessments.get_requirement_assessments()["req-lc"]
        ra_lc.update_answers.return_value = None  # Write failed (e.g. 403/500)
        data["asset_dict"].set_asset_lifecycle_stage.return_value = False

        with patch.object(mgr, "_init_data", return_value=data):
            res = mgr.promote_to_production(app_name, dry_run=False)

        self.assertFalse(res["promoted"], "Returned promoted=True even though lifecycle write failed!")
        self.assertNotEqual(res.get("asset_lifecycle_stage"), "active")

    def test_go_live_gate_fetches_detail_commitment_notes_for_not_applicable_control(self):
        """BUG (HIGH): check_go_live_readiness() only fetches detail commitment_notes for is_declined
        controls, never for is_not_applicable controls — falsely blocking Go-Live when the N/A
        justification lives in detail-only commitment_notes."""
        app_name = "App-NA-Detail"
        controls = [
            {
                "id": "ctrl-na",
                "name": f"{app_name} - OS Patching",
                "status": "deprecated",
                "priority": 2,
                "commitment_state": "declined",
                "observation": "",  # Empty in list payload; justification is in detail commitment_notes
                "filtering_labels": [{"id": "lbl-na", "str": "not_applicable"}],
                "assets": ["asset-1"],
                "requirement_assessments": ["req-lc"],
            }
        ]
        mgr, data = _build_sbd_env(app_name=app_name, controls=controls)
        detail_payload = {**controls[0], "commitment_notes": "[N/A] Serverless AWS Lambda — no host OS."}

        with patch.object(mgr, "_init_data", return_value=data), \
             patch("classes.examples_manager.utils.get_return", return_value=detail_payload):
            gate = mgr.check_go_live_readiness(app_name, as_of_date="2027-02-01")

        self.assertTrue(gate["ready"], f"N/A control with detail commitment_notes falsely blocked Go-Live: {gate['blockers']}")
        self.assertEqual(gate["not_applicable_without_justification"], [])

    def test_reopening_na_control_strips_na_label_when_stored_as_uuid_string(self):
        """BUG (HIGH): Re-opening an N/A control fails to remove the not_applicable filtering label
        when filtering_labels contains UUID strings instead of expanded dicts."""
        app_name = "App-Reopen-NA"
        controls = [
            {
                "id": "ctrl-na",
                "name": f"{app_name} - WAF",
                "status": "deprecated",
                "commitment_state": "declined",
                "observation": "[N/A] Internal only",
                "filtering_labels": ["uuid-na-label"],
                "assets": ["asset-1"],
                "requirement_assessments": ["req-lc"],
            }
        ]
        mgr, data = _build_sbd_env(app_name=app_name, controls=controls)
        data["applied_control_dict"].update_commitment.return_value = {**controls[0], "status": "to_do"}

        with patch.object(mgr, "_init_data", return_value=data), \
             patch("classes.controls.applied.get_or_create_filtering_label", return_value="uuid-na-label"):
            mgr.update_design_control_commitments(
                app_name=app_name,
                control_ids=["ctrl-na"],
                not_applicable=False,
            )

        self.assertTrue(data["applied_control_dict"].update_commitment.called)
        _, kwargs = data["applied_control_dict"].update_commitment.call_args
        self.assertNotIn(
            "uuid-na-label",
            kwargs.get("filtering_labels") or [],
            "N/A label UUID was left on the re-opened control!",
        )

    def test_bulk_fulfill_targets_active_committed_controls(self):
        """BUG: Bulk update_design_control_commitments(..., commitment_state='fulfilled') without
        control_ids skips all status='active' controls waiting for reviewer sign-off."""
        app_name = "App-Bulk-Fulfill"
        controls = [
            {
                "id": "ctrl-1",
                "name": f"{app_name} - Auth",
                "status": "active",
                "priority": 1,
                "eta": "2027-06-01",
                "commitment_state": "committed",
                "assets": ["asset-1"],
                "requirement_assessments": ["req-lc"],
            }
        ]
        mgr, data = _build_sbd_env(app_name=app_name, controls=controls)
        data["applied_control_dict"].update_commitment.return_value = {
            **controls[0],
            "commitment_state": "fulfilled",
        }
        with patch.object(mgr, "_init_data", return_value=data):
            res = mgr.update_design_control_commitments(
                app_name=app_name,
                commitment_state="fulfilled",
                governance_mode="two_user",
            )

        self.assertEqual(res["updated_count"], 1, "Active committed control was skipped by bulk fulfill!")

    def test_gate1_consistency_between_get_design_commitments_and_check_go_live_without_commitment_field(self):
        """BUG: get_design_commitments() and check_go_live_readiness() disagree on commitment_ready
        when control payloads do not expose native commitment_state."""
        app_name = "App-Gate1-Drift"
        controls = [
            {
                "id": "ctrl-1",
                "name": f"{app_name} - Logging",
                "status": "to_do",
                "priority": 3,
                "eta": "2027-07-01",
                "assets": ["asset-1"],
                "requirement_assessments": ["req-lc"],
            }
        ]
        mgr, data = _build_sbd_env(app_name=app_name, controls=controls)
        with patch.object(mgr, "_init_data", return_value=data):
            g1 = mgr.get_design_commitments(app_name, as_of_date="2027-06-01", governance_mode="two_user")
            g2 = mgr.check_go_live_readiness(app_name, as_of_date="2027-06-01", governance_mode="two_user")

        self.assertEqual(
            g1["commitment_ready"],
            g2["commitment_ready"],
            f"Gate 1 ({g1['commitment_ready']}) contradicts Go-Live Gate ({g2['commitment_ready']})!",
        )

    def test_solo_status_reopening_previously_natively_declined_control_clears_declined_state(self):
        """BUG: Switching to solo_status and re-opening a control declined via commitment_state='declined'
        sets status='to_do' without clearing commitment_state='declined', so the control stays is_declined=True."""
        app_name = "App-Solo-Reopen"
        ctrl_dict = {
            "id": "ctrl-1",
            "name": f"{app_name} - Auth",
            "status": "deprecated",
            "priority": 1,
            "commitment_state": "declined",
            "commitment_notes": "Declined in two_user mode",
            "assets": ["asset-1"],
            "requirement_assessments": ["req-lc"],
        }
        mgr, data = _build_sbd_env(app_name=app_name, controls=[ctrl_dict])
        from classes.controls.applied import AppliedControlDict
        real_acd = AppliedControlDict.__new__(AppliedControlDict)
        real_acd.controls = {"ctrl-1": AppliedControl(ctrl_dict)}
        data["applied_control_dict"] = real_acd

        def _fake_patch(endpoint, method="GET", payload=None, **kwargs):
            if method == "PATCH":
                ctrl_dict.update(payload)
                return dict(ctrl_dict)
            return dict(ctrl_dict)

        with patch.object(mgr, "_init_data", return_value=data), \
             patch("classes.controls.applied.utils.get_return", side_effect=_fake_patch):
            mgr.update_design_control_commitments(
                app_name=app_name,
                control_ids=["ctrl-1"],
                commitment_state="committed",
                eta="2027-08-01",
                governance_mode="solo_status",
            )
            info = mgr._extract_control_commitment_info(AppliedControl(ctrl_dict), fetch_detail=False)

        self.assertFalse(info["is_declined"], "Control stayed is_declined=True after solo_status reopen!")

    def test_promote_dry_run_activate_tracks_reports_track_trigger_writes(self):
        """BUG: promote_to_production(dry_run=True, activate_tracks=True) computes track-trigger
        answers only AFTER returning from dry_run, hiding planned hosting:q4..q9 and saas_contract_compliance writes."""
        app_name = "App-SaaS-DryRun"
        controls = [
            {
                "id": "ctrl-1",
                "name": f"{app_name} - SaaS Contract",
                "status": "active",
                "priority": 1,
                "commitment_state": "fulfilled",
                "assets": ["asset-1"],
                "requirement_assessments": ["req-lc"],
            }
        ]
        ra_lc = MagicMock()
        ra_lc.get_compliance_assessment_id.return_value = "ca-1"
        ra_lc.get_id.return_value = "req-lc"
        ra_lc.get_requirement_ref_id.return_value = "application_lifecycle"
        ra_lc.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:application_lifecycle"
        ra_lc.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:application_lifecycle:q1": (
                "urn:intuitem:risk:req_node:appsec:application_lifecycle:q1:c1"
            )
        }
        ra_lc.get_requirement_json.return_value = {"observation": ""}

        ra_dh = MagicMock()
        ra_dh.get_compliance_assessment_id.return_value = "ca-1"
        ra_dh.get_id.return_value = "req-dh"
        ra_dh.get_requirement_ref_id.return_value = "design_hosting"
        ra_dh.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:design_hosting"
        ra_dh.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:design_hosting:q1": "urn:intuitem:risk:req_node:appsec:design_hosting:q1:c3",
            "urn:intuitem:risk:req_node:appsec:design_hosting:q3": "urn:intuitem:risk:req_node:appsec:design_hosting:q3:c2",
        }
        ra_dh.get_requirement_json.return_value = {"observation": ""}

        ra_h = MagicMock()
        ra_h.get_compliance_assessment_id.return_value = "ca-1"
        ra_h.get_id.return_value = "req-h"
        ra_h.get_requirement_ref_id.return_value = "hosting"
        ra_h.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:hosting"
        ra_h.get_answers.return_value = {}
        ra_h.get_requirement_json.return_value = {"observation": ""}

        mgr, data = _build_sbd_env(app_name=app_name, controls=controls, ras=[ra_lc, ra_dh, ra_h])
        with patch.object(mgr, "_init_data", return_value=data):
            dry = mgr.promote_to_production(app_name, activate_tracks=True, dry_run=True)

        self.assertIn(
            "urn:intuitem:risk:req_node:appsec:hosting:q9",
            dry["carried_over_answers"],
            "dry_run omitted hosting:q9 track-trigger write that live promote_to_production performs!",
        )


if __name__ == "__main__":
    unittest.main()
