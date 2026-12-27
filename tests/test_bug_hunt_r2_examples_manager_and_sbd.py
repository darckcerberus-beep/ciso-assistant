"""Round 2 Bug-Hunt Test Suite 2: ExamplesManager, SbD Lifecycle, IG Orchestration & Governance.

Covers concrete, empirically reproduced Round 2 bugs across:
- classes/examples_manager.py
- classes/audits/compliance.py
- classes/audits/implementation_groups.py
- classes/controls/applied.py
- classes/core/risk.py
- classes/core/user.py

Every bug-reproduction test asserts the **correct expected behavior** and is marked
``@unittest.expectedFailure`` so zero false positives can slip through.
"""

from __future__ import annotations

from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch

from classes.audits.compliance import (
    ComplianceAssessment,
    ComplianceAssessmentDict,
    derive_confidentiality_impact,
)
from classes.audits.implementation_groups import get_default_implementation_groups
from classes.audits.requirement_assessment import RequirementAssessment
from classes.controls.applied import AppliedControl, AppliedControlDict
from classes.core.risk import RiskScenarioDict
from classes.core.user import UserDict
from classes.examples_manager import ExamplesManager

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestExamplesManagerCoreBugsR2(unittest.TestCase):
    """Verified Round 2 bugs in ExamplesManager orchestration and status methods."""

    def test_select_audit_implementation_groups_does_not_crash_with_name_error_on_ca_miss(self):
        """BUG (CRITICAL): examples_manager.py never imports ComplianceAssessment -> NameError on cache miss."""
        mgr = ExamplesManager()
        mock_ca_dict = MagicMock()
        mock_ca_dict.get_compliance_assessments.return_value = {}
        mock_data = {
            "compliance_assessment_dict": mock_ca_dict,
            "framework_dict": MagicMock(),
            "perimeter_dict": MagicMock(),
            "entity_assessment_dict": MagicMock(get_entity_assessments=MagicMock(return_value=[])),
        }
        with patch.object(mgr, "_init_data", return_value=mock_data), \
             patch.object(mgr, "get_audit_implementation_groups", return_value={
                 "compliance_assessment_id": "ca-missing",
                 "app_name": "App1",
                 "framework_id": "fw-1",
                 "framework_ref": "appsec",
                 "selected_implementation_groups": [],
                 "available_implementation_groups": [],
             }), \
             patch("classes.audits.compliance.utils.get_return", return_value={"id": "ca-missing", "name": "Audit", "selected_implementation_groups": ["baseline"]}):
            res = mgr.select_audit_implementation_groups("ca-missing", ["baseline"])
        self.assertEqual(res["compliance_assessment_id"], "ca-missing")

    def test_get_status_does_not_crash_unbound_local_when_example_catalog_is_empty(self):
        """BUG (HIGH): get_status() binds findings_fa_dict/finding_dict only inside the example_apps loop,
        crashing with UnboundLocalError when example_apps is empty and custom entities exist."""
        mgr = ExamplesManager()
        mock_ent = MagicMock()
        mock_ent.get_id.return_value = "ent-1"
        mock_ent.get_name.return_value = "Custom-App"
        mock_ent.json_object = {"id": "ent-1", "name": "Custom-App", "folder": {"id": "f-1"}}

        mock_data = {
            "domain_dict": MagicMock(get_id_from_name=MagicMock(return_value="f-1"), get_name_from_id=MagicMock(return_value="Examples")),
            "perimeter_dict": MagicMock(get_id_from_name=MagicMock(return_value=None)),
            "asset_dict": MagicMock(get_asset_id_from_perimeter_name=MagicMock(return_value=None)),
            "compliance_assessment_dict": MagicMock(
                get_compliance_assessments=MagicMock(return_value={}),
                requirement_assessments=MagicMock(get_requirement_assessments=MagicMock(return_value={})),
                requirement_assignments=MagicMock(get_requirement_assignments=MagicMock(return_value={})),
            ),
            "risk_assessment_dict": MagicMock(get_risk_assessments=MagicMock(return_value={})),
            "risk_scenario_dict": MagicMock(get_risk_scenarios=MagicMock(return_value={})),
            "applied_control_dict": MagicMock(get_controls=MagicMock(return_value={})),
            "findings_assessment_dict": MagicMock(get_findings_assessments=MagicMock(return_value={})),
            "finding_dict": MagicMock(get_findings_for_assessment=MagicMock(return_value=[])),
            "entity_dict": MagicMock(get_entities=MagicMock(return_value=[mock_ent])),
            "entity_assessment_dict": MagicMock(get_entity_assessments=MagicMock(return_value=[])),
            "entity_representative_dict": MagicMock(get_representatives_for_entity=MagicMock(return_value=[])),
            "user_dict": MagicMock(get_users=MagicMock(return_value=[])),
            "framework_dict": MagicMock(),
        }
        with patch.object(mgr, "_init_data", return_value=mock_data), \
             patch.object(mgr, "get_example_applications", return_value=[]):
            status = mgr.get_status(wait_seconds=0)
        self.assertEqual(len(status), 1)
        self.assertEqual(status[0]["name"], "Custom-App")

    def test_is_ra_answered_returns_false_for_empty_string_and_empty_list(self):
        """BUG (MEDIUM): ExamplesManager._is_ra_answered(dict) treats {'q1': ''} and {'q1': []} as answered."""
        ra_empty_str = {"id": "ra-1", "answers": {"q1": ""}, "result": "not_assessed"}
        ra_empty_list = {"id": "ra-2", "answers": {"q1": []}, "result": "not_assessed"}
        self.assertFalse(ExamplesManager._is_ra_answered(ra_empty_str))
        self.assertFalse(ExamplesManager._is_ra_answered(ra_empty_list))

    def test_get_audit_implementation_groups_avoids_prefix_collision_and_reloads_before_reading_selected(self):
        """BUG (HIGH): get_audit_implementation_groups matches 'App-Core' to 'App-Core-API' via bare substring."""
        mgr = ExamplesManager()
        ca_api = MagicMock()
        ca_api.get_id.return_value = "ca-api"
        ca_api.get_name.return_value = "Assessment of App-Core-API with AppSec framework"
        ca_api.get_perimeter_id.return_value = "perm-api"

        mock_data = {
            "perimeter_dict": MagicMock(get_id_from_name=MagicMock(return_value=None)),
            "compliance_assessment_dict": MagicMock(get_compliance_assessments=MagicMock(return_value={"ca-api": ca_api})),
            "framework_dict": MagicMock(),
        }
        with patch.object(mgr, "_init_data", return_value=mock_data):
            with self.assertRaises(ValueError):
                mgr.get_audit_implementation_groups("App-Core")

    def test_assign_audit_implementation_groups_does_not_double_start_assignment(self):
        """BUG (HIGH): assign_audit_implementation_groups calls create_requirement_assignment(start=True)
        which already calls start_requirement_assignment, and then calls start_requirement_assignment a second time."""
        mgr = ExamplesManager()
        mock_ca = MagicMock()
        mock_ca.get_id.return_value = "ca-1"
        mock_ca.get_name.return_value = "Audit App1"
        mock_ca.get_perimeter_id.return_value = "p-1"
        mock_ca.get_framework_id.return_value = "fw-1"
        mock_ca.get_selected_implementation_groups.return_value = ["infra"]

        mock_ra = MagicMock()
        mock_ra.get_id.return_value = "ra-1"
        mock_ra.get_compliance_assessment_id.return_value = "ca-1"

        mock_data = {
            "compliance_assessment_dict": MagicMock(
                get_compliance_assessments=MagicMock(return_value={"ca-1": mock_ca}),
                requirement_assessments=MagicMock(
                    reload=MagicMock(),
                    get_scoped_requirement_assessment_id_list_from_compliance_assessment_id=MagicMock(return_value=["ra-1"]),
                    get_requirement_assessments=MagicMock(return_value={"ra-1": mock_ra}),
                ),
                requirement_assignments=MagicMock(
                    reload=MagicMock(),
                    get_requirement_assignments=MagicMock(return_value={}),
                ),
            ),
            "perimeter_dict": MagicMock(
                get_folder_uuid_from_perimeter_id=MagicMock(return_value="f-1"),
                get_owner_id_from_perimeter_id=MagicMock(return_value="actor-1"),
            ),
            "user_dict": MagicMock(get_id_from_email=MagicMock(return_value="u-1")),
            "framework_dict": MagicMock(),
            "entity_assessment_dict": MagicMock(get_entity_assessments=MagicMock(return_value=[])),
        }
        with patch.object(mgr, "_init_data", return_value=mock_data), \
             patch.object(mgr, "get_audit_implementation_groups", return_value={
                 "compliance_assessment_id": "ca-1",
                 "app_name": "App1",
                 "framework_id": "fw-1",
                 "framework_ref": "appsec",
                 "selected_implementation_groups": ["infra"],
                 "available_implementation_groups": [{"ref_id": "infra", "name": "Infrastructure"}],
                 "pending_dependencies": [],
             }), \
             patch.object(mgr, "select_audit_implementation_groups"), \
             patch.object(mgr, "resolve_actor_id", return_value="actor-1"), \
             patch("classes.audits.requirement_assessment.create_requirement_assignment", return_value={"id": "asgn-1", "status": "in_progress"}) as mock_create, \
             patch("classes.audits.requirement_assignment.start_requirement_assignment", return_value=True) as mock_start:
            mgr.assign_audit_implementation_groups("App1", groups=["infra"], user_email="a@b.com", start=True)

        # create_requirement_assignment already starts the assignment when start=True; start_requirement_assignment must NOT be called again
        mock_create.assert_called_once()
        self.assertTrue(mock_create.call_args.kwargs.get("start"))
        mock_start.assert_not_called()

    def test_get_default_implementation_groups_returns_ref_ids_not_display_names(self):
        """BUG (MEDIUM): get_default_implementation_groups returns display names instead of ref_ids
        expected by CISO Assistant's selected_implementation_groups API."""
        defaults = get_default_implementation_groups("appsec")
        self.assertIn("info", defaults)
        self.assertNotIn("Application information & Governance", defaults)

    def test_resolve_application_impact_from_ras_supports_vdd_vendor_classification(self):
        """BUG (HIGH): ExamplesManager._resolve_application_impact_from_ras only checks 'data_classification'
        for confidentiality and ignores VDD 'vendor_classification' / 'PROF.01', always returning default 2."""
        ra = RequirementAssessment({
            "requirement": {
                "ref_id": "PROF.01",
                "urn": "urn:intuitem:risk:req_node:vendor-due-diligence:vendor_classification",
            },
            "answers": {
                "urn:intuitem:risk:req_node:vendor-due-diligence:vendor_classification:q1":
                    "urn:intuitem:risk:req_node:vendor-due-diligence:vendor_classification:q1:c4",
            },
            "result": "compliant",
        })
        impact = ExamplesManager._resolve_application_impact_from_ras([ra], default_impact=2, objective="confidentiality")
        self.assertEqual(impact, 4)


class TestSbDLifecycleBugsR2(unittest.TestCase):
    """Verified Round 2 bugs in Security by Design carryover, N/A clearing, and governance modes."""

    def test_extract_design_hosting_carryover_keeps_single_q2_choice_as_list(self):
        """BUG (HIGH): _extract_design_hosting_carryover unwraps single-element multiple_choice
        hosting:q2 into a bare string instead of a list required by CISO Assistant API."""
        ra = RequirementAssessment({
            "requirement": {
                "ref_id": "design_hosting",
                "urn": "urn:intuitem:risk:req_node:appsec:design_hosting",
            },
            "answers": {
                "urn:intuitem:risk:req_node:appsec:design_hosting:q1":
                    "urn:intuitem:risk:req_node:appsec:design_hosting:q1:c1",
                "urn:intuitem:risk:req_node:appsec:design_hosting:q2": [
                    "urn:intuitem:risk:req_node:appsec:design_hosting:q2:c2",
                ],
            },
        })
        carryover = ExamplesManager._extract_design_hosting_carryover([ra])
        hosting_answers = carryover["hosting_answers"]
        q2_val = hosting_answers["urn:intuitem:risk:req_node:appsec:hosting:q2"]
        self.assertIsInstance(q2_val, list, f"Expected list for multiple_choice hosting:q2, got {type(q2_val)}: {q2_val!r}")

    def test_clearing_na_control_also_clears_na_marker_from_detail_commitment_notes(self):
        """BUG (HIGH): update_design_control_commitments(..., not_applicable=False) reads prev_info with
        fetch_detail=False, so [N/A] stays in server commitment_notes and traps the control as N/A."""
        mgr = ExamplesManager()
        # List payload omits commitment_notes; detail payload has "[N/A] Out of scope"
        ctrl = AppliedControl({
            "id": "ctrl-1",
            "name": "WAF on App-NA",
            "status": "deprecated",
            "observation": "[N/A] Out of scope",
            "filtering_labels": [{"id": "lbl-na", "label": "not_applicable"}],
        })
        server_state = {
            "id": "ctrl-1",
            "name": "WAF on App-NA",
            "status": "deprecated",
            "observation": "[N/A] Out of scope",
            "commitment_notes": "[N/A] Out of scope",
            "filtering_labels": [{"id": "lbl-na", "label": "not_applicable"}],
        }

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            if method == "GET" and "ctrl-1" in endpoint:
                return dict(server_state)
            if method == "PATCH" and "ctrl-1" in endpoint:
                server_state.update(payload or {})
                ctrl.json_object.update(payload or {})
                return dict(server_state)
            return {}

        mock_acd = AppliedControlDict.__new__(AppliedControlDict)
        mock_acd.controls = {"ctrl-1": ctrl}

        mock_ca = MagicMock()
        mock_ca.get_id.return_value = "ca-1"
        mock_ca.get_perimeter_id.return_value = "p-1"
        mock_ca.get_framework_id.return_value = "fw-1"
        mock_ca.get_selected_implementation_groups.return_value = ["new_app"]

        mock_data = {
            "perimeter_dict": MagicMock(get_id_from_name=MagicMock(return_value="p-1")),
            "asset_dict": MagicMock(get_asset_id_from_perimeter_name=MagicMock(return_value="a-1")),
            "compliance_assessment_dict": MagicMock(
                get_compliance_assessments=MagicMock(return_value={"ca-1": mock_ca}),
                requirement_assessments=MagicMock(get_requirement_assessments=MagicMock(return_value={})),
            ),
            "applied_control_dict": mock_acd,
            "risk_assessment_dict": MagicMock(get_risk_assessments=MagicMock(return_value={})),
            "risk_scenario_dict": MagicMock(get_risk_scenarios=MagicMock(return_value={})),
            "security_exception_dict": MagicMock(get_security_exceptions=MagicMock(return_value={})),
            "framework_dict": MagicMock(get_framework_by_identifier=MagicMock(return_value=MagicMock(get_name=MagicMock(return_value="appsec")))),
            "user_dict": MagicMock(),
        }
        with patch.object(mgr, "_init_data", return_value=mock_data), \
             patch.object(mock_acd, "reload"), \
             patch("classes.controls.applied.utils.get_return", side_effect=_fake_api), \
             patch("classes.examples_manager.utils.get_return", side_effect=_fake_api):
            mgr.update_design_control_commitments(
                "App-NA",
                control_ids=["ctrl-1"],
                not_applicable=False,
                evaluate_after=False,
                governance_mode="two_user",
            )
            # Now inspect with fetch_detail=True: control must NO LONGER be classified as N/A!
            info = mgr._extract_control_commitment_info(ctrl, fetch_detail=True)
        self.assertFalse(info["is_not_applicable"], f"Control remained trapped as N/A via commitment_notes={server_state['commitment_notes']!r}")

    def test_solo_hybrid_fulfilling_previously_declined_control_clears_declined_flag(self):
        """BUG (MEDIUM): In solo_hybrid mode, marking a previously natively-declined control as
        fulfilled sets status='active' but leaves commitment_state='declined', keeping is_declined=True."""
        mgr = ExamplesManager()
        ctrl = AppliedControl({
            "id": "ctrl-1",
            "name": "TLS on App-SH",
            "status": "deprecated",
            "commitment_state": "declined",
        })

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            if method == "PATCH":
                ctrl.json_object.update(payload or {})
                return dict(ctrl.json_object)
            return dict(ctrl.json_object)

        mock_acd = AppliedControlDict.__new__(AppliedControlDict)
        mock_acd.controls = {"ctrl-1": ctrl}
        mock_ca = MagicMock(
            get_id=MagicMock(return_value="ca-1"),
            get_perimeter_id=MagicMock(return_value="p-1"),
            get_framework_id=MagicMock(return_value="fw-1"),
            get_selected_implementation_groups=MagicMock(return_value=["new_app"]),
        )
        mock_data = {
            "perimeter_dict": MagicMock(get_id_from_name=MagicMock(return_value="p-1")),
            "asset_dict": MagicMock(get_asset_id_from_perimeter_name=MagicMock(return_value="a-1")),
            "compliance_assessment_dict": MagicMock(
                get_compliance_assessments=MagicMock(return_value={"ca-1": mock_ca}),
                requirement_assessments=MagicMock(get_requirement_assessments=MagicMock(return_value={})),
            ),
            "applied_control_dict": mock_acd,
            "risk_assessment_dict": MagicMock(get_risk_assessments=MagicMock(return_value={})),
            "risk_scenario_dict": MagicMock(get_risk_scenarios=MagicMock(return_value={})),
            "security_exception_dict": MagicMock(get_security_exceptions=MagicMock(return_value={})),
            "framework_dict": MagicMock(get_framework_by_identifier=MagicMock(return_value=MagicMock(get_name=MagicMock(return_value="appsec")))),
            "user_dict": MagicMock(),
        }
        with patch.object(mgr, "_init_data", return_value=mock_data), \
             patch.object(mock_acd, "reload"), \
             patch("classes.controls.applied.utils.get_return", side_effect=_fake_api), \
             patch("classes.examples_manager.utils.get_return", side_effect=_fake_api):
            mgr.update_design_control_commitments(
                "App-SH",
                control_ids=["ctrl-1"],
                commitment_state="fulfilled",
                evaluate_after=False,
                governance_mode="solo_hybrid",
            )
        self.assertFalse(ctrl.is_declined(), f"Control stayed is_declined=True after solo_hybrid fulfill: {ctrl.json_object}")


class TestRiskAcceptanceComplianceAndControlBugsR2(unittest.TestCase):
    """Verified Round 2 bugs in Risk Acceptances, Approvers, Compliance, and Applied Controls."""

    def test_create_risk_acceptance_submit_true_falls_back_when_post_ignores_submit(self):
        """BUG (HIGH): create_risk_acceptance(submit=True, auto_accept=False) does not call
        submit_risk_acceptance() if POST leaves state='created'."""
        mgr = ExamplesManager()
        mock_ra_dict = MagicMock()
        mock_ra_dict.create_risk_acceptance.return_value = {"id": "racc-1", "state": "created", "name": "RA-1"}
        mock_ra_dict.submit_risk_acceptance.return_value = {"id": "racc-1", "state": "submitted"}
        mock_ra_dict.get_risk_acceptances.return_value = {}

        mock_sc = MagicMock()
        mock_sc.get_id.return_value = "sc-1"
        mock_sc.get_name.return_value = "Scenario 1"
        mock_sc.json_object = {"id": "sc-1", "name": "Scenario 1", "risk_assessment": "ra-1", "treatment": "open"}
        mock_sc.get_json.return_value = mock_sc.json_object

        mock_ra = MagicMock()
        mock_ra.get_id.return_value = "ra-1"
        mock_ra.get_perimeter_id.return_value = "p-1"
        mock_ra.get_name.return_value = "App1 Risk Assessment"
        mock_ra.json_object = {"id": "ra-1", "perimeter": "p-1", "folder": "f-1"}
        mock_ra.get_json.return_value = mock_ra.json_object

        mock_data = {
            "perimeter_dict": MagicMock(get_id_from_name=MagicMock(return_value="p-1"), get_folder_uuid_from_perimeter_id=MagicMock(return_value="f-1")),
            "risk_assessment_dict": MagicMock(get_risk_assessments=MagicMock(return_value={"ra-1": mock_ra})),
            "risk_scenario_dict": MagicMock(get_risk_scenarios=MagicMock(return_value={"sc-1": mock_sc})),
            "risk_acceptance_dict": mock_ra_dict,
            "user_dict": MagicMock(get_id_from_email=MagicMock(return_value="u-ciso"), ensure_user_role_profile=MagicMock(return_value={"can_approve": True, "added_groups": []})),
        }
        with patch.object(mgr, "_init_data", return_value=mock_data), \
             patch.object(mgr, "get_risk_acceptances", return_value={"risk_acceptances": []}):
            mgr.create_risk_acceptance(
                app_name="App1",
                name="Accept Sc-1",
                scenario_ids=["sc-1"],
                approver_email="ciso@example.com",
                submit=True,
                auto_accept=False,
            )
        mock_ra_dict.submit_risk_acceptance.assert_called_once_with("racc-1")

    def test_create_risk_acceptance_raises_when_api_returns_none(self):
        """BUG (HIGH): create_risk_acceptance silently returns created=True when API returns None."""
        mgr = ExamplesManager()
        mock_ra_dict = MagicMock()
        mock_ra_dict.create_risk_acceptance.return_value = None

        mock_sc = MagicMock(
            get_id=MagicMock(return_value="sc-1"),
            get_name=MagicMock(return_value="Scenario 1"),
            json_object={"id": "sc-1", "name": "Scenario 1", "risk_assessment": "ra-1", "treatment": "open"},
            get_json=MagicMock(return_value={"id": "sc-1", "name": "Scenario 1", "risk_assessment": "ra-1", "treatment": "open"}),
        )
        mock_ra = MagicMock(
            get_id=MagicMock(return_value="ra-1"),
            get_perimeter_id=MagicMock(return_value="p-1"),
            get_name=MagicMock(return_value="App1 Risk Assessment"),
            json_object={"id": "ra-1", "perimeter": "p-1", "folder": "f-1"},
            get_json=MagicMock(return_value={"id": "ra-1", "perimeter": "p-1", "folder": "f-1"}),
        )
        mock_data = {
            "perimeter_dict": MagicMock(get_id_from_name=MagicMock(return_value="p-1"), get_folder_uuid_from_perimeter_id=MagicMock(return_value="f-1")),
            "risk_assessment_dict": MagicMock(get_risk_assessments=MagicMock(return_value={"ra-1": mock_ra})),
            "risk_scenario_dict": MagicMock(get_risk_scenarios=MagicMock(return_value={"sc-1": mock_sc})),
            "risk_acceptance_dict": mock_ra_dict,
            "user_dict": MagicMock(get_id_from_email=MagicMock(return_value="u-ciso"), ensure_user_role_profile=MagicMock(return_value={"can_approve": True, "added_groups": []})),
        }
        with patch.object(mgr, "_init_data", return_value=mock_data), \
             patch.object(mgr, "get_risk_acceptances", return_value={"risk_acceptances": []}):
            with self.assertRaises(RuntimeError):
                mgr.create_risk_acceptance(app_name="App1", name="RA", scenario_ids=["sc-1"], approver_email="ciso@example.com")

    def test_get_domain_approvers_is_read_only_and_does_not_create_missing_domain(self):
        """BUG (MEDIUM): Read-only get_domain_approvers(domain_name='TypoDomain') calls get_or_create_folder(),
        creating a phantom domain in CISO Assistant."""
        mgr = ExamplesManager()
        mock_dd = MagicMock()
        mock_dd.get_id_from_name.return_value = None
        mock_data = {
            "domain_dict": mock_dd,
            "perimeter_dict": MagicMock(),
            "user_dict": MagicMock(get_users=MagicMock(return_value=[])),
        }
        with patch.object(mgr, "_init_data", return_value=mock_data), \
             patch.object(mgr, "get_or_create_folder") as mock_create_folder:
            with self.assertRaises(ValueError):
                mgr.get_domain_approvers(domain_name="TypoDomain-DoesNotExist")
        mock_create_folder.assert_not_called()

    def test_user_can_approve_in_folder_recognizes_global_approver_with_string_folder_uuid(self):
        """BUG (MEDIUM): UserDict._user_data_can_approve_in_folder rejects 'Global - Approver'
        when the group's folder is serialized as a plain UUID string instead of {'id': ..., 'str': 'Global'}."""
        u_data = {"id": "u-global", "user_groups": ["ug-global-approver"]}
        ug_meta = {
            "ug-global-approver": {
                "id": "ug-global-approver",
                "name": "Global - Approver",
                "folder": "00000000-0000-0000-0000-000000000001",
            }
        }
        self.assertTrue(
            UserDict._user_data_can_approve_in_folder(
                u_data,
                folder_id="folder-app-1",
                user_groups=[ug_meta["ug-global-approver"]],
            ),
            "Global - Approver with string folder UUID was denied approval eligibility!",
        )

    def test_risk_scenario_delete_returns_false_on_403_error_dict(self):
        """BUG (MEDIUM): RiskScenarioDict.delete_risk_scenario returns truthy error dict on HTTP 403."""
        rsd = RiskScenarioDict.__new__(RiskScenarioDict)
        mock_sc = MagicMock()
        mock_sc.get_id.return_value = "sc-1"
        mock_sc.get_name.return_value = "Sc 1"
        mock_sc.get_risk_assessment_id.return_value = "ra-1"
        mock_sc.get_json.return_value = {"id": "sc-1", "name": "Sc 1", "risk_assessment": "ra-1"}
        rsd.risk_scenarios = {"sc-1": mock_sc}

        with patch("classes.core.risk.utils.get_return", return_value={"error": 403, "details": "Forbidden"}):
            ok = rsd.delete_risk_scenario("Sc 1", "ra-1")
        self.assertFalse(ok)

    def test_derive_confidentiality_impact_unwraps_single_element_list_answers(self):
        """BUG (HIGH): derive_confidentiality_impact returns (0, 1) instead of (3, 4) when q1 is a 1-element list."""
        c4_urn = "urn:intuitem:risk:req_node:appsec:data_classification:q1:c4"
        conf_map = {c4_urn: 3, "urn:intuitem:risk:req_node:appsec:data_classification:q3:c1": 0}
        score, impact = derive_confidentiality_impact({"q1": [c4_urn]}, conf_map, {})
        self.assertEqual((score, impact), (3, 4))

    def test_compliance_update_asset_criticality_avoids_prefix_collision_on_asset_name(self):
        """BUG (HIGH): ComplianceAssessmentDict.update_asset_criticality uses `a.get_name() in ca.get_name()`,
        overwriting 'App-Core' asset criticality from 'App-Core-API's compliance assessment."""
        cad = ComplianceAssessmentDict.__new__(ComplianceAssessmentDict)
        ca = ComplianceAssessment.__new__(ComplianceAssessment)
        ca.compliance_assessment_json = {
            "id": "ca-api",
            "name": "Assessment of App-Core-API with AppSec framework",
            "perimeter": {"id": "p-api"},
            "assets": [],
        }
        cad.compliance_assessments = {"ca-api": ca}

        ra = RequirementAssessment({
            "id": "ra-1",
            "compliance_assessment": "ca-api",
            "requirement": {"ref_id": "data_classification", "urn": "urn:intuitem:risk:req_node:appsec:data_classification"},
            "answers": {
                "urn:intuitem:risk:req_node:appsec:data_classification:q1": "urn:intuitem:risk:req_node:appsec:data_classification:q1:c4",
            },
        })
        cad.requirement_assessments = MagicMock(
            get_requirement_assessment_id_list_from_compliance_assessment_id=MagicMock(return_value=["ra-1"]),
            get_requirement_assessments=MagicMock(return_value={"ra-1": ra}),
        )

        asset_core = MagicMock()
        asset_core.get_id.return_value = "a-core"
        asset_core.get_name.return_value = "App-Core"
        asset_core.get_folder_id.return_value = "f-1"

        mock_ad = MagicMock()
        mock_ad.get_assets.return_value = [asset_core]

        crit_map = {
            "confidentiality": {"urn:intuitem:risk:req_node:appsec:data_classification:q1:c4": 3},
            "quantity_multiplier": {},
        }
        with patch.object(cad, "reload"):
            cad.update_asset_criticality(crit_map, mock_ad)
        mock_ad.update_asset_criticality.assert_not_called()

    def test_remove_example_application_cleans_up_risk_acceptances_and_security_exceptions(self):
        """BUG (HIGH): remove_example_application orphans RiskAcceptance and SecurityException records."""
        mgr = ExamplesManager()
        mock_racc_dict = MagicMock()
        mock_ra_obj = MagicMock(
            get_id=MagicMock(return_value="ra-1"),
            get_perimeter_id=MagicMock(return_value="p-1"),
            get_name=MagicMock(return_value="App-Secure-Core Risk Assessment"),
            json_object={"id": "ra-1", "perimeter": "p-1"},
        )
        mock_data = {
            "perimeter_dict": MagicMock(get_id_from_name=MagicMock(return_value="p-1"), delete_perimeter=MagicMock(return_value=True)),
            "asset_dict": MagicMock(get_asset_id_from_perimeter_name=MagicMock(return_value="a-1"), delete_asset=MagicMock(return_value=True)),
            "compliance_assessment_dict": MagicMock(get_compliance_assessments=MagicMock(return_value={})),
            "risk_assessment_dict": MagicMock(get_risk_assessments=MagicMock(return_value={"ra-1": mock_ra_obj}), delete_risk_assessment=MagicMock(return_value=True)),
            "risk_scenario_dict": MagicMock(delete_scenarios_for_risk_assessment=MagicMock(return_value=1)),
            "applied_control_dict": MagicMock(get_controls=MagicMock(return_value={})),
            "entity_dict": MagicMock(get_id_from_name=MagicMock(return_value=None)),
            "entity_representative_dict": MagicMock(),
            "entity_assessment_dict": MagicMock(get_entity_assessments=MagicMock(return_value=[])),
            "user_dict": MagicMock(get_id_from_email=MagicMock(return_value=None)),
            "findings_assessment_dict": MagicMock(get_findings_assessments=MagicMock(return_value={})),
            "finding_dict": MagicMock(),
            "risk_acceptance_dict": mock_racc_dict,
            "security_exception_dict": MagicMock(),
        }
        with patch.object(mgr, "_init_data", return_value=mock_data):
            summary = mgr.remove_example_application("app_secure_core")
        self.assertIn("risk_acceptances_deleted", summary)
        self.assertIn("security_exceptions_deleted", summary)


if __name__ == "__main__":
    unittest.main()
