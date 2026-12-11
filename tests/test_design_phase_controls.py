"""Unit tests for the Design-Phase Control Checklist ('to_do' / 'deprecated') workflow."""

import unittest
from unittest.mock import MagicMock, patch

from classes.audits.implementation_groups import extract_design_controls_for_groups
from classes.controls.applied import AppliedControl, AppliedControlDict
from classes.examples_manager import ExamplesManager


class TestDesignPhaseControlExtraction(unittest.TestCase):
    """Verify extracting applicable controls from appsec.yml for design-phase scoping."""

    def test_extract_controls_from_profiling_answers_custom_internet(self):
        """Profiling answers for a new custom internet-facing app should extract the exact matching tracks."""
        answers = {
            "application_description": {
                "q3": "To be built",
            },
            "hosting": {
                "q1": "Custom software created and deployed by my teams (In-house development)",
                "q2": "Internet-facing (Public Web / Mobile API)",
            },
        }
        res = extract_design_controls_for_groups("appsec", answers=answers, yaml_path="YML/appsec.yml")
        igs = set(res["implementation_groups"])

        self.assertIn("info", igs)
        self.assertIn("baseline", igs)
        self.assertIn("custom_app", igs)
        self.assertIn("infra", igs)
        self.assertIn("internet_facing", igs)
        self.assertNotIn("design_sbd", igs)
        self.assertNotIn("saas_app", igs)
        self.assertNotIn("saas_uncertified", igs)
        self.assertNotIn("cots_app", igs)

        self.assertGreater(res["total_controls"], 10)
        urns = {c["urn"] for c in res["controls"]}
        self.assertIn("urn:intuitem:risk:control:appsec:encrypt_data_in_transit", urns)
        self.assertIn("urn:intuitem:risk:control:appsec:encrypt_data_at_rest", urns)
        self.assertNotIn("urn:intuitem:risk:control:appsec:saas_contract_compliance_control", urns)

    def test_extract_controls_from_design_hosting_custom_internet(self):
        """New applications using streamlined design_hosting should extract matching tracks without delegation questions."""
        answers = {
            "application_description": {
                "q3": "To be built",
            },
            "design_hosting": {
                "q1": "Custom software created and deployed by my teams (In-house development)",
                "q2": "Internet-facing (Public Web / Mobile API)",
            },
        }
        res = extract_design_controls_for_groups("appsec", answers=answers, yaml_path="YML/appsec.yml")
        igs = set(res["implementation_groups"])

        self.assertIn("info", igs)
        self.assertIn("baseline", igs)
        self.assertIn("custom_app", igs)
        self.assertIn("infra", igs)
        self.assertIn("internet_facing", igs)
        self.assertNotIn("existing_app", igs)
        self.assertNotIn("saas_app", igs)
        self.assertNotIn("cots_app", igs)
        self.assertGreater(res["total_controls"], 10)

    def test_extract_controls_from_design_hosting_saas_uncertified(self):
        """New uncertified SaaS apps via design_hosting:q3 should extract baseline + saas_app + saas_uncertified controls."""
        answers = {
            "application_description": {"q3": "To be built"},
            "design_hosting": {
                "q1": "SaaS (Third-party software hosted and operated by a vendor)",
                "q3": "No - Not certified (or certification status not yet confirmed)",
            },
        }
        res = extract_design_controls_for_groups("appsec", answers=answers, yaml_path="YML/appsec.yml")
        igs = set(res["implementation_groups"])
        self.assertEqual(igs, {"info", "baseline", "saas_app", "saas_uncertified"})
        self.assertGreater(res["total_controls"], 5)

    def test_extract_controls_from_explicit_groups_saas_certified(self):
        """Explicit implementation groups for a certified SaaS app should only extract info + baseline + saas_app."""
        res = extract_design_controls_for_groups(
            "appsec",
            implementation_groups=["baseline", "saas_app"],
            yaml_path="YML/appsec.yml",
        )
        igs = set(res["implementation_groups"])
        self.assertEqual(igs, {"info", "baseline", "saas_app"})
        self.assertGreater(res["total_controls"], 0)
        # Every returned control must belong to at least one of the selected IGs
        for ctrl in res["controls"]:
            self.assertTrue(set(ctrl["implementation_groups"]) & igs)


class TestDeprecatedControlClassification(unittest.TestCase):
    """Verify 'deprecated' ('will not be done') controls are excluded from planned mitigations."""

    def test_applied_control_status_helpers(self):
        c_active = AppliedControl({"id": "c1", "name": "Ctrl A", "status": "active"})
        c_todo = AppliedControl({"id": "c2", "name": "Ctrl B", "status": "to_do"})
        c_inprog = AppliedControl({"id": "c3", "name": "Ctrl C", "status": "in_progress"})
        c_hold = AppliedControl({"id": "c4", "name": "Ctrl D", "status": "on_hold"})
        c_dep = AppliedControl({"id": "c5", "name": "Ctrl E", "status": "deprecated"})

        self.assertTrue(c_active.is_active())
        self.assertFalse(c_active.is_planned())
        self.assertFalse(c_active.is_declined())

        for c in (c_todo, c_inprog, c_hold):
            self.assertTrue(c.is_planned())
            self.assertFalse(c.is_active())
            self.assertFalse(c.is_declined())

        self.assertTrue(c_dep.is_declined())
        self.assertFalse(c_dep.is_active())
        self.assertFalse(c_dep.is_planned())

    @patch("classes.controls.applied.utils.get_all_results")
    def test_get_control_ids_by_status_excludes_deprecated_from_planned(self, mock_get_all):
        mock_get_all.return_value = [
            {"id": "c-active", "name": "Active Ctrl", "status": "active", "requirement_assessments": ["ra-1"]},
            {"id": "c-todo", "name": "ToDo Ctrl", "status": "to_do", "requirement_assessments": ["ra-1"]},
            {"id": "c-dep", "name": "Declined Ctrl", "status": "deprecated", "requirement_assessments": ["ra-1"]},
        ]
        ac_dict = AppliedControlDict()
        grouped = ac_dict.get_control_ids_by_status_for_requirement_assessments(["ra-1"])

        self.assertEqual(grouped["existing"], ["c-active"])
        self.assertEqual(grouped["planned"], ["c-todo"])
        self.assertEqual(grouped["deprecated"], ["c-dep"])
        self.assertNotIn("c-dep", grouped["planned"])
        self.assertNotIn("c-dep", grouped["existing"])


class TestDesignPhaseProvisionAndEvaluate(unittest.TestCase):
    """Verify provisioning design-phase 'to_do' controls and raising risks for 'deprecated' ones."""

    def _build_mock_ra(self, ra_id, ca_id, urn, ref_id, answers=None, applied_control_ids=None):
        ra = MagicMock()
        ra.get_id.return_value = ra_id
        ra.get_compliance_assessment_id.return_value = ca_id
        ra.get_urn.return_value = urn
        ra.get_requirement_ref_id.return_value = ref_id
        ra.get_answers.return_value = answers or {}
        ra.has_selected_answer.return_value = bool(answers)
        ra.get_applied_control_ids.return_value = list(applied_control_ids or [])
        ra.get_requirement_json.return_value = {"requirement": {"urn": urn}}
        return ra

    @patch("classes.examples_manager.utils.get_return")
    def test_provision_design_phase_controls_creates_todo_and_preserves_existing(self, mock_get_return):
        created_payloads = []

        def fake_post(endpoint, method="GET", payload=None, **kwargs):
            if endpoint == "/api/applied-controls/" and method == "POST":
                created_payloads.append(payload)
                return {"id": f"new-ac-{len(created_payloads)}", **payload}
            return {}

        mock_get_return.side_effect = fake_post

        manager = ExamplesManager(folder_name="Design Apps")

        # Existing control already marked 'deprecated' must NOT be overwritten
        existing_dep = AppliedControl({
            "id": "ac-existing-1",
            "name": "Encrypt data in transit on App-Design-Test",
            "status": "deprecated",
            "reference_control": "rc-transit",
            "assets": ["asset-1"],
        })

        perimeter_dict = MagicMock()
        perimeter_dict.get_id_from_name.return_value = "perim-1"
        perimeter_dict.get_folder_uuid_from_perimeter_id.return_value = "folder-1"
        perimeter_dict.get_owner_id_from_perimeter_id.return_value = "user-1"

        asset_dict = MagicMock()
        asset_dict.get_asset_id_from_perimeter_id.return_value = "asset-1"

        ra_desc = self._build_mock_ra(
            "ra-desc", "ca-1",
            "urn:intuitem:risk:req_node:appsec:application_description",
            "application_description",
            answers={"urn:intuitem:risk:req_node:appsec:application_description:q3": "urn:intuitem:risk:req_node:appsec:application_description:q3:c1"},
        )
        ra_transit = self._build_mock_ra(
            "ra-transit", "ca-1",
            "urn:intuitem:risk:req_node:appsec:data_in_transit",
            "data_in_transit",
        )
        ra_rest = self._build_mock_ra(
            "ra-rest", "ca-1",
            "urn:intuitem:risk:req_node:appsec:data_at_rest",
            "data_at_rest",
        )

        ca_obj = MagicMock()
        ca_obj.get_id.return_value = "ca-1"
        ca_obj.get_perimeter_id.return_value = "perim-1"
        ca_obj.get_framework_id.return_value = "fw-appsec"
        ca_obj.json_object = {"selected_implementation_groups": ["info", "infra"]}

        compliance_dict = MagicMock()
        compliance_dict.get_compliance_assessments.return_value = {"ca-1": ca_obj}
        compliance_dict.requirement_assessments.get_requirement_assessments.return_value = {
            "ra-desc": ra_desc,
            "ra-transit": ra_transit,
            "ra-rest": ra_rest,
        }

        applied_control_dict = MagicMock()
        applied_control_dict.get_controls.return_value = {"ac-existing-1": existing_dep}

        def fake_get_rc(ident):
            if "encrypt_data_in_transit" in str(ident):
                rc = MagicMock()
                rc.get_id.return_value = "rc-transit"
                rc.get_name.return_value = "Encrypt data in transit"
                return rc
            if "encrypt_data_at_rest" in str(ident):
                rc = MagicMock()
                rc.get_id.return_value = "rc-rest"
                rc.get_name.return_value = "Encrypt data at rest"
                return rc
            return None

        reference_control_dict = MagicMock()
        reference_control_dict.get_control_from_id.side_effect = fake_get_rc

        fw_obj = MagicMock()
        fw_obj.json_object = {"ref_id": "appsec"}
        fw_obj.get_name.return_value = "AppSec"
        framework_dict = MagicMock()
        framework_dict.get_framework_by_identifier.return_value = fw_obj

        user_dict = MagicMock()

        with patch.object(manager, "_init_data", return_value={
            "perimeter_dict": perimeter_dict,
            "asset_dict": asset_dict,
            "compliance_dict": compliance_dict,
            "applied_control_dict": applied_control_dict,
            "reference_control_dict": reference_control_dict,
            "framework_dict": framework_dict,
            "user_dict": user_dict,
        }):
            res = manager.provision_design_phase_controls(
                app_name="App-Design-Test",
                framework_ref_or_name="appsec",
                implementation_groups=["infra"],
                eta="2027-03-01",
            )

        self.assertEqual(res["existing_count"], 1)
        self.assertEqual(res["created_count"], 1)
        self.assertEqual(res["status_counts"].get("deprecated"), 1)
        self.assertEqual(res["status_counts"].get("to_do"), 1)
        self.assertEqual(len(created_payloads), 1)
        self.assertEqual(created_payloads[0]["status"], "to_do")
        self.assertEqual(created_payloads[0]["eta"], "2027-03-01")
        self.assertEqual(created_payloads[0]["reference_control"], "rc-rest")
        self.assertEqual(created_payloads[0]["requirement_assessments"], ["ra-rest"])

    def test_evaluate_design_phase_controls_raises_risk_only_for_deprecated(self):
        manager = ExamplesManager(folder_name="Design Apps")

        # 1. Declined ('deprecated') control -> must raise Risk Scenario with likelihood=4, planned=[]
        ctrl_declined = AppliedControl({
            "id": "ac-dep-1",
            "name": "Encrypt data in transit on App-Design-Test",
            "status": "deprecated",
            "reference_control": "rc-transit",
            "assets": ["asset-1"],
        })
        # 2. Accepted ('to_do') control -> must NOT raise Risk Scenario (and prune stale ones)
        ctrl_accepted = AppliedControl({
            "id": "ac-acc-1",
            "name": "Encrypt data at rest on App-Design-Test",
            "status": "to_do",
            "reference_control": "rc-rest",
            "assets": ["asset-1"],
        })

        ra_class = self._build_mock_ra(
            "ra-class", "ca-1",
            "urn:intuitem:risk:req_node:appsec:data_classification",
            "data_classification",
            answers={"urn:intuitem:risk:req_node:appsec:data_classification:q1": "urn:intuitem:risk:req_node:appsec:data_classification:q1:c3"},
        )
        ra_transit = self._build_mock_ra(
            "ra-transit", "ca-1",
            "urn:intuitem:risk:req_node:appsec:data_in_transit",
            "data_in_transit",
            answers={},
            applied_control_ids=["ac-dep-1"],
        )
        ra_rest = self._build_mock_ra(
            "ra-rest", "ca-1",
            "urn:intuitem:risk:req_node:appsec:data_at_rest",
            "data_at_rest",
            answers={},
            applied_control_ids=["ac-acc-1"],
        )

        perimeter_dict = MagicMock()
        perimeter_dict.get_id_from_name.return_value = "perim-1"
        perimeter_dict.get_folder_uuid_from_perimeter_id.return_value = "folder-1"
        perimeter_dict.get_owner_id_from_perimeter_id.return_value = "user-1"

        asset_dict = MagicMock()
        asset_dict.get_asset_id_from_perimeter_id.return_value = "asset-1"

        ca_obj = MagicMock()
        ca_obj.get_id.return_value = "ca-1"
        ca_obj.get_perimeter_id.return_value = "perim-1"
        ca_obj.get_framework_id.return_value = "fw-appsec"

        compliance_dict = MagicMock()
        compliance_dict.get_compliance_assessments.return_value = {"ca-1": ca_obj}
        compliance_dict.requirement_assessments.get_requirement_assessments.return_value = {
            "ra-class": ra_class,
            "ra-transit": ra_transit,
            "ra-rest": ra_rest,
        }

        applied_control_dict = MagicMock()
        applied_control_dict.get_controls.return_value = {
            "ac-dep-1": ctrl_declined,
            "ac-acc-1": ctrl_accepted,
        }

        reference_control_dict = MagicMock()
        reference_control_dict.get_control_from_id.return_value = None

        fw_obj = MagicMock()
        fw_obj.json_object = {"ref_id": "appsec"}
        fw_obj.get_name.return_value = "AppSec"
        framework_dict = MagicMock()
        framework_dict.get_framework_by_identifier.return_value = fw_obj

        r_assess = MagicMock()
        r_assess.get_perimeter_id.return_value = "perim-1"
        r_assess.get_id.return_value = "risk-assess-1"
        risk_assessment_dict = MagicMock()
        risk_assessment_dict.get_risk_assessments.return_value = {"risk-assess-1": r_assess}

        risk_scenario_dict = MagicMock()
        risk_scenario_dict.delete_risk_scenario.return_value = True

        risk_matrix_dict = MagicMock()
        vuln_dict = MagicMock()
        vuln_dict.get_vulnerability_id_for_asset.return_value = None
        vuln_dict.get_id_by_urn.return_value = None
        vuln_dict.get_id_by_ref_id.return_value = None
        threat_dict = MagicMock()
        threat_dict.get_id_by_urn.return_value = None
        threat_dict.get_id_by_ref_id.return_value = None

        with patch.object(manager, "_init_data", return_value={
            "perimeter_dict": perimeter_dict,
            "asset_dict": asset_dict,
            "compliance_dict": compliance_dict,
            "applied_control_dict": applied_control_dict,
            "reference_control_dict": reference_control_dict,
            "framework_dict": framework_dict,
            "risk_assessment_dict": risk_assessment_dict,
            "risk_scenario_dict": risk_scenario_dict,
            "risk_matrix_dict": risk_matrix_dict,
            "vulnerability_dict": vuln_dict,
            "threat_dict": threat_dict,
        }):
            res = manager.evaluate_design_phase_controls(
                app_name="App-Design-Test",
                framework_ref_or_name="appsec",
            )

        self.assertEqual(res["impact_level"], 3)  # Confidential (c3) -> impact 3
        self.assertEqual(res["accepted_count"], 1)
        self.assertEqual(res["declined_count"], 1)
        self.assertEqual(res["risk_scenarios_created"], ["Exposure of unencrypted data in transit"])
        self.assertEqual(res["risk_scenarios_removed"], ["Exposure of unencrypted data at rest"])

        # Verify create_risk_scenario was called with likelihood=4, impact=3, existing=[], planned=[]
        risk_scenario_dict.create_risk_scenario.assert_called_once()
        call_args = risk_scenario_dict.create_risk_scenario.call_args[0]
        self.assertEqual(call_args[0], "Exposure of unencrypted data in transit")
        self.assertEqual(call_args[2], "risk-assess-1")
        self.assertEqual(call_args[3], 4)  # scaled_likelihood
        self.assertEqual(call_args[4], 3)  # scaled_impact
        self.assertEqual(call_args[7], [])  # existing_controls
        self.assertEqual(call_args[8], [])  # planned_controls

    def test_evaluate_creates_risk_assessment_from_dict_risk_matrices_when_missing(self):
        from classes.examples_manager import ExamplesManager

        manager = ExamplesManager.__new__(ExamplesManager)

        perimeter_dict = MagicMock()
        perimeter_dict.get_id_from_name.return_value = "perim-new"
        perimeter_dict.get_folder_uuid_from_perimeter_id.return_value = "folder-1"
        perimeter_dict.get_owner_id_from_perimeter_id.return_value = "owner-1"

        asset_dict = MagicMock()
        asset_dict.get_asset_id_from_perimeter_id.return_value = "asset-new"

        ca_obj = MagicMock()
        ca_obj.get_id.return_value = "ca-new"
        ca_obj.get_perimeter_id.return_value = "perim-new"
        ca_obj.get_framework_id.return_value = "fw-uuid-1"

        ra_tls = MagicMock()
        ra_tls.get_compliance_assessment_id.return_value = "ca-new"
        ra_tls.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:data_in_transit"
        ra_tls.get_requirement_json.return_value = {
            "requirement": {"urn": "urn:intuitem:risk:req_node:appsec:data_in_transit"}
        }
        ra_tls.get_requirement_ref_id.return_value = "data_in_transit"
        ra_tls.get_applied_control_ids.return_value = ["ac-1"]
        ra_tls.has_selected_answer.return_value = False
        ra_tls.get_answers.return_value = {}

        compliance_dict = MagicMock()
        compliance_dict.get_compliance_assessments.return_value = {"ca-new": ca_obj}
        compliance_dict.requirement_assessments.get_requirement_assessments.return_value = {
            "ra-tls": ra_tls,
        }

        ctrl_declined = MagicMock()
        ctrl_declined.get_name.return_value = "Enforce TLS on SecureTransport"
        ctrl_declined.get_status.return_value = "deprecated"
        ctrl_declined.get_json.return_value = {"assets": [{"id": "asset-new"}]}

        applied_control_dict = MagicMock()
        applied_control_dict.get_controls.return_value = {"ac-1": ctrl_declined}

        framework_dict = MagicMock()
        framework_dict.get_library_id_from_framework_id.return_value = None

        risk_assessment_dict = MagicMock()
        risk_assessment_dict.get_risk_assessments.return_value = {}
        risk_assessment_dict.create_risk_assessments.return_value = {"id": "risk-assess-created"}

        rm_obj = MagicMock()
        rm_obj.get_id.return_value = "matrix-uuid-4x4"
        risk_matrix_dict = MagicMock()
        risk_matrix_dict.get_risk_matrix_id_by_library_id.return_value = None
        risk_matrix_dict.get_risk_matrices.return_value = {"matrix-uuid-4x4": rm_obj}

        risk_scenario_dict = MagicMock()
        vuln_dict = MagicMock()
        vuln_dict.get_vulnerability_id_for_asset.return_value = None
        vuln_dict.get_id_by_urn.return_value = None
        vuln_dict.get_id_by_ref_id.return_value = None
        threat_dict = MagicMock()
        threat_dict.get_id_by_urn.return_value = None
        threat_dict.get_id_by_ref_id.return_value = None

        with patch.object(manager, "_init_data", return_value={
            "perimeter_dict": perimeter_dict,
            "asset_dict": asset_dict,
            "compliance_dict": compliance_dict,
            "applied_control_dict": applied_control_dict,
            "reference_control_dict": MagicMock(),
            "framework_dict": framework_dict,
            "risk_assessment_dict": risk_assessment_dict,
            "risk_scenario_dict": risk_scenario_dict,
            "risk_matrix_dict": risk_matrix_dict,
            "vulnerability_dict": vuln_dict,
            "threat_dict": threat_dict,
        }):
            res = manager.evaluate_design_phase_controls(
                app_name="SecureTransport",
                framework_ref_or_name="appsec",
            )

        risk_assessment_dict.create_risk_assessments.assert_called_once_with(
            "Risk Assessment for SecureTransport",
            "fw-uuid-1",
            "perim-new",
            "matrix-uuid-4x4",
        )
        self.assertEqual(res["declined_count"], 1)
        self.assertEqual(res["risk_scenarios_created"], ["Exposure of unencrypted data in transit"])


class TestPipelineDesignPhaseOrchestration(unittest.TestCase):
    """Verify pipeline-level design-phase control provisioning and deprecated-control risk creation."""

    def test_provision_design_phase_controls_for_pre_production_only_targets_new_apps(self):
        from classes.audits.compliance import ComplianceAssessmentDict

        ca_dict = ComplianceAssessmentDict.__new__(ComplianceAssessmentDict)

        ca_new = MagicMock()
        ca_new.get_id.return_value = "ca-new"
        ca_new.get_perimeter_id.return_value = "p-new"

        ca_prod = MagicMock()
        ca_prod.get_id.return_value = "ca-prod"
        ca_prod.get_perimeter_id.return_value = "p-prod"

        ca_dict.compliance_assessments = {"ca-new": ca_new, "ca-prod": ca_prod}

        ra_new = MagicMock()
        ra_new.get_compliance_assessment_id.return_value = "ca-new"
        ra_new.get_requirement_ref_id.return_value = "application_description"
        ra_new.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:application_description:q3": "urn:intuitem:risk:req_node:appsec:application_description:q3:c1"
        }

        ra_prod = MagicMock()
        ra_prod.get_compliance_assessment_id.return_value = "ca-prod"
        ra_prod.get_requirement_ref_id.return_value = "application_description"
        ra_prod.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:application_description:q3": "urn:intuitem:risk:req_node:appsec:application_description:q3:c2"
        }

        ra_dict = MagicMock()
        ra_dict.get_requirement_assessments.return_value = {"ra-1": ra_new, "ra-2": ra_prod}

        perimeter_dict = MagicMock()
        perimeter_dict.get_name_from_id.side_effect = lambda pid: {"p-new": "App-New-Design", "p-prod": "App-Prod"}.get(pid)

        mock_mgr = MagicMock()
        mock_mgr.provision_design_phase_controls.return_value = {"app_name": "App-New-Design", "created_count": 5, "existing_count": 0}

        results = ca_dict.provision_design_phase_controls_for_pre_production(
            perimeter_dict,
            requirement_assessment_dict=ra_dict,
            examples_manager=mock_mgr,
        )

        self.assertEqual(len(results), 1)
        mock_mgr.provision_design_phase_controls.assert_called_once_with(app_name="App-New-Design")

    def test_compliance_create_risk_assessments_raises_risk_for_deprecated_unanswered_requirement(self):
        from classes.audits.compliance import ComplianceAssessmentDict

        ca_dict = ComplianceAssessmentDict.__new__(ComplianceAssessmentDict)

        ca = MagicMock()
        ca.get_id.return_value = "ca-1"
        ca.get_name.return_value = "Audit App-Design"
        ca.get_perimeter_id.return_value = "perim-1"
        ca.get_framework_id.return_value = "fw-1"
        ca.get_asset_id_list.return_value = ["asset-1"]
        ca_dict.compliance_assessments = {"ca-1": ca}
        ca_dict.reload = MagicMock()

        ra_lh = MagicMock()
        ra_lh.get_id.return_value = "ra-lh"
        ra_lh.get_compliance_assessment_id.return_value = "ca-1"
        ra_lh.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:data_in_transit"
        ra_lh.get_requirement_ref_id.return_value = "data_in_transit"
        ra_lh.has_selected_answer.return_value = False
        ra_lh.is_unassessed_result.return_value = True

        ra_imp = MagicMock()
        ra_imp.get_id.return_value = "ra-imp"
        ra_imp.get_compliance_assessment_id.return_value = "ca-1"
        ra_imp.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:data_classification"
        ra_imp.get_requirement_ref_id.return_value = "data_classification"
        ra_imp.has_selected_answer.return_value = True
        ra_imp.is_unassessed_result.return_value = False
        ra_imp.get_requirement_json.return_value = {"answers": {"q1": "c3"}}

        ra_dict = MagicMock()
        ra_dict.get_requirement_assessments.return_value = {"ra-lh": ra_lh, "ra-imp": ra_imp}
        ra_dict.get_score_from_compliance_assessment_id_and_urn.return_value = 3

        risk_assessment_dict = MagicMock()
        risk_assessment_dict.create_risk_assessment.return_value = {"id": "risk-a-1"}

        risk_scenario_dict = MagicMock()

        applied_control_dict = MagicMock()
        applied_control_dict.get_control_ids_by_status_for_requirement_assessments.return_value = {
            "existing": [],
            "planned": [],
            "deprecated": ["ac-dep-1"],
        }

        asset_dict = MagicMock()
        asset_dict.get_owner_ids_for_assets.return_value = ["user-1"]
        asset_dict.get_assets.return_value = []

        framework_file = MagicMock()
        framework_file.get_risk_scenarios.return_value = [
            {
                "name": "Exposure of unencrypted data in transit",
                "description": "Unencrypted traffic",
                "likelihood": "urn:intuitem:risk:req_node:appsec:data_in_transit",
                "impact": "urn:intuitem:risk:req_node:appsec:data_classification",
            }
        ]
        framework_file.get_impact_mapping.return_value = {"c3": 3}
        framework_file.get_quantity_multiplier_mapping.return_value = {}

        risk_matrix_dict = MagicMock()
        risk_matrix_dict.get_id_from_name.return_value = "matrix-1"

        framework_dict = MagicMock()
        framework_dict.get_name_from_id.return_value = "AppSec"

        ca_dict.create_risk_assessments(
            risk_assessment_dict,
            risk_scenario_dict,
            applied_control_dict,
            asset_dict,
            framework_file,
            ra_dict,
            risk_matrix_dict,
            framework_dict,
        )

        risk_scenario_dict.create_risk_scenario.assert_called_once()
        args = risk_scenario_dict.create_risk_scenario.call_args[0]
        self.assertEqual(args[0], "Exposure of unencrypted data in transit")
        self.assertEqual(args[3], 4)   # scaled_likelihood = 4 (score=0)
        self.assertEqual(args[4], 4)   # scaled_impact = 4 (base 1 + c3=3)
        self.assertEqual(args[7], [])  # existing_controls
        self.assertEqual(args[8], [])  # planned_controls (deprecated excluded!)


class TestWebUiDesignPhaseEndpoints(unittest.TestCase):
    """Verify Web UI REST API endpoints /api/design-controls and /api/evaluate-design."""

    def test_api_design_controls_and_evaluate_design_routes(self):
        import json
        from web import create_app

        mock_mgr = MagicMock()
        mock_mgr.provision_design_phase_controls.return_value = {
            "app_name": "App-Design-Web",
            "framework": "appsec",
            "implementation_groups": ["info", "baseline", "infra"],
            "total_applicable": 4,
            "created_count": 4,
            "existing_count": 0,
            "status_counts": {"to_do": 4},
        }
        mock_mgr.evaluate_design_phase_controls.return_value = {
            "app_name": "App-Design-Web",
            "framework": "appsec",
            "impact_level": 3,
            "accepted_count": 3,
            "declined_count": 1,
            "risk_scenarios_created": ["Exposure of unencrypted data in transit"],
            "risk_scenarios_removed": [],
        }

        app = create_app(manager=mock_mgr)
        client = app.test_client()

        # 1. Missing app_name returns 400
        resp_bad1 = client.post("/api/design-controls", data=json.dumps({}), content_type="application/json")
        self.assertEqual(resp_bad1.status_code, 400)

        resp_bad2 = client.post("/api/evaluate-design", data=json.dumps({}), content_type="application/json")
        self.assertEqual(resp_bad2.status_code, 400)

        # 2. Valid POST /api/design-controls starts task and invokes manager
        with patch("web.app.TASK_MANAGER.create_task", side_effect=lambda title, fn: (fn(), "task-dc-1")[1]):
            resp_dc = client.post(
                "/api/design-controls",
                data=json.dumps({
                    "app_name": "App-Design-Web",
                    "framework": "appsec",
                    "implementation_groups": "baseline,infra",
                    "eta": "2027-06-01",
                }),
                content_type="application/json",
            )
            self.assertEqual(resp_dc.status_code, 200)
            self.assertEqual(resp_dc.get_json()["task_id"], "task-dc-1")
            mock_mgr.provision_design_phase_controls.assert_called_once_with(
                app_name="App-Design-Web",
                framework_ref_or_name="appsec",
                implementation_groups=["baseline", "infra"],
                eta="2027-06-01",
                owner_email=None,
            )

        # 3. Valid POST /api/evaluate-design starts task and invokes manager
        with patch("web.app.TASK_MANAGER.create_task", side_effect=lambda title, fn: (fn(), "task-ed-1")[1]):
            resp_ed = client.post(
                "/api/evaluate-design",
                data=json.dumps({"app_name": "App-Design-Web", "framework": "appsec"}),
                content_type="application/json",
            )
            self.assertEqual(resp_ed.status_code, 200)
            self.assertEqual(resp_ed.get_json()["task_id"], "task-ed-1")
            mock_mgr.evaluate_design_phase_controls.assert_called_once_with(
                app_name="App-Design-Web",
                framework_ref_or_name="appsec",
            )

        # 4. POST /api/go-live-readiness & /api/promote-to-production validation and dispatch
        mock_mgr.check_go_live_readiness.return_value = {
            "app_name": "App-Design-Web",
            "lifecycle_stage": "To be built (new_app)",
            "ready": True,
            "completion_pct": 100.0,
            "active_count": 3,
            "open_count": 0,
            "overdue_count": 0,
            "declined_count": 0,
            "blockers": [],
            "warnings": [],
        }
        mock_mgr.promote_to_production.return_value = {
            "app_name": "App-Design-Web",
            "promoted": True,
            "blocked": False,
            "forced": False,
            "dry_run": False,
            "selected_implementation_groups": ["info", "existing_app"],
            "preserved_controls_count": 3,
            "actions": ["Flip application_description:q3"],
            "message": "Successfully promoted 'App-Design-Web' to production ('Existing app').",
        }

        resp_bad3 = client.post("/api/go-live-readiness", data=json.dumps({}), content_type="application/json")
        self.assertEqual(resp_bad3.status_code, 400)

        resp_bad4 = client.post("/api/promote-to-production", data=json.dumps({}), content_type="application/json")
        self.assertEqual(resp_bad4.status_code, 400)

        with patch("web.app.TASK_MANAGER.create_task", side_effect=lambda title, fn: (fn(), "task-gl-1")[1]):
            resp_gl = client.post(
                "/api/go-live-readiness",
                data=json.dumps({"app_name": "App-Design-Web", "framework": "appsec"}),
                content_type="application/json",
            )
            self.assertEqual(resp_gl.status_code, 200)
            self.assertEqual(resp_gl.get_json()["task_id"], "task-gl-1")
            mock_mgr.check_go_live_readiness.assert_called_once_with(
                app_name="App-Design-Web",
                framework_ref_or_name="appsec",
                as_of_date=None,
            )

        # 5. Synchronous GET /api/go-live-readiness/<app_name> for live SbD UI panel
        resp_gl_get = client.get("/api/go-live-readiness/App-Design-Web")
        self.assertEqual(resp_gl_get.status_code, 200)
        self.assertTrue(resp_gl_get.get_json()["ready"])

        # 6. Redesigned UI renders dedicated SbD and Production Audits tabs (no standalone Audit Intake tab)
        resp_home = client.get("/")
        self.assertEqual(resp_home.status_code, 200)
        html = resp_home.get_data(as_text=True)
        self.assertIn("Security by Design (New Apps)", html)
        self.assertIn("Production Audits (Existing Apps)", html)
        self.assertIn('id="tab-sbd"', html)
        self.assertIn('id="sbd-readiness-panel"', html)
        self.assertNotIn('id="tab-btn-audit-demo"', html)
        self.assertNotIn('id="tab-audit-demo"', html)
        self.assertIn('id="audit-intake-modal"', html)
        self.assertIn("openIntakeModal('sbd')", html)
        self.assertIn("openIntakeModal('production')", html)

        with patch("web.app.TASK_MANAGER.create_task", side_effect=lambda title, fn: (fn(), "task-pp-1")[1]):
            resp_pp = client.post(
                "/api/promote-to-production",
                data=json.dumps({
                    "app_name": "App-Design-Web",
                    "framework": "appsec",
                    "force": False,
                    "dry_run": True,
                    "activate_tracks": True,
                }),
                content_type="application/json",
            )
            self.assertEqual(resp_pp.status_code, 200)
            self.assertEqual(resp_pp.get_json()["task_id"], "task-pp-1")
            mock_mgr.promote_to_production.assert_called_once_with(
                app_name="App-Design-Web",
                framework_ref_or_name="appsec",
                force=False,
                dry_run=True,
                activate_tracks=True,
                as_of_date=None,
            )


class TestGoLiveGateAndPromoteToProduction(unittest.TestCase):
    """Verify Go-Live readiness gate checks and Promote to Production transition."""

    def _build_mock_manager(
        self,
        *,
        app_name: str = "App-New-Launch",
        lifecycle_choice: str = "urn:intuitem:risk:req_node:appsec:application_description:q3:c1",
        design_hosting_answers: dict | None = None,
        controls: dict | None = None,
        risk_scenarios: dict | None = None,
        selected_igs: list[str] | None = None,
    ):
        from classes.examples_manager import ExamplesManager
        from classes.audits.compliance import ComplianceAssessmentDict

        manager = ExamplesManager.__new__(ExamplesManager)

        # Perimeter & Asset mocks
        perimeter_dict = MagicMock()
        perimeter_dict.get_id_from_name.return_value = "perim-1"

        asset_dict = MagicMock()
        asset_dict.get_asset_id_from_perimeter_id.return_value = "asset-1"

        # Requirement Assessments
        ra_desc = MagicMock()
        ra_desc.get_compliance_assessment_id.return_value = "ca-1"
        ra_desc.get_requirement_ref_id.return_value = "application_description"
        ra_desc.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:application_description"
        ra_desc.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:application_description:q3": lifecycle_choice,
            "urn:intuitem:risk:req_node:appsec:application_description:q1": "urn:intuitem:risk:req_node:appsec:application_description:q1:c1",
        }
        ra_desc.get_requirement_json.return_value = {
            "requirement": {"urn": "urn:intuitem:risk:req_node:appsec:application_description"},
            "observation": "Initial design",
        }

        dh_ans = design_hosting_answers if design_hosting_answers is not None else {
            "urn:intuitem:risk:req_node:appsec:design_hosting:q1": "urn:intuitem:risk:req_node:appsec:design_hosting:q1:c1",
            "urn:intuitem:risk:req_node:appsec:design_hosting:q2": "urn:intuitem:risk:req_node:appsec:design_hosting:q2:c2",
        }
        ra_dh = MagicMock()
        ra_dh.get_compliance_assessment_id.return_value = "ca-1"
        ra_dh.get_requirement_ref_id.return_value = "design_hosting"
        ra_dh.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:design_hosting"
        ra_dh.get_answers.return_value = dh_ans
        ra_dh.get_requirement_json.return_value = {
            "requirement": {"urn": "urn:intuitem:risk:req_node:appsec:design_hosting"}
        }

        ra_hosting = MagicMock()
        ra_hosting.get_compliance_assessment_id.return_value = "ca-1"
        ra_hosting.get_requirement_ref_id.return_value = "hosting"
        ra_hosting.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:hosting"
        ra_hosting.get_answers.return_value = {}
        ra_hosting.get_requirement_json.return_value = {
            "requirement": {"urn": "urn:intuitem:risk:req_node:appsec:hosting"}
        }

        ca_obj = MagicMock()
        ca_obj.get_id.return_value = "ca-1"
        ca_obj.get_perimeter_id.return_value = "perim-1"
        ca_obj.get_selected_implementation_groups.return_value = (
            list(selected_igs) if selected_igs is not None else ["info", "new_app"]
        )

        compliance_dict = MagicMock()
        compliance_dict.get_compliance_assessments.return_value = {"ca-1": ca_obj}
        compliance_dict.requirement_assessments.get_requirement_assessments.return_value = {
            "ra-desc": ra_desc,
            "ra-dh": ra_dh,
            "ra-hosting": ra_hosting,
        }
        compliance_dict._is_pre_production_lifecycle = ComplianceAssessmentDict._is_pre_production_lifecycle

        # Applied Controls
        ctrl_map = {}
        for cid, spec in (controls or {}).items():
            c = MagicMock()
            c.get_name.return_value = spec.get("name", f"Control {cid} on {app_name}")
            c.get_status.return_value = spec.get("status", "active")
            c.get_json.return_value = {
                "id": cid,
                "name": spec.get("name", f"Control {cid} on {app_name}"),
                "status": spec.get("status", "active"),
                "eta": spec.get("eta"),
                "observation": spec.get("observation", ""),
                "assets": [{"id": "asset-1"}],
            }
            ctrl_map[cid] = c
        applied_control_dict = MagicMock()
        applied_control_dict.get_controls.return_value = ctrl_map

        # Risk Assessments & Scenarios
        risk_assess = MagicMock()
        risk_assess.get_id.return_value = "risk-a-1"
        risk_assess.get_perimeter_id.return_value = "perim-1"
        risk_assessment_dict = MagicMock()
        risk_assessment_dict.get_risk_assessments.return_value = {"risk-a-1": risk_assess}

        sc_map = {}
        for sid, sspec in (risk_scenarios or {}).items():
            s = MagicMock()
            s.get_json.return_value = {
                "id": sid,
                "name": sspec.get("name", f"Scenario {sid}"),
                "risk_assessment": {"id": "risk-a-1"},
                "treatment": sspec.get("treatment", "open"),
                "current_level": sspec.get("current_level", 3),
            }
            sc_map[sid] = s
        risk_scenario_dict = MagicMock()
        risk_scenario_dict.get_risk_scenarios.return_value = sc_map

        manager._init_data = MagicMock(
            return_value={
                "perimeter_dict": perimeter_dict,
                "asset_dict": asset_dict,
                "compliance_dict": compliance_dict,
                "applied_control_dict": applied_control_dict,
                "risk_assessment_dict": risk_assessment_dict,
                "risk_scenario_dict": risk_scenario_dict,
            }
        )
        return manager, ca_obj, ra_desc, ra_hosting

    def test_readiness_passes_when_all_controls_active_and_declined_risks_accepted(self):
        manager, _, _, _ = self._build_mock_manager(
            controls={
                "c1": {"status": "active", "eta": "2026-12-01"},
                "c2": {"status": "active", "eta": "2026-12-05"},
                "c3": {"status": "deprecated", "observation": "Compensating mTLS at mesh layer; accepted by CISO."},
            },
            risk_scenarios={
                "s1": {"name": "Declined TLS Risk", "treatment": "accept"},
            },
        )

        res = manager.check_go_live_readiness("App-New-Launch", as_of_date="2026-12-11")
        self.assertTrue(res["ready"])
        self.assertEqual(res["blockers"], [])
        self.assertEqual(res["declined_without_justification"], [])
        self.assertEqual(res["active_count"], 2)
        self.assertEqual(res["open_count"], 0)
        self.assertEqual(res["declined_count"], 1)
        self.assertEqual(res["completion_pct"], 100.0)
        self.assertEqual(
            res["carryover"]["inferred_tracks"],
            ["baseline", "custom_app", "infra", "internet_facing"],
        )

    def test_readiness_blocks_when_deprecated_control_missing_justification(self):
        manager, _, _, _ = self._build_mock_manager(
            controls={
                "c1": {"status": "active"},
                "c2": {"status": "deprecated", "observation": ""},
            },
            risk_scenarios={
                "s1": {"name": "Declined Risk", "treatment": "accept"},
            },
        )

        res = manager.check_go_live_readiness("App-New-Launch", as_of_date="2026-12-11")
        self.assertFalse(res["ready"])
        self.assertEqual(len(res["declined_without_justification"]), 1)
        self.assertTrue(any("missing a written justification" in b for b in res["blockers"]))

    def test_readiness_blocks_on_open_controls_overdue_eta_and_unaccepted_risks(self):
        manager, _, _, _ = self._build_mock_manager(
            controls={
                "c1": {"status": "active"},
                "c2": {"status": "to_do", "eta": "2026-11-30"},
                "c3": {"status": "in_progress", "eta": "2027-02-01"},
                "c4": {"status": "deprecated"},
            },
            risk_scenarios={
                "s1": {"name": "Unaccepted Risk", "treatment": "open"},
            },
        )

        res = manager.check_go_live_readiness("App-New-Launch", as_of_date="2026-12-11")
        self.assertFalse(res["ready"])
        self.assertEqual(res["open_count"], 2)
        self.assertEqual(res["overdue_count"], 1)
        self.assertEqual(len(res["unaccepted_risk_scenarios"]), 1)
        self.assertEqual(len(res["declined_without_justification"]), 1)
        self.assertEqual(len(res["blockers"]), 4)
        self.assertAlmostEqual(res["completion_pct"], 33.3, places=1)

    def test_readiness_blocks_when_deprecated_controls_not_evaluated_yet(self):
        manager, _, _, _ = self._build_mock_manager(
            controls={
                "c1": {"status": "active"},
                "c2": {"status": "deprecated"},
            },
            risk_scenarios={},
        )

        res = manager.check_go_live_readiness("App-New-Launch", as_of_date="2026-12-11")
        self.assertFalse(res["ready"])
        self.assertTrue(any("--evaluate-design" in b for b in res["blockers"]))

    def test_readiness_blocks_with_zero_completion_when_no_controls_provisioned(self):
        manager, ca_obj, ra_desc, ra_hosting = self._build_mock_manager(
            controls={},
            risk_scenarios={},
        )

        res = manager.check_go_live_readiness("App-New-Launch", as_of_date="2026-12-11")
        self.assertFalse(res["ready"])
        self.assertEqual(res["total_controls"], 0)
        self.assertEqual(res["completion_pct"], 0.0)
        self.assertTrue(any("No applied controls found" in b for b in res["blockers"]))
        self.assertEqual(res["warnings"], [])

        promo = manager.promote_to_production("App-New-Launch", force=False, as_of_date="2026-12-11")
        self.assertFalse(promo["promoted"])
        self.assertTrue(promo["blocked"])
        ra_desc.update_answers.assert_not_called()
        ra_hosting.update_answers.assert_not_called()
        ca_obj.set_selected_implementation_groups.assert_not_called()

    def test_promote_blocked_without_force_makes_no_writes(self):
        manager, ca_obj, ra_desc, ra_hosting = self._build_mock_manager(
            controls={"c1": {"status": "to_do", "eta": "2027-01-15"}},
        )

        res = manager.promote_to_production("App-New-Launch", force=False, as_of_date="2026-12-11")
        self.assertFalse(res["promoted"])
        self.assertTrue(res["blocked"])
        ra_desc.update_answers.assert_not_called()
        ra_hosting.update_answers.assert_not_called()
        ca_obj.set_selected_implementation_groups.assert_not_called()

    def test_promote_dry_run_previews_without_mutating(self):
        manager, ca_obj, ra_desc, ra_hosting = self._build_mock_manager(
            controls={"c1": {"status": "active"}},
        )

        res = manager.promote_to_production(
            "App-New-Launch", dry_run=True, activate_tracks=True, as_of_date="2026-12-11"
        )
        self.assertFalse(res["promoted"])
        self.assertTrue(res["would_promote"])
        self.assertTrue(res["dry_run"])
        self.assertIn("existing_app", res["selected_implementation_groups"])
        self.assertNotIn("new_app", res["selected_implementation_groups"])
        self.assertIn("internet_facing", res["selected_implementation_groups"])
        ra_desc.update_answers.assert_not_called()
        ra_hosting.update_answers.assert_not_called()
        ca_obj.set_selected_implementation_groups.assert_not_called()

    def test_promote_live_flips_q3_carries_over_hosting_and_updates_igs(self):
        manager, ca_obj, ra_desc, ra_hosting = self._build_mock_manager(
            controls={"c1": {"status": "active"}, "c2": {"status": "active"}},
        )

        res = manager.promote_to_production(
            "App-New-Launch", activate_tracks=True, as_of_date="2026-12-11"
        )
        self.assertTrue(res["promoted"])
        self.assertFalse(res["blocked"])
        self.assertFalse(res["forced"])
        self.assertEqual(res["preserved_controls_count"], 2)

        # 1. application_description:q3 flipped to c2 (Existing app) with merge=True
        ra_desc.update_answers.assert_called_once()
        desc_args, desc_kwargs = ra_desc.update_answers.call_args
        self.assertEqual(
            desc_args[0],
            {
                "urn:intuitem:risk:req_node:appsec:application_description:q3": (
                    "urn:intuitem:risk:req_node:appsec:application_description:q3:c2"
                )
            },
        )
        self.assertTrue(desc_kwargs.get("merge"))
        self.assertIn("Promoted from 'To be built' to 'Existing app'", desc_kwargs.get("observation", ""))

        # 2. design_hosting q1/q2 carried over to hosting q1/q2
        ra_hosting.update_answers.assert_called_once_with(
            {
                "urn:intuitem:risk:req_node:appsec:hosting:q1": "urn:intuitem:risk:req_node:appsec:hosting:q1:c1",
                "urn:intuitem:risk:req_node:appsec:hosting:q2": "urn:intuitem:risk:req_node:appsec:hosting:q2:c2",
            },
            merge=True,
        )

        # 3. Implementation groups updated (new_app removed, existing_app + tracks added)
        ca_obj.set_selected_implementation_groups.assert_called_once_with(
            ["info", "existing_app", "baseline", "custom_app", "infra", "internet_facing"]
        )

    def test_promote_force_overrides_blockers(self):
        manager, ca_obj, ra_desc, ra_hosting = self._build_mock_manager(
            controls={"c1": {"status": "to_do", "eta": "2026-10-01"}},
        )

        res = manager.promote_to_production(
            "App-New-Launch", force=True, activate_tracks=False, as_of_date="2026-12-11"
        )
        self.assertTrue(res["promoted"])
        self.assertTrue(res["forced"])
        ca_obj.set_selected_implementation_groups.assert_called_once_with(["info", "existing_app"])
        ra_desc.update_answers.assert_called_once()
        _, desc_kwargs = ra_desc.update_answers.call_args
        self.assertIn("forced override", desc_kwargs.get("observation", ""))


class TestDesignPhaseHardeningEnhancements(unittest.TestCase):
    """Verify partial-decline risk raising, P1-P4 pre-prioritization, and pipeline auto-evaluation."""

    def test_partial_decline_raises_proportional_risk_and_preserves_remaining_mitigations(self):
        """When 1 of 2 controls for a requirement is deprecated, raise Likelihood 3 and keep the active/planned control."""
        from classes.examples_manager import ExamplesManager

        manager = ExamplesManager.__new__(ExamplesManager)

        perimeter_dict = MagicMock()
        perimeter_dict.get_id_from_name.return_value = "p-partial"
        perimeter_dict.get_folder_uuid_from_perimeter_id.return_value = "f-1"
        perimeter_dict.get_owner_id_from_perimeter_id.return_value = "u-1"

        asset_dict = MagicMock()
        asset_dict.get_asset_id_from_perimeter_id.return_value = "a-1"

        # Requirement has 2 linked controls: c1 (deprecated) and c2 (active)
        ra_tls = MagicMock()
        ra_tls.get_compliance_assessment_id.return_value = "ca-1"
        ra_tls.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:data_in_transit"
        ra_tls.get_requirement_ref_id.return_value = "data_in_transit"
        ra_tls.get_requirement_json.return_value = {
            "requirement": {"urn": "urn:intuitem:risk:req_node:appsec:data_in_transit"}
        }
        ra_tls.get_applied_control_ids.return_value = ["ctrl-1", "ctrl-2"]
        ra_tls.has_selected_answer.return_value = False

        ca_obj = MagicMock()
        ca_obj.get_id.return_value = "ca-1"
        ca_obj.get_perimeter_id.return_value = "p-partial"
        ca_obj.get_framework_id.return_value = "fw-appsec"

        compliance_dict = MagicMock()
        compliance_dict.get_compliance_assessments.return_value = {"ca-1": ca_obj}
        compliance_dict.requirement_assessments.get_requirement_assessments.return_value = {"ra-1": ra_tls}

        c1 = MagicMock()
        c1.get_name.return_value = "TLS Control A on App-Partial"
        c1.get_status.return_value = "deprecated"
        c1.get_json.return_value = {"assets": [{"id": "a-1"}]}

        c2 = MagicMock()
        c2.get_name.return_value = "TLS Control B on App-Partial"
        c2.get_status.return_value = "active"
        c2.get_json.return_value = {"assets": [{"id": "a-1"}]}

        applied_control_dict = MagicMock()
        applied_control_dict.get_controls.return_value = {"ctrl-1": c1, "ctrl-2": c2}

        risk_assess = MagicMock()
        risk_assess.get_id.return_value = "risk-a-1"
        risk_assess.get_perimeter_id.return_value = "p-partial"
        risk_assessment_dict = MagicMock()
        risk_assessment_dict.get_risk_assessments.return_value = {"risk-a-1": risk_assess}

        risk_scenario_dict = MagicMock()
        risk_matrix_dict = MagicMock()
        framework_dict = MagicMock()
        framework_dict.get_framework_by_identifier.return_value = None

        manager._init_data = MagicMock(
            return_value={
                "perimeter_dict": perimeter_dict,
                "asset_dict": asset_dict,
                "compliance_dict": compliance_dict,
                "applied_control_dict": applied_control_dict,
                "reference_control_dict": MagicMock(),
                "framework_dict": framework_dict,
                "risk_assessment_dict": risk_assessment_dict,
                "risk_scenario_dict": risk_scenario_dict,
                "risk_matrix_dict": risk_matrix_dict,
                "vulnerability_dict": None,
                "threat_dict": None,
            }
        )

        res = manager.evaluate_design_phase_controls(
            "App-Partial", framework_ref_or_name="appsec", default_impact=3
        )

        self.assertEqual(res["declined_count"], 1)
        self.assertEqual(res["accepted_count"], 1)
        self.assertTrue(len(res["partial_decline_scenarios"]) >= 1)
        risk_scenario_dict.create_risk_scenario.assert_called()
        args = risk_scenario_dict.create_risk_scenario.call_args[0]
        # 1/2 declined = 50% -> proportional likelihood 3 (Likely)
        self.assertEqual(args[3], 3)
        self.assertEqual(args[4], 3)
        # Active control ctrl-2 is preserved in existing_applied_controls, ctrl-1 (deprecated) excluded
        self.assertEqual(args[7], ["ctrl-2"])
        self.assertEqual(args[8], [])

    def test_provision_design_controls_pre_prioritizes_from_data_classification(self):
        """Newly created design-phase 'to_do' controls inherit P1-P4 priority from Data Classification impact."""
        from classes.examples_manager import ExamplesManager

        manager = ExamplesManager.__new__(ExamplesManager)

        perimeter_dict = MagicMock()
        perimeter_dict.get_id_from_name.return_value = "p-prio"
        perimeter_dict.get_folder_uuid_from_perimeter_id.return_value = "f-1"
        perimeter_dict.get_owner_id_from_perimeter_id.return_value = "u-1"

        asset_dict = MagicMock()
        asset_dict.get_asset_id_from_perimeter_id.return_value = "a-1"

        # Data classification -> Secret (Impact 4 -> Priority 1 Urgent)
        ra_dc = MagicMock()
        ra_dc.get_compliance_assessment_id.return_value = "ca-1"
        ra_dc.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:data_classification"
        ra_dc.get_requirement_ref_id.return_value = "data_classification"
        ra_dc.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:data_classification:q1": "urn:intuitem:risk:req_node:appsec:data_classification:q1:c4",
            "urn:intuitem:risk:req_node:appsec:data_classification:q2": "urn:intuitem:risk:req_node:appsec:data_classification:q2:c4",
        }
        ra_dc.get_requirement_json.return_value = {
            "requirement": {"urn": "urn:intuitem:risk:req_node:appsec:data_classification"}
        }

        ca_obj = MagicMock()
        ca_obj.get_id.return_value = "ca-1"
        ca_obj.get_perimeter_id.return_value = "p-prio"
        ca_obj.get_framework_id.return_value = "fw-appsec"
        ca_obj.get_selected_implementation_groups.return_value = ["info", "new_app"]

        compliance_dict = MagicMock()
        compliance_dict.get_compliance_assessments.return_value = {"ca-1": ca_obj}
        compliance_dict.requirement_assessments.get_requirement_assessments.return_value = {"ra-dc": ra_dc}

        applied_control_dict = MagicMock()
        applied_control_dict.get_controls.return_value = {}

        rc_mock = MagicMock()
        rc_mock.get_id.return_value = "rc-uuid-1"
        rc_mock.get_name.return_value = "MFA Control"
        reference_control_dict = MagicMock()
        reference_control_dict.get_control_from_id.return_value = rc_mock

        framework_dict = MagicMock()
        framework_dict.get_framework_by_identifier.return_value = None

        manager._init_data = MagicMock(
            return_value={
                "perimeter_dict": perimeter_dict,
                "asset_dict": asset_dict,
                "compliance_dict": compliance_dict,
                "applied_control_dict": applied_control_dict,
                "reference_control_dict": reference_control_dict,
                "framework_dict": framework_dict,
                "user_dict": MagicMock(),
            }
        )

        captured_payloads = []

        def fake_post(url, method="GET", payload=None, **kwargs):
            if method == "POST" and url == "/api/applied-controls/":
                captured_payloads.append(payload)
                return {"id": f"new-ctrl-{len(captured_payloads)}"}
            return {}

        with patch("classes.examples_manager.utils.get_return", side_effect=fake_post):
            res = manager.provision_design_phase_controls(
                "App-Secret-Design",
                framework_ref_or_name="appsec",
                implementation_groups=["baseline"],
            )

        self.assertEqual(res["impact_level"], 4)
        self.assertEqual(res["initial_priority"], 1)
        self.assertTrue(len(captured_payloads) > 0)
        for p in captured_payloads:
            self.assertEqual(p["priority"], 1)
            self.assertEqual(p["status"], "to_do")

    def test_pipeline_auto_sync_runs_both_provision_and_evaluate(self):
        """provision_design_phase_controls_for_pre_production also auto-evaluates deprecated controls."""
        from classes.audits.compliance import ComplianceAssessmentDict

        ca_new = MagicMock()
        ca_new.get_id.return_value = "ca-new"
        ca_new.get_perimeter_id.return_value = "p-new"

        ra_q3 = MagicMock()
        ra_q3.get_compliance_assessment_id.return_value = "ca-new"
        ra_q3.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:application_description:q3": (
                "urn:intuitem:risk:req_node:appsec:application_description:q3:c1"
            )
        }

        req_dict = MagicMock()
        req_dict.get_requirement_assessments.return_value = {"ra-1": ra_q3}

        perim_dict = MagicMock()
        perim_dict.get_name_from_id.return_value = "App-New-Pipeline"

        mock_mgr = MagicMock()
        mock_mgr.provision_design_phase_controls.return_value = {"created_count": 2, "existing_count": 0}
        mock_mgr.evaluate_design_phase_controls.return_value = {
            "declined_count": 1,
            "risk_scenarios_created": ["Some Risk"],
        }

        cad = ComplianceAssessmentDict.__new__(ComplianceAssessmentDict)
        cad.compliance_assessments = {"ca-new": ca_new}
        cad.requirement_assessments = req_dict

        results = cad.provision_design_phase_controls_for_pre_production(
            perimeter_dict=perim_dict,
            requirement_assessment_dict=req_dict,
            examples_manager=mock_mgr,
        )

        mock_mgr.provision_design_phase_controls.assert_called_once_with(app_name="App-New-Pipeline")
        mock_mgr.evaluate_design_phase_controls.assert_called_once_with(app_name="App-New-Pipeline")
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["evaluation"]["declined_count"], 1)


class TestAssetLifecycleMaterialization(unittest.TestCase):
    """Verify Asset lifecycle_stage terminology resolution and lifecycle materialization."""

    def test_asset_dict_resolves_and_patches_lifecycle_stage_terminology(self):
        from classes.organization.asset import Asset, AssetDict

        ad = AssetDict.__new__(AssetDict)
        ad._lifecycle_stage_map = None
        ad.assets = [Asset({"id": "asset-1", "name": "SecureTransport", "lifecycle_stage": None})]

        terminologies = [
            {"id": "term-planned", "field_path": "assetLifecycleStage", "name": "planned"},
            {"id": "term-impl", "field_path": "assetLifecycleStage", "name": "implementing"},
            {"id": "term-active", "field_path": "assetLifecycleStage", "name": "active"},
            {"id": "term-other", "field_path": "otherField", "name": "ignored"},
        ]

        with patch("classes.organization.asset.utils.get_all_results", return_value=terminologies), \
             patch("classes.organization.asset.utils.get_return", return_value={
                 "id": "asset-1",
                 "name": "SecureTransport",
                 "lifecycle_stage": {"id": "term-impl", "name": "implementing"},
             }) as mock_patch:
            stage_map = ad.get_lifecycle_stage_map()
            self.assertEqual(stage_map["planned"], "term-planned")
            self.assertEqual(stage_map["implementing"], "term-impl")
            self.assertEqual(stage_map["active"], "term-active")
            self.assertNotIn("ignored", stage_map)

            ok = ad.set_asset_lifecycle_stage("asset-1", "implementing")
            self.assertTrue(ok)
            mock_patch.assert_called_once_with(
                "/api/assets/asset-1/",
                method="PATCH",
                payload={"lifecycle_stage": "term-impl"},
                log_errors=False,
            )
            self.assertEqual(ad.assets[0].get_lifecycle_stage(), "implementing")

            # Calling again with the same stage should be a no-op
            mock_patch.reset_mock()
            ok_again = ad.set_asset_lifecycle_stage("asset-1", "implementing")
            self.assertTrue(ok_again)
            mock_patch.assert_not_called()

    def test_promote_to_production_materializes_asset_lifecycle_active_only_when_not_dry_run(self):
        from classes.examples_manager import ExamplesManager
        from classes.audits.compliance import ComplianceAssessmentDict

        manager = ExamplesManager.__new__(ExamplesManager)

        perimeter_dict = MagicMock()
        perimeter_dict.get_id_from_name.return_value = "perim-1"

        asset_obj = MagicMock()
        asset_obj.get_lifecycle_stage.return_value = "implementing"
        asset_dict = MagicMock()
        asset_dict.get_asset_id_from_perimeter_id.return_value = "asset-1"
        asset_dict.get_asset_by_id.return_value = asset_obj
        asset_dict.set_asset_lifecycle_stage.return_value = True

        ca_obj = MagicMock()
        ca_obj.get_id.return_value = "ca-1"
        ca_obj.get_perimeter_id.return_value = "perim-1"
        ca_obj.get_selected_implementation_groups.return_value = ["info", "new_app"]

        ra_desc = MagicMock()
        ra_desc.get_compliance_assessment_id.return_value = "ca-1"
        ra_desc.get_requirement_ref_id.return_value = "application_description"
        ra_desc.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:application_description"
        ra_desc.get_requirement_json.return_value = {"observation": ""}
        ra_desc.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:application_description:q3": (
                "urn:intuitem:risk:req_node:appsec:application_description:q3:c1"
            )
        }

        compliance_dict = MagicMock()
        compliance_dict.get_compliance_assessments.return_value = {"ca-1": ca_obj}
        compliance_dict.requirement_assessments.get_requirement_assessments.return_value = {"ra-desc": ra_desc}
        compliance_dict._is_pre_production_lifecycle = ComplianceAssessmentDict._is_pre_production_lifecycle

        ctrl_active = MagicMock()
        ctrl_active.get_name.return_value = "Enforce TLS on SecureTransport"
        ctrl_active.get_status.return_value = "active"
        ctrl_active.get_json.return_value = {"assets": [{"id": "asset-1"}]}

        applied_control_dict = MagicMock()
        applied_control_dict.get_controls.return_value = {"ac-1": ctrl_active}

        risk_assessment_dict = MagicMock()
        risk_assessment_dict.get_risk_assessments.return_value = {}
        risk_scenario_dict = MagicMock()
        risk_scenario_dict.get_risk_scenarios.return_value = {}

        manager._init_data = MagicMock(return_value={
            "perimeter_dict": perimeter_dict,
            "asset_dict": asset_dict,
            "compliance_assessment_dict": compliance_dict,
            "compliance_dict": compliance_dict,
            "applied_control_dict": applied_control_dict,
            "risk_assessment_dict": risk_assessment_dict,
            "risk_scenario_dict": risk_scenario_dict,
        })

        # Readiness check reports current & expected asset lifecycle stage without mutating
        readiness = manager.check_go_live_readiness("SecureTransport", as_of_date="2026-12-11")
        self.assertEqual(readiness["asset_lifecycle_stage"], "implementing")
        self.assertEqual(readiness["expected_asset_lifecycle_stage"], "implementing")
        asset_dict.set_asset_lifecycle_stage.assert_not_called()

        # Dry run previews asset lifecycle update without mutating
        dry_res = manager.promote_to_production("SecureTransport", dry_run=True, as_of_date="2026-12-11")
        self.assertTrue(dry_res["would_promote"])
        self.assertEqual(dry_res["asset_lifecycle_stage"], "active")
        self.assertTrue(any("lifecycle stage" in a.lower() for a in dry_res["actions"]))
        asset_dict.set_asset_lifecycle_stage.assert_not_called()

        # Live promote updates Asset lifecycle_stage -> 'active'
        live_res = manager.promote_to_production("SecureTransport", dry_run=False, as_of_date="2026-12-11")
        self.assertTrue(live_res["promoted"])
        self.assertEqual(live_res["asset_lifecycle_stage"], "active")
        asset_dict.set_asset_lifecycle_stage.assert_called_once_with("asset-1", "active")

    def test_network_exposure_tiers_cloudflare_waf_vs_azure_app_proxy_vpn(self):
        """Verify 3-tier exposure scoping:
        - c1 (Internal only): neither Cloudflare WAF nor Azure App Proxy / VPN
        - c2 (Public Internet-facing): Cloudflare WAF + API rate limiting + pentest (no Azure App Proxy / VPN)
        - c3 (Internal use, Internet-exposed): Azure App Proxy / VPN only (no Cloudflare WAF, no pentest)
        """
        from classes.audits.implementation_groups import extract_design_controls_for_groups
        from classes.examples_manager import ExamplesManager

        # 1. Internal / Restricted Network only (c1)
        res_internal = extract_design_controls_for_groups(
            "appsec",
            answers={
                "urn:intuitem:risk:req_node:appsec:design_hosting:q1": "urn:intuitem:risk:req_node:appsec:design_hosting:q1:c1",
                "urn:intuitem:risk:req_node:appsec:design_hosting:q2": "urn:intuitem:risk:req_node:appsec:design_hosting:q2:c1",
            },
        )
        ctrl_refs_internal = {c["ref_id"] for c in res_internal["controls"]}
        self.assertNotIn("internet_facing", res_internal["implementation_groups"])
        self.assertNotIn("internal_internet_exposed", res_internal["implementation_groups"])
        self.assertNotIn("api_security_and_rate_limiting", ctrl_refs_internal)
        self.assertNotIn("azure_app_proxy_or_vpn", ctrl_refs_internal)

        # 2. Public Internet-facing (c2) -> Cloudflare WAF + pentest, NOT Azure App Proxy / VPN
        res_public = extract_design_controls_for_groups(
            "appsec",
            answers={
                "urn:intuitem:risk:req_node:appsec:design_hosting:q1": "urn:intuitem:risk:req_node:appsec:design_hosting:q1:c1",
                "urn:intuitem:risk:req_node:appsec:design_hosting:q2": "urn:intuitem:risk:req_node:appsec:design_hosting:q2:c2",
            },
        )
        ctrl_refs_public = {c["ref_id"] for c in res_public["controls"]}
        self.assertIn("internet_facing", res_public["implementation_groups"])
        self.assertNotIn("internal_internet_exposed", res_public["implementation_groups"])
        self.assertIn("api_security_and_rate_limiting", ctrl_refs_public)
        self.assertIn("regular_penetration_testing", ctrl_refs_public)
        self.assertNotIn("azure_app_proxy_or_vpn", ctrl_refs_public)
        waf_ctrl = next(c for c in res_public["controls"] if c["ref_id"] == "api_security_and_rate_limiting")
        self.assertIn("cloudflare waf", waf_ctrl["name"].lower())

        # 3. Internal use, Internet-exposed (c3) -> Azure App Proxy or VPN ONLY (no Cloudflare WAF, no internet_facing track)
        res_internal_exposed = extract_design_controls_for_groups(
            "appsec",
            answers={
                "urn:intuitem:risk:req_node:appsec:design_hosting:q1": "urn:intuitem:risk:req_node:appsec:design_hosting:q1:c1",
                "urn:intuitem:risk:req_node:appsec:design_hosting:q2": "urn:intuitem:risk:req_node:appsec:design_hosting:q2:c3",
            },
        )
        ctrl_refs_int_exp = {c["ref_id"] for c in res_internal_exposed["controls"]}
        self.assertIn("internal_internet_exposed", res_internal_exposed["implementation_groups"])
        self.assertNotIn("internet_facing", res_internal_exposed["implementation_groups"])
        self.assertIn("azure_app_proxy_or_vpn", ctrl_refs_int_exp)
        self.assertNotIn("api_security_and_rate_limiting", ctrl_refs_int_exp)

        # 4. Go-Live carry-over maps design_hosting:q2:c3 -> hosting:q2:c3 & internal_internet_exposed
        ra_dh = MagicMock()
        ra_dh.get_requirement_ref_id.return_value = "design_hosting"
        ra_dh.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:design_hosting"
        ra_dh.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:design_hosting:q1": "urn:intuitem:risk:req_node:appsec:design_hosting:q1:c2",
            "urn:intuitem:risk:req_node:appsec:design_hosting:q2": "urn:intuitem:risk:req_node:appsec:design_hosting:q2:c3",
        }
        carryover = ExamplesManager._extract_design_hosting_carryover([ra_dh])
        self.assertEqual(
            carryover["hosting_answers"]["urn:intuitem:risk:req_node:appsec:hosting:q2"],
            "urn:intuitem:risk:req_node:appsec:hosting:q2:c3",
        )
        self.assertIn("internal_internet_exposed", carryover["inferred_tracks"])
        self.assertNotIn("internet_facing", carryover["inferred_tracks"])


if __name__ == "__main__":
    unittest.main()
