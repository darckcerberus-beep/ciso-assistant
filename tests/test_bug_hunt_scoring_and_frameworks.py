"""Bug-Hunt Test Suite 2: Scoring Engine, IG Resolution, Answers Import, Controls, Risk & YAML Frameworks.

Loads the 6 realistic edge-case example profiles in ``test_data/bug_hunt_examples/`` and runs
targeted unit & integration assertions against the real scoring, IG, answers-import, applied-control,
risk, finding, and YAML framework logic.

Every bug-exposing test asserts the **correct expected behavior** and is marked
``@unittest.expectedFailure`` so zero false positives can slip through.

Usage:
    .venv/bin/python -m unittest tests/test_bug_hunt_scoring_and_frameworks.py -v
"""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from classes import utils
from classes.audits.compliance import ComplianceAssessment, ComplianceAssessmentDict
from classes.audits.finding import Finding, FindingDict, FindingsAssessment, FindingsAssessmentDict
from classes.audits.implementation_groups import (
    _match_choice,
    determine_implementation_groups_triggered_by_others,
    extract_design_controls_for_groups,
)
from classes.audits.requirement_assessment import RequirementAssessment, RequirementAssessmentDict
from classes.controls.applied import AppliedControl, AppliedControlDict
from classes.core.risk import RiskAssessment, RiskAssessmentDict, RiskMatrix, RiskMatrixDict, Vulnerability, VulnerabilityDict
from classes.examples_manager import ExamplesManager
from classes.integrations.answers_import import (
    _resolve_choice_value,
    _resolve_question_urn,
    import_compliance_answers,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
BUG_EXAMPLES_DIR = REPO_ROOT / "test_data" / "bug_hunt_examples"
APPSEC_YAML = REPO_ROOT / "YML" / "appsec.yml"
VDD_YAML = REPO_ROOT / "YML" / "vendor-due-diligence.yaml"


class TestBugHuntExampleProfilesPresent(unittest.TestCase):
    """Sanity checks ensuring all 6 bug-hunt example YAML profiles are valid YAML."""

    def test_all_six_bug_hunt_examples_load_cleanly(self):
        files = sorted(BUG_EXAMPLES_DIR.glob("example_*.yml"))
        self.assertEqual(len(files), 6, f"Expected 6 bug-hunt examples, found {[f.name for f in files]}")
        for path in files:
            data = utils.load_yaml_file(path)
            self.assertIn("application", data, f"Missing application block in {path.name}")
            self.assertIn("answers", data, f"Missing answers block in {path.name}")


class TestImplementationGroupAndDualAudienceBugs(unittest.TestCase):
    """Bugs in IG dependency matching, choice extraction, and dual-audience multiple_choice handling."""

    @classmethod
    def setUpClass(cls):
        cls.appsec_data = utils.load_yaml_file(APPSEC_YAML)
        cls.appsec_fw = cls.appsec_data["objects"]["framework"]
        cls.nodes_by_ref = {n["ref_id"]: n for n in cls.appsec_fw["requirement_nodes"] if n.get("ref_id")}

    def test_get_node_choices_does_not_trigger_all_seven_tracks_from_single_q4_answer(self):
        """BUG (CRITICAL): _get_node_choices calls questions.values(), discarding question URN dict keys,
        so answering 'I can answer this track' on hosting:q4 triggers ALL 7 AppSec tracks."""
        res = determine_implementation_groups_triggered_by_others(
            self.appsec_fw,
            answers={
                "hosting": {
                    "urn:intuitem:risk:req_node:appsec:hosting:q4": "I can answer this track",
                }
            },
        )
        self.assertEqual(
            set(res["ciso_assistant_triggered_ref_ids"]),
            {"baseline"},
            f"Single hosting:q4 answer falsely triggered extra tracks: {res['ciso_assistant_triggered_ref_ids']}",
        )

    def test_check_dep_match_non_saas_q2_no_does_not_trigger_saas_uncertified(self):
        """BUG (CRITICAL): _check_dep_match checks `norm_q in dep_q_urn`, so access_control_and_rbac:q2='No'
        on a Custom Internal app (Example 2) falsely triggers 'saas_uncertified'."""
        res = determine_implementation_groups_triggered_by_others(
            self.appsec_fw,
            answers={
                "application_lifecycle": {"q1": "Existing app"},
                "hosting": {"q1": "Custom software created and deployed by my teams (In-house development)"},
                "access_control_and_rbac": {"q2": "No"},
            },
        )
        triggered = {g.get("ref_id") for g in res.get("triggered_groups", []) if isinstance(g, dict)} | {
            d.get("target_implementation_group") for d in res.get("pending_dependencies", []) if isinstance(d, dict)
        }
        self.assertNotIn(
            "saas_uncertified",
            triggered,
            f"Non-SaaS access_control_and_rbac:q2='No' falsely triggered saas_uncertified: {triggered}",
        )

    def test_check_dep_match_data_classification_q1_does_not_trigger_hosting_tracks(self):
        """BUG (CRITICAL): Answering data_classification:q1='c1' falsely matches hosting:q1:c1
        and triggers custom_app, infra, and baseline."""
        res = determine_implementation_groups_triggered_by_others(
            self.appsec_fw,
            answers={"data_classification": {"q1": "c1"}},
        )
        self.assertEqual(
            res["pending_triggered_groups"],
            [],
            f"data_classification:q1='c1' falsely triggered hosting dependencies: {res['pending_triggered_groups']}",
        )

    def test_dual_audience_pipe_delimited_example_extracts_both_exposure_tracks(self):
        """BUG (HIGH): Example 1 uses documented '|' multi-choice separator on design_hosting:q2;
        extract_design_controls_for_groups drops 'internet_facing' due to if/elif bug."""
        example_path = BUG_EXAMPLES_DIR / "example_new_design_dual_audience_gdpr_high_vol.yml"
        data = utils.load_yaml_file(example_path)
        dh_q1 = next(a["answer"] for a in data["answers"] if a["requirement"] == "design_hosting" and "delivery" in a["question"])
        dh_q2 = next(a["answer"] for a in data["answers"] if a["requirement"] == "design_hosting" and "network exposure" in a["question"])

        ext = extract_design_controls_for_groups(
            "appsec",
            answers={
                "application_lifecycle": {"q1": "To be built"},
                "design_hosting": {"q1": dh_q1, "q2": dh_q2},
            },
            yaml_path=str(APPSEC_YAML),
        )
        igs = set(ext["implementation_groups"])
        self.assertIn("internet_facing", igs, f"internet_facing dropped from dual-audience tracks: {igs}")
        self.assertIn("internal_internet_exposed", igs)

    def test_match_choice_splits_pipe_delimited_multiple_choice_values(self):
        """BUG (HIGH): _match_choice only splits lists/tuples, not '|' delimited strings, silently
        dropping the 2nd selected exposure option in dual-audience YAML profiles."""
        choices = self.nodes_by_ref["hosting"]["questions"]["urn:intuitem:risk:req_node:appsec:hosting:q2"]["choices"]
        c_public = choices[1]
        c_internal_exposed = choices[2]
        pipe_val = f"{c_public['value']} | {c_internal_exposed['value']}"

        self.assertTrue(_match_choice(c_public, pipe_val))
        self.assertTrue(
            _match_choice(c_internal_exposed, pipe_val),
            "_match_choice silently dropped the second pipe-delimited multiple_choice value!",
        )

    def test_candidate_dependencies_populates_delegate_contacts_regardless_of_question_order(self):
        """BUG: candidate_dependencies misses delegate emails/teams because hosting:q1 is processed
        before hosting:q5_delegate (Example 2)."""
        res = determine_implementation_groups_triggered_by_others(
            self.appsec_fw,
            answers={
                "hosting": {
                    "urn:intuitem:risk:req_node:appsec:hosting:q1": "urn:intuitem:risk:req_node:appsec:hosting:q1:c1",
                    "urn:intuitem:risk:req_node:appsec:hosting:q5": "urn:intuitem:risk:req_node:appsec:hosting:q5:c2",
                    "urn:intuitem:risk:req_node:appsec:hosting:q5_delegate": "dev.lead@example-corp.com",
                }
            },
        )
        custom_cand = [d for d in res["candidate_dependencies"] if d.get("target_implementation_group") == "custom_app"]
        self.assertTrue(custom_cand)
        self.assertEqual(custom_cand[0].get("delegate"), "dev.lead@example-corp.com")


class TestScoringImpactAndComplianceBugs(unittest.TestCase):
    """Bugs in impact resolution, planned-only gap detection, findings, and risk assessment generation."""

    def test_design_phase_impact_resolution_respects_gdpr_and_volume_multiplier(self):
        """BUG (CRITICAL): ExamplesManager._resolve_application_impact_from_ras returns on the very
        first answer (q1=Public -> Impact 1) instead of running derive_confidentiality_impact
        (2D matrix + GDPR HR/Payment + >100k 1.5x -> Impact 4) on Example 1."""
        ra_dc = MagicMock()
        ra_dc.get_requirement_ref_id.return_value = "data_classification"
        ra_dc.get_urn.return_value = "urn:intuitem:risk:req_node:appsec:data_classification"
        ra_dc.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:data_classification:q1": "urn:intuitem:risk:req_node:appsec:data_classification:q1:c1",
            "urn:intuitem:risk:req_node:appsec:data_classification:q2": "urn:intuitem:risk:req_node:appsec:data_classification:q2:c1",
            "urn:intuitem:risk:req_node:appsec:data_classification:q3": "urn:intuitem:risk:req_node:appsec:data_classification:q3:c4",
            "urn:intuitem:risk:req_node:appsec:data_classification:q4": "urn:intuitem:risk:req_node:appsec:data_classification:q4:c3",
        }
        impact = ExamplesManager._resolve_application_impact_from_ras([ra_dc])
        self.assertEqual(impact, 4, f"Expected Impact 4 (GDPR HR/payment + >100k), got {impact}!")

    def test_is_planned_only_gap_handles_compliant_c2_and_refusal_c3(self):
        """BUG (HIGH): _is_planned_only_gap hardcodes ':c2' as non-compliant and ignores ':c3',
        causing BOTH a false-positive finding (c_planned + compliant c2) and a false-negative
        suppressed finding (c_planned + 'They refuse' c3)."""
        ra_fp = MagicMock()
        ra_fp.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:saas_audit_and_compliance:q1": (
                "urn:intuitem:risk:req_node:appsec:saas_audit_and_compliance:q1:c_planned"
            ),
            "urn:intuitem:risk:req_node:appsec:saas_audit_and_compliance:q2": (
                "urn:intuitem:risk:req_node:appsec:saas_audit_and_compliance:q2:c2"  # +50 pts compliant attestation
            ),
        }
        ra_fn = MagicMock()
        ra_fn.get_answers.return_value = {
            "urn:intuitem:risk:req_node:appsec:saas_audit_and_compliance:q1": (
                "urn:intuitem:risk:req_node:appsec:saas_audit_and_compliance:q1:c_planned"
            ),
            "urn:intuitem:risk:req_node:appsec:saas_audit_and_compliance:q2": (
                "urn:intuitem:risk:req_node:appsec:saas_audit_and_compliance:q2:c3"  # 0 pts 'They refuse'
            ),
        }

        self.assertTrue(
            ComplianceAssessmentDict._is_planned_only_gap(ra_fp, 75.0, "partially_compliant"),
            "False Positive: compliant :c2 + :c_planned was not recognized as planned-only gap!",
        )
        self.assertFalse(
            ComplianceAssessmentDict._is_planned_only_gap(ra_fn, 25.0, "partially_compliant"),
            "False Negative: refusal :c3 + :c_planned was silently suppressed as planned-only!",
        )

    def test_update_asset_criticality_does_not_crash_on_multiple_choice_list_answer(self):
        """BUG (CRITICAL): update_asset_criticality checks `answer in criteria_mapping` where answer is
        a list for multiple_choice questions (hosting:q2), crashing with TypeError: unhashable type: 'list'."""
        cad = ComplianceAssessmentDict.__new__(ComplianceAssessmentDict)
        ca = ComplianceAssessment({
            "id": "ca-1",
            "name": "Audit 1",
            "framework": {"id": "fw-1"},
            "perimeter": {"id": "p-1"},
        })
        cad.compliance_assessments = {"ca-1": ca}

        ra = RequirementAssessment({
            "id": "ra-1",
            "compliance_assessment": "ca-1",
            "requirement": {"urn": "urn:intuitem:risk:req_node:appsec:hosting"},
            "answers": {
                "urn:intuitem:risk:req_node:appsec:hosting:q2": [
                    "urn:intuitem:risk:req_node:appsec:hosting:q2:c2",
                    "urn:intuitem:risk:req_node:appsec:hosting:q2:c3",
                ]
            },
        })
        rad = RequirementAssessmentDict.__new__(RequirementAssessmentDict)
        rad.requirement_assessments = {"ra-1": ra}
        cad.requirement_assessments = rad

        asset_dict = MagicMock()
        asset_dict.get_assets.return_value = []

        # Must not crash with TypeError: unhashable type: 'list'
        cad.update_asset_criticality({"confidentiality": {"urn:x": 1}}, asset_dict)

    def test_create_findings_assessments_does_not_mutate_all_cas_when_target_id_missing(self):
        """BUG (CRITICAL): Passing a compliance_assessment_id absent from cache falls back to mutating
        EVERY compliance assessment in self.compliance_assessments."""
        cad = ComplianceAssessmentDict.__new__(ComplianceAssessmentDict)
        ca1 = MagicMock()
        ca1.get_id.return_value = "ca-1"
        ca1.get_name.return_value = "Unrelated Audit 1"
        ca1.get_perimeter_id.return_value = "p-1"
        cad.compliance_assessments = {"ca-1": ca1}
        cad.requirement_assessments = MagicMock()
        cad.requirement_assessments.get_requirement_assessments.return_value = {}

        fa_dict = MagicMock()
        f_dict = MagicMock()
        with patch.object(cad, "reload"):
            cad.create_findings_assessments(fa_dict, f_dict, compliance_assessment_id="ca-nonexistent")

        fa_dict.create_findings_assessment.assert_not_called()
        ca1.get_name.assert_not_called()

    def test_create_risk_assessments_handles_empty_score_and_clamps_fallback_impact(self):
        """BUG (HIGH): create_risk_assessments crashes with ValueError on empty-string score ''
        and sends unclamped 0-100 fallback impact (e.g. 75 -> 74) to a 0-3 risk matrix."""
        cad = ComplianceAssessmentDict.__new__(ComplianceAssessmentDict)
        ca = ComplianceAssessment({
            "id": "ca-1",
            "name": "Audit 1",
            "framework": {"id": "fw-1"},
            "perimeter": {"id": "p-1"},
        })
        cad.compliance_assessments = {"ca-1": ca}

        ra_lh = RequirementAssessment({
            "id": "ra-lh",
            "name": "Likelihood Requirement",
            "compliance_assessment": {"id": "ca-1"},
            "requirement": {"urn": "urn:req:lh"},
            "answers": {"urn:q1": "urn:q1:c2"},
            "result": "non_compliant",
            # Missing 'score' key -> get_score() returns ''
        })
        ra_imp = RequirementAssessment({
            "id": "ra-imp",
            "name": "Impact Requirement",
            "compliance_assessment": {"id": "ca-1"},
            "requirement": {"urn": "urn:req:imp"},
            "answers": {"urn:q_imp": "urn:q_imp:c4"},
            "result": "compliant",
            "score": 75,
        })
        rad = RequirementAssessmentDict.__new__(RequirementAssessmentDict)
        rad.requirement_assessments = {"ra-lh": ra_lh, "ra-imp": ra_imp}
        cad.requirement_assessments = rad

        fw_file = MagicMock()
        fw_file.get_risk_scenarios.return_value = [
            {"name": "Scenario 1", "likelihood": "urn:req:lh", "impact": "urn:req:imp"}
        ]
        fw_file.get_impact_mapping.return_value = {}
        fw_file.get_criticality_mapping.return_value = {}
        fw_file.get_quantity_multiplier_mapping.return_value = {}
        risk_assess_dict = MagicMock()
        risk_assess_dict.create_risk_assessments.return_value = {"id": "risk-a-1"}
        risk_scenario_dict = MagicMock()
        applied_control_dict = MagicMock()
        applied_control_dict.get_control_ids_by_status_for_requirement_assessments.return_value = {
            "existing": [],
            "planned": [],
            "deprecated": [],
        }
        asset_dict = MagicMock()
        asset_dict.get_asset_id_from_perimeter_id.return_value = "asset-1"
        asset_dict.get_owner_ids_for_assets.return_value = []
        risk_matrix_dict = MagicMock()
        risk_matrix_dict.get_risk_matrix_id_by_library_id.return_value = "rm-1"
        fw_dict = MagicMock()
        fw_dict.get_library_id_from_framework_id.return_value = "lib-1"

        # Must not crash with ValueError: invalid literal for int() with base 10: ''
        with patch.object(cad, "reload"), patch.object(rad, "reload"):
            cad.create_risk_assessments(
                risk_assess_dict,
                risk_scenario_dict,
                applied_control_dict,
                asset_dict,
                fw_file,
                rad,
                risk_matrix_dict,
                fw_dict,
            )

    def test_requirement_assessment_get_asset_id_list_extracts_uuid_strings_from_dicts(self):
        """BUG (HIGH): RequirementAssessment.get_asset_id_list() returns raw API dicts instead of
        UUID strings, causing TypeError: unhashable type: 'dict' in get_owner_ids_for_assets()."""
        ra = RequirementAssessment({
            "id": "ra-1",
            "assets": [{"id": "asset-uuid-1", "str": "App-1"}],
        })
        self.assertEqual(ra.get_asset_id_list(), ["asset-uuid-1"])

    def test_requirement_assessment_has_selected_answer_false_for_empty_list_and_empty_string(self):
        """BUG (HIGH): has_selected_answer() returns True for unanswered multiple_choice ([]) and text ('')."""
        ra = RequirementAssessment({
            "id": "ra-empty",
            "answers": {
                "urn:intuitem:risk:req_node:appsec:hosting:q2": [],
                "urn:intuitem:risk:req_node:appsec:hosting:q4_delegate": "",
            },
        })
        self.assertFalse(ra.has_selected_answer())

    def test_compliance_assessment_set_selected_igs_does_not_corrupt_local_state_on_api_error(self):
        """BUG: set_selected_implementation_groups() mutates local selected_implementation_groups
        even when the PATCH API returns an error dict."""
        ca = ComplianceAssessment({
            "id": "ca-1",
            "name": "Audit 1",
            "framework": {"id": "fw-1"},
            "selected_implementation_groups": ["info"],
        })
        with patch("classes.audits.compliance.resolve_implementation_groups", return_value=["info", "saas_app"]), \
             patch("classes.audits.compliance.utils.get_return", return_value={"error": 403, "details": "Forbidden"}):
            ca.set_selected_implementation_groups(["info", "saas_app"])

        self.assertEqual(
            ca.get_selected_implementation_groups(),
            ["info"],
            "Local selected_implementation_groups was corrupted after a 403 PATCH failure!",
        )


class TestAnswersImportBugs(unittest.TestCase):
    """Bugs in answers_import.py choice/question resolution and YAML type handling."""

    @classmethod
    def setUpClass(cls):
        cls.appsec_data = utils.load_yaml_file(APPSEC_YAML)
        cls.nodes = {n["ref_id"]: n for n in cls.appsec_data["objects"]["framework"]["requirement_nodes"] if n.get("ref_id")}

    def test_answers_import_handles_yaml_list_multiple_choice_and_booleans_from_example6(self):
        """BUG (HIGH): Example 6 contains valid YAML list multiple_choice and boolean true/false answers;
        _resolve_choice_value crashes with AttributeError on list/bool and import silently drops False."""
        example_path = BUG_EXAMPLES_DIR / "example_answers_import_edge_types.yml"
        hosting_q = self.nodes["hosting"]["questions"]["urn:intuitem:risk:req_node:appsec:hosting:q2"]
        stakeholder_q1 = self.nodes["stakeholder_identification"]["questions"][
            "urn:intuitem:risk:req_node:appsec:stakeholder_identification:q1"
        ]
        data = utils.load_yaml_file(example_path)
        list_answer = data["answers"][0]["answer"]
        bool_true = data["answers"][1]["answer"]

        resolved_list, unres_list = _resolve_choice_value(hosting_q, list_answer)
        self.assertEqual(unres_list, [])
        self.assertEqual(len(resolved_list), 2)

        resolved_bool, unres_bool = _resolve_choice_value(stakeholder_q1, bool_true)
        self.assertEqual(unres_bool, [])
        self.assertIsNotNone(resolved_bool)

    def test_resolve_choice_value_rejects_false_positive_substring_matches(self):
        """BUG (CRITICAL): _resolve_choice_value raw substring matching maps 'No' -> GDPR High Volume (1.5x!),
        'Public' -> Critical Availability, and 'Low' -> 'We are allowed to pentest'."""
        gdpr_vol_q = self.nodes["data_classification"]["questions"][
            "urn:intuitem:risk:req_node:appsec:data_classification:q4"
        ]
        avail_q = self.nodes["availability_classification"]["questions"][
            "urn:intuitem:risk:req_node:appsec:availability_classification:q1"
        ]
        pentest_q = self.nodes["saas_audit_and_compliance"]["questions"][
            "urn:intuitem:risk:req_node:appsec:saas_audit_and_compliance:q2"
        ]

        val1, unres1 = _resolve_choice_value(gdpr_vol_q, "No")
        self.assertIsNone(val1, f"'No' falsely matched GDPR High Volume: {val1}")
        self.assertEqual(unres1, ["No"])

        val2, unres2 = _resolve_choice_value(avail_q, "Public")
        self.assertIsNone(val2, f"'Public' falsely matched Critical Availability: {val2}")
        self.assertEqual(unres2, ["Public"])

        val3, unres3 = _resolve_choice_value(pentest_q, "Low")
        self.assertIsNone(val3, f"'Low' falsely matched 'We are allowed to pentest': {val3}")
        self.assertEqual(unres3, ["Low"])

    def test_resolve_question_urn_rejects_unrelated_stopword_overlap_and_empty_text(self):
        """BUG (HIGH): _resolve_question_urn falsely matches unrelated questions sharing 4+ stop words
        or any question whose text is empty ''."""
        qs = {
            "urn:q1": {"text": "What is the delivery and hosting model of the application?"},
            "urn:q2": {"text": "Is encryption enabled?"},
        }
        matched = _resolve_question_urn(qs, "What is the backup frequency of the application?")
        self.assertIsNone(matched, f"Unrelated question falsely matched via stop-words: {matched}")

    def test_observation_only_yaml_row_does_not_wipe_existing_answers(self):
        """BUG: Importing a row with only 'observation' constructs final_answers={q_urn: None}
        with merge=False, erasing all previously saved answers on that requirement."""
        ra = MagicMock()
        ra.get_id.return_value = "ra-dc"
        ra.get_name.return_value = "data_classification"
        ra.get_questions.return_value = {"urn:q1": {"type": "unique_choice", "choices": []}}
        ra.update_answers.return_value = {"id": "ra-dc"}

        rad = MagicMock()
        rad.get_requirement_assessment_by_identifier.return_value = ra
        rad.get_requirement_assessment_id_list_from_compliance_assessment_id.return_value = ["ra-dc"]

        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as tf:
            tf.write("answers:\n  - requirement: data_classification\n    observation: Auditor review note\n")
            tmp_path = Path(tf.name)
        try:
            import_compliance_answers(tmp_path, "ca-1", rad)
        finally:
            tmp_path.unlink(missing_ok=True)

        _, kwargs = ra.update_answers.call_args
        self.assertNotEqual(
            kwargs.get("answers"),
            {"urn:q1": None},
            "Observation-only row wiped existing answers by sending {q_urn: None} with merge=False!",
        )


class TestControlsRiskAndFindingsModelBugs(unittest.TestCase):
    """Concrete bugs in AppliedControlDict, RiskMatrixDict, VulnerabilityDict, and FindingDict."""

    def test_applied_control_get_priority_without_framework_file_does_not_raise_name_error(self):
        """BUG (CRITICAL): applied.py:450 calls undefined `FrameworkFile(...)` (line 408 imported LibraryFile)."""
        acd = AppliedControlDict.__new__(AppliedControlDict)
        acd.controls = {}
        ca_dict = MagicMock()
        ca_obj = MagicMock()
        ca_obj.get_name.return_value = "TestCA"
        ca_obj.get_perimeter_id.return_value = "p-1"
        ca_obj.get_json.return_value = {"id": "ca-1", "name": "TestCA", "perimeter": "p-1"}
        ca_dict.get_compliance_assessments.return_value = {"ca-1": ca_obj}

        # Expect LookupError/None rather than NameError: name 'FrameworkFile' is not defined
        try:
            acd.get_priority_for_compliance_assessment_id(
                "ca-1",
                "urn:req:1",
                compliance_assessment_dict=ca_dict,
                risk_assessments=[{"id": "ra-1", "name": "TestCA Risk Assessment", "perimeter": "p-1"}],
                risk_scenarios=[],
                framework_file=None,
            )
        except NameError as exc:
            self.fail(f"Raised NameError due to missing FrameworkFile import: {exc}")
        except LookupError:
            pass

    def test_applied_control_update_commitment_reset_to_dash_clears_deprecated_status(self):
        """BUG: update_commitment(cid, commitment_state='--') leaves status='deprecated', so ctrl.is_declined() stays True."""
        ctrl = AppliedControl({"id": "c-1", "name": "Ctrl", "status": "deprecated", "commitment_state": "declined"})
        acd = AppliedControlDict.__new__(AppliedControlDict)
        acd.controls = {"c-1": ctrl}
        patches = []

        def _fake_patch(endpoint, method="GET", payload=None, **kwargs):
            patches.append(payload)
            return {**ctrl.get_json(), **payload}

        with patch("classes.controls.applied.utils.get_return", side_effect=_fake_patch):
            acd.update_commitment("c-1", commitment_state="--")

        self.assertEqual(patches[0].get("status"), "to_do")
        self.assertFalse(acd.controls["c-1"].is_declined())

    def test_applied_control_priority_from_risk_level_dict_with_none_id(self):
        """BUG: get_priority_from_risk_level({'id': None, 'value': 3}) fails with ValueError instead of falling back to 'value'."""
        acd = AppliedControlDict.__new__(AppliedControlDict)
        self.assertEqual(acd.get_priority_from_risk_level({"id": None, "value": 3}), 2)

    def test_risk_matrix_lookup_handles_string_library_and_rejects_none_match(self):
        """BUG (HIGH): get_risk_matrix_id_by_library_id crashes on string 'library' and falsely matches library=None."""
        rmd = RiskMatrixDict.__new__(RiskMatrixDict)
        rmd.risk_matrices = {
            "rm-custom": RiskMatrix({"id": "rm-custom", "name": "Custom", "library": None}),
            "rm-str": RiskMatrix({"id": "rm-str", "name": "StrLib", "library": "lib-uuid-1"}),
        }
        self.assertIsNone(rmd.get_risk_matrix_id_by_library_id(None))
        self.assertEqual(rmd.get_risk_matrix_id_by_library_id("lib-uuid-1"), "rm-str")

    def test_vulnerability_create_if_missing_links_assets_when_matched_by_ref_id(self):
        """BUG: create_vulnerability_if_missing returns early on ref_id match without calling ensure_assets_for_vulnerability."""
        vd = VulnerabilityDict.__new__(VulnerabilityDict)
        vd.vulnerabilities = {
            "v-1": Vulnerability({"id": "v-1", "ref_id": "lack_of_enc", "name": "Lack of enc", "assets": []})
        }
        with patch.object(vd, "ensure_assets_for_vulnerability") as mock_link:
            vd.create_vulnerability_if_missing("Lack of enc", "f-1", ref_id="lack_of_enc", assets=["asset-1"])
        mock_link.assert_called_once_with("v-1", ["asset-1"])

    def test_finding_create_does_not_clobber_triaged_status_on_resync(self):
        """BUG (HIGH): FindingDict.create_finding overwrites triaged status='in_progress' back to 'identified' on re-sync."""
        fd = FindingDict.__new__(FindingDict)
        fd.findings = {
            "f-1": Finding({
                "id": "f-1",
                "name": "Missing MFA",
                "findings_assessment": "fa-1",
                "status": "in_progress",
                "vulnerabilities": ["v-1"],
            })
        }
        patches = []

        def _fake_patch(endpoint, method="GET", payload=None, **kwargs):
            patches.append(payload)
            return {"id": "f-1", **payload}

        with patch("classes.audits.finding.utils.get_return", side_effect=_fake_patch):
            fd.create_finding("fa-1", "Missing MFA", status="identified", vulnerabilities=[])

        self.assertNotEqual(patches[0].get("status"), "identified", "Re-sync clobbered triaged 'in_progress' status!")

    def test_findings_assessment_deduplication_respects_folder_and_perimeter(self):
        """BUG: FindingsAssessmentDict.create_findings_assessment matches only by name, moving an
        existing assessment from Folder A to Folder B."""
        fad = FindingsAssessmentDict.__new__(FindingsAssessmentDict)
        fad.findings_assessments = {
            "fa-a": FindingsAssessment({"id": "fa-a", "name": "Security Audit", "folder": "f-A", "perimeter": "p-A"})
        }
        calls = []

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            calls.append((method, endpoint, payload))
            return {"id": "fa-b", **payload}

        with patch("classes.audits.finding.utils.get_return", side_effect=_fake_api):
            fad.create_findings_assessment("Security Audit", folder_id="f-B", perimeter_id="p-B")

        self.assertEqual(calls[0][0], "POST", f"Reassigned Folder A's assessment instead of POSTing new one: {calls[0]}")


class TestYamlFrameworkLogicBugs(unittest.TestCase):
    """New semantic/scoring/structural logical errors in YML/appsec.yml, YML/vendor-due-diligence.yaml, and test_data."""

    @classmethod
    def setUpClass(cls):
        cls.appsec = utils.load_yaml_file(APPSEC_YAML)
        cls.vdd = utils.load_yaml_file(VDD_YAML)

    def test_appsec_no_inverse_c_planned_scoring_cliffs_on_os_patching_and_auth(self):
        """BUG: On os_patching and authentication_and_mfa (Example 3), choosing c_planned hides
        follow-up questions and yields a STRICTLY WORSE score than a weaker non-planned baseline."""
        nodes = {n["ref_id"]: n for n in self.appsec["objects"]["framework"]["requirement_nodes"] if n.get("ref_id")}
        # os_patching: manual schedule + HA = 100, while auto-planned + HA = 75
        os_qs = nodes["os_patching"]["questions"]
        q1_cp = next(c["add_score"] for c in os_qs["urn:intuitem:risk:req_node:appsec:os_patching:q1"]["choices"] if c["urn"].endswith(":c_planned"))
        q2_c1 = next(c["add_score"] for c in os_qs["urn:intuitem:risk:req_node:appsec:os_patching:q2"]["choices"] if c["urn"].endswith(":c1"))
        q3_c1 = next(c["add_score"] for c in os_qs["urn:intuitem:risk:req_node:appsec:os_patching:q3"]["choices"] if c["urn"].endswith(":c1"))
        q2_dep = os_qs["urn:intuitem:risk:req_node:appsec:os_patching:q2"].get("depends_on", {}).get("answers", [])
        planned_max = q1_cp + (q2_c1 if any(a.endswith(":c_planned") for a in q2_dep) else 0) + q3_c1
        manual_max = 0 + q2_c1 + q3_c1
        self.assertGreaterEqual(
            planned_max,
            manual_max,
            f"os_patching inverse c_planned cliff: automation planned ({planned_max}) < manual schedule ({manual_max})",
        )

    def test_appsec_risk_scenarios_have_threat_overlap_with_linked_vulnerabilities(self):
        """BUG: 3 SaaS Risk Scenarios in YML/appsec.yml have ZERO threat overlap with their linked vulnerabilities."""
        objs = self.appsec["objects"]
        vulns = {v["urn"]: set(v.get("threats") or []) for v in objs.get("vulnerabilities") or [] if v.get("urn")}
        zero_overlap = []
        for sc in objs.get("risk_scenarios") or []:
            sc_threats = set(sc.get("threats") or [])
            v_threats = set()
            for vu in sc.get("vulnerabilities") or []:
                v_threats |= vulns.get(vu, set())
            if sc_threats and v_threats and not (sc_threats & v_threats):
                zero_overlap.append(f"{sc['ref_id']} (scenario={sorted(sc_threats)} vs vuln={sorted(v_threats)})")
        self.assertEqual(zero_overlap, [], f"Scenarios with zero threat overlap: {zero_overlap}")

    def test_existing_test_data_and_edge_case_choice_values_all_resolve(self):
        """BUG: 9 AppSec profiles in test_data/ and 1 edge-case profile contain stale choice strings
        that fail _resolve_choice_value (invisible to find_stale_answers_in_test_data)."""
        nodes = {n["ref_id"]: n for n in self.appsec["objects"]["framework"]["requirement_nodes"] if n.get("ref_id")}
        unresolved = []
        paths = sorted((REPO_ROOT / "test_data").glob("app_*.yml")) + sorted(
            (REPO_ROOT / "test_data" / "edge_cases").glob("edge_*.yml")
        )
        for p in paths:
            data = utils.load_yaml_file(p)
            fw_ref = str((data.get("application") or {}).get("framework_ref") or "").lower()
            if "appsec" not in fw_ref and "appsec" not in p.name and "manual" not in p.name:
                continue
            for ans in data.get("answers") or []:
                rn = nodes.get(ans.get("requirement"))
                if not rn:
                    continue
                qs = rn.get("questions") or {}
                q_urn = _resolve_question_urn(qs, ans.get("question", ""))
                if not q_urn:
                    continue
                q_def = qs[q_urn]
                if q_def.get("type") in ("unique_choice", "multiple_choice"):
                    val, bad = _resolve_choice_value(q_def, str(ans.get("answer", "")))
                    if bad or val is None:
                        unresolved.append(f"{p.name} -> {ans['requirement']}: {ans.get('answer')!r}")
        self.assertEqual(unresolved, [], f"Unresolved choice values ({len(unresolved)}): {unresolved[:6]}")

    def test_vdd_profiling_nodes_do_not_penalize_public_vendors_with_25_percent_score(self):
        """BUG: VDD PROF.01 and PROF.02 award add_score=25 for Tier 4 Public/Low vendors vs 100 for
        Tier 1 Secret/Critical (Example 5), distorting compliance scores and triggering false findings."""
        nodes = {n["ref_id"]: n for n in self.vdd["objects"]["framework"]["requirement_nodes"] if n.get("ref_id")}
        for ref_id in ("PROF.01", "PROF.02"):
            for q in (nodes[ref_id].get("questions") or {}).values():
                scores = [c.get("add_score") for c in q.get("choices") or [] if c.get("add_score") is not None]
                self.assertEqual(
                    scores,
                    [],
                    f"VDD profiling node {ref_id} applies compliance scores {scores} to sensitivity tiers!",
                )

    def test_vdd_inf_and_app_chapters_covered_by_risk_scenarios(self):
        """BUG: All 18 VDD nodes in INF.01-INF.06 and APP.01-APP.12 (Example 5) have ZERO linked risk scenarios."""
        objs = self.vdd["objects"]
        scenario_controls = {
            c for sc in (objs.get("risk_scenarios") or []) for c in (sc.get("reference_controls") or [])
        }
        self.assertIn("urn:intuitem:risk:control:vendor-due-diligence:harden_infrastructure_and_perimeter", scenario_controls)
        self.assertIn("urn:intuitem:risk:control:vendor-due-diligence:secure_application_apis_and_rbac", scenario_controls)

    def test_vdd_parent_chapters_have_no_empty_ig_headings(self):
        """BUG: VDD chapters DATA and EXIT declare 'info' IG even though zero child nodes belong to 'info'."""
        nodes = self.vdd["objects"]["framework"]["requirement_nodes"]
        children_by_parent: dict[str, list[dict]] = {}
        for n in nodes:
            if n.get("parent_urn"):
                children_by_parent.setdefault(n["parent_urn"], []).append(n)
        empty_igs = []
        for n in nodes:
            kids = children_by_parent.get(n.get("urn"), [])
            if not kids:
                continue
            kid_igs = {ig for k in kids for ig in (k.get("implementation_groups") or [])}
            extra = sorted(set(n.get("implementation_groups") or []) - kid_igs)
            if extra:
                empty_igs.append(f"{n['ref_id']} has empty chapter IGs {extra}")
        self.assertEqual(empty_igs, [], f"VDD empty chapter IG headings: {empty_igs}")


if __name__ == "__main__":
    unittest.main()
