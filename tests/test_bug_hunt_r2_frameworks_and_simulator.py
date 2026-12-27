"""Round 2 Bug-Hunt Test Suite 3: YAML Frameworks, Profiles & Offline-vs-Live Simulator Parity.

Covers concrete, empirically reproduced Round 2 bugs across:
- tests/test_application_scenarios.py (ApplicationRiskSimulator — also used in production by ExamplesManager)
- classes/audits/compliance.py & requirement_assessment.py (not_applicable handling, findings vulns/threats, criticality)
- YML/appsec.yml, YML/vendor-due-diligence.yaml, YML/newDPP.yml, YML/recyf.yml, YML/nist-cst-2.0.yaml
- test_data/*.yml, test_data/edge_cases/*.yml, test_data/bug_hunt_examples/*.yml

Every bug-reproduction test asserts the **correct expected behavior** and is marked
``@unittest.expectedFailure`` so zero false positives can slip through.
"""

from __future__ import annotations

from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch
import yaml

from classes import utils
from classes.audits.compliance import ComplianceAssessment, ComplianceAssessmentDict
from classes.audits.requirement_assessment import RequirementAssessment, RequirementAssessmentDict
from classes.integrations.answers_import import _resolve_choice_value, _resolve_question_urn
from tests.test_application_scenarios import ApplicationRiskSimulator

REPO_ROOT = Path(__file__).resolve().parent.parent
APPSEC_YAML = REPO_ROOT / "YML" / "appsec.yml"
VDD_YAML = REPO_ROOT / "YML" / "vendor-due-diligence.yaml"
DPP_YAML = REPO_ROOT / "YML" / "newDPP.yml"
RECYF_YAML = REPO_ROOT / "YML" / "recyf.yml"
NIST_CSF_YAML = REPO_ROOT / "YML" / "nist-cst-2.0.yaml"
R2_EXAMPLES_DIR = REPO_ROOT / "test_data" / "bug_hunt_examples_r2"


class TestSimulatorVsLiveParityBugsR2(unittest.TestCase):
    """Verified Round 2 bugs in ApplicationRiskSimulator and live compliance/findings parity."""

    @unittest.expectedFailure
    def test_simulator_load_answers_from_file_supports_yaml_list_multiple_choice(self):
        """BUG (CRITICAL): ApplicationRiskSimulator.load_answers_from_file calls row.get('answer', '').strip(),
        crashing with AttributeError on YAML list multiple_choice answers (Example R2-4)."""
        sim = ApplicationRiskSimulator(str(APPSEC_YAML))
        res = sim.evaluate_from_file(str(R2_EXAMPLES_DIR / "example_r2_simulator_live_parity_and_lists.yml"))
        self.assertEqual(res["confidentiality_impact"], 4)

    @unittest.expectedFailure
    def test_simulator_build_mock_ras_marks_zero_score_answers_non_compliant_not_unassessed(self):
        """BUG (CRITICAL): build_mock_requirement_assessments sets result='not_assessed' for all
        score==0 answered requirements, diverging from live ComplianceAssessmentDict.create_risk_assessments."""
        sim = ApplicationRiskSimulator(str(APPSEC_YAML))
        ras = sim.build_mock_requirement_assessments(str(REPO_ROOT / "test_data" / "app_appsec_vulnerable_legacy.yml"))
        dit_ra = next(r for r in ras if r.get_requirement_ref_id() == "data_in_transit")
        self.assertEqual(dit_ra.get_score(), 0)
        self.assertFalse(
            dit_ra.is_unassessed_result(),
            f"0-score answered requirement was marked result={dit_ra.get_result()!r} (unassessed)!",
        )

    @unittest.expectedFailure
    def test_not_applicable_requirement_does_not_generate_l4_risk_scenario(self):
        """BUG (HIGH): Neither RequirementAssessment.is_unassessed_result() nor ApplicationRiskSimulator
        skips result='not_applicable', generating L4 Critical risk scenarios for N/A requirements."""
        sim = ApplicationRiskSimulator(str(APPSEC_YAML))
        ra_dc = RequirementAssessment({
            "id": "ra-dc",
            "requirement": {
                "ref_id": "data_classification",
                "urn": "urn:intuitem:risk:req_node:appsec:data_classification",
            },
            "answers": {
                "urn:intuitem:risk:req_node:appsec:data_classification:q1":
                    "urn:intuitem:risk:req_node:appsec:data_classification:q1:c4",
            },
            "result": "compliant",
        })
        ra_na = RequirementAssessment({
            "id": "ra-dit",
            "requirement": {
                "ref_id": "data_in_transit",
                "urn": "urn:intuitem:risk:req_node:appsec:data_in_transit",
            },
            "answers": {
                "urn:intuitem:risk:req_node:appsec:data_in_transit:q1":
                    "urn:intuitem:risk:req_node:appsec:data_in_transit:q1:c2",
            },
            "score": 0,
            "result": "not_applicable",
        })
        res = sim.evaluate_from_requirement_assessments([ra_dc, ra_na])
        self.assertEqual(
            res["scenarios"],
            {},
            f"Generated risk scenario(s) for a not_applicable requirement: {list(res['scenarios'])}",
        )

    @unittest.expectedFailure
    def test_simulator_does_not_substring_match_bare_no_to_compliant_sso_choice(self):
        """BUG (HIGH): ApplicationRiskSimulator raw substring matching matches answer 'No' against
        authentication_and_mfa:q1:c1 ('...with no local accounts'), awarding score 100!"""
        sim = ApplicationRiskSimulator(str(APPSEC_YAML))
        # Use a temp in-memory single-row evaluation via evaluate_from_file on a minimal answer list
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as tf:
            yaml.safe_dump({
                "application": {"name": "Test-No", "framework": "appsec"},
                "answers": [
                    {"requirement": "authentication_and_mfa", "question": "How do users authenticate to the application?", "answer": "No", "result": "non_compliant"},
                ],
            }, tf)
            tmp_path = Path(tf.name)
        try:
            res = sim.evaluate_from_file(str(tmp_path))
        finally:
            tmp_path.unlink(missing_ok=True)
        self.assertNotEqual(
            res["requirement_scores"].get("authentication_and_mfa"),
            100,
            "Answering 'No' misfired into c1 ('...with no local accounts') and scored 100!",
        )

    @unittest.expectedFailure
    def test_simulator_gdpr_fallback_checks_q3_and_rounds_float_scores(self):
        """BUG (HIGH): evaluate_from_requirement_assessments checks (:q4 or :q2) instead of :q3 for GDPR
        and truncates float score 75.8 to 75 (L2) instead of rounding to 76 (L1)."""
        sim = ApplicationRiskSimulator(str(APPSEC_YAML))
        ra_dc = RequirementAssessment({
            "id": "ra-dc",
            "requirement": {"ref_id": "data_classification", "urn": "urn:intuitem:risk:req_node:appsec:data_classification"},
            "answers": {
                "urn:intuitem:risk:req_node:appsec:data_classification:q1": "urn:intuitem:risk:req_node:appsec:data_classification:q1:c1",
                "urn:intuitem:risk:req_node:appsec:data_classification:q2": "urn:intuitem:risk:req_node:appsec:data_classification:q2:c1",
                "urn:intuitem:risk:req_node:appsec:data_classification:q3": "urn:intuitem:risk:req_node:appsec:data_classification:q3:c4",
                "urn:intuitem:risk:req_node:appsec:data_classification:q4": "urn:intuitem:risk:req_node:appsec:data_classification:q4:c3",
            },
            "result": "compliant",
        })
        ra_dit = RequirementAssessment({
            "id": "ra-dit",
            "requirement": {"ref_id": "data_in_transit", "urn": "urn:intuitem:risk:req_node:appsec:data_in_transit"},
            "answers": {"urn:intuitem:risk:req_node:appsec:data_in_transit:q1": "urn:intuitem:risk:req_node:appsec:data_in_transit:q1:c1"},
            "score": 75.8,
            "result": "partially_compliant",
        })
        res = sim.evaluate_from_requirement_assessments([ra_dc, ra_dit])
        self.assertEqual(res["confidentiality_impact"], 4)
        sc = next(iter(res["scenarios"].values()))
        self.assertEqual(sc["scaled_likelihood"], 1, "75.8 truncated to 75 (L2) instead of rounding to 76 (L1)!")

    @unittest.expectedFailure
    def test_requirement_assessment_dict_update_asset_criticality_uses_derive_confidentiality(self):
        """BUG (HIGH): RequirementAssessmentDict.update_asset_criticality bypasses derive_confidentiality_impact(),
        overwriting Secret (3) down to Public (0) when q3='No personal data' iterates after q1='Secret'."""
        rad = RequirementAssessmentDict.__new__(RequirementAssessmentDict)
        ra = RequirementAssessment({
            "id": "ra-dc",
            "requirement": {"ref_id": "data_classification", "urn": "urn:intuitem:risk:req_node:appsec:data_classification"},
            "answers": {
                "urn:intuitem:risk:req_node:appsec:data_classification:q1": "urn:intuitem:risk:req_node:appsec:data_classification:q1:c4",
                "urn:intuitem:risk:req_node:appsec:data_classification:q2": "urn:intuitem:risk:req_node:appsec:data_classification:q2:c4",
                "urn:intuitem:risk:req_node:appsec:data_classification:q3": "urn:intuitem:risk:req_node:appsec:data_classification:q3:c1",
            },
            "assets": ["asset-1"],
        })
        rad.requirement_assessments = {"ra-dc": ra}

        recorded = []
        mock_ad = MagicMock()
        mock_ad.update_asset_criticality.side_effect = lambda aid, crit, val: recorded.append((aid, crit, val))

        crit_map = {
            "confidentiality": {
                "urn:intuitem:risk:req_node:appsec:data_classification:q1:c4": 3,
                "urn:intuitem:risk:req_node:appsec:data_classification:q2:c4": 3,
                "urn:intuitem:risk:req_node:appsec:data_classification:q3:c1": 0,
            },
            "quantity_multiplier": {},
        }
        rad.update_asset_criticality(crit_map, mock_ad)
        final_conf = [val for _, crit, val in recorded if crit == "confidentiality"][-1]
        self.assertEqual(final_conf, 3, f"Overwrote Secret (3) down to {final_conf} via last-question-wins loop!")

    @unittest.expectedFailure
    def test_create_findings_assessments_links_vulnerabilities_and_threats_for_appsec(self):
        """BUG (HIGH): ComplianceAssessmentDict.create_findings_assessments only reads requirement_node['vulnerabilities'],
        which is absent on all 65 appsec.yml nodes -> attaches ZERO vulnerabilities & threats to all AppSec findings."""
        from classes.core.framework import LibraryFile
        cad = ComplianceAssessmentDict.__new__(ComplianceAssessmentDict)
        ca = ComplianceAssessment.__new__(ComplianceAssessment)
        ca.compliance_assessment_json = {
            "id": "ca-1",
            "name": "Audit App1",
            "folder": {"id": "f-1"},
            "perimeter": {"id": "p-1"},
            "assets": ["a-1"],
        }
        cad.compliance_assessments = {"ca-1": ca}
        ra = RequirementAssessment({
            "id": "ra-dit",
            "compliance_assessment": "ca-1",
            "requirement": {
                "ref_id": "data_in_transit",
                "urn": "urn:intuitem:risk:req_node:appsec:data_in_transit",
                "name": "Encryption in transit",
            },
            "answers": {
                "urn:intuitem:risk:req_node:appsec:data_in_transit:q1":
                    "urn:intuitem:risk:req_node:appsec:data_in_transit:q1:c2",
            },
            "score": 0,
            "result": "non_compliant",
        })
        rad = MagicMock(get_requirement_assessments=MagicMock(return_value={"ra-dit": ra}))

        created_findings = []
        mock_fad = MagicMock()
        mock_fad.create_findings_assessment.return_value = {"id": "fa-1"}
        mock_fd = MagicMock()
        mock_fd.create_finding.side_effect = lambda **kw: created_findings.append(kw) or {"id": "find-1"}
        mock_vd = MagicMock(get_id_by_urn=MagicMock(return_value="v-uuid-1"), get_vulnerability_id_for_asset=MagicMock(return_value="v-uuid-1"))
        mock_td = MagicMock(get_id_by_urn=MagicMock(return_value="t-uuid-1"))
        fw_file = LibraryFile(str(APPSEC_YAML))

        cad.create_findings_assessments(
            mock_fad,
            mock_fd,
            requirement_assessment_dict=rad,
            vulnerability_dict=mock_vd,
            threat_dict=mock_td,
            framework_file=fw_file,
            compliance_assessment_id="ca-1",
        )
        self.assertEqual(len(created_findings), 1)
        self.assertTrue(created_findings[0].get("vulnerabilities"), "AppSec finding created with empty vulnerabilities=[]!")


class TestYamlFrameworkLogicBugsR2(unittest.TestCase):
    """Verified Round 2 bugs across YML/appsec.yml, vendor-due-diligence.yaml, newDPP.yml, recyf.yml, nist-cst-2.0.yaml."""

    @classmethod
    def setUpClass(cls):
        cls.appsec = utils.load_yaml_file(str(APPSEC_YAML))
        cls.vdd = utils.load_yaml_file(str(VDD_YAML))
        cls.dpp = utils.load_yaml_file(str(DPP_YAML))
        cls.recyf = utils.load_yaml_file(str(RECYF_YAML))
        cls.nist = utils.load_yaml_file(str(NIST_CSF_YAML))

    @unittest.expectedFailure
    def test_appsec_authentication_and_mfa_no_c_planned_inversion(self):
        """BUG (HIGH): On authentication_and_mfa, local auth + password policy + MFA scores 60,
        while planning SSO (q1=c_planned) hides q2/q3 and drops score to 50 (and unauthenticated c_planned=50 > Hybrid SSO=40)."""
        nodes = {n["ref_id"]: n for n in self.appsec["objects"]["framework"]["requirement_nodes"] if n.get("ref_id")}
        qs = nodes["authentication_and_mfa"]["questions"]
        q1_choices = {c["urn"].rsplit(":", 1)[-1]: c["add_score"] for c in qs["urn:intuitem:risk:req_node:appsec:authentication_and_mfa:q1"]["choices"]}
        q2_dep = qs["urn:intuitem:risk:req_node:appsec:authentication_and_mfa:q2"]["depends_on"]["answers"]
        q3_dep = qs["urn:intuitem:risk:req_node:appsec:authentication_and_mfa:q3"]["depends_on"]["answers"]
        q2_max = max(c["add_score"] for c in qs["urn:intuitem:risk:req_node:appsec:authentication_and_mfa:q2"]["choices"])
        q3_max = max(c["add_score"] for c in qs["urn:intuitem:risk:req_node:appsec:authentication_and_mfa:q3"]["choices"])

        planned_max = q1_choices["c_planned"] + (q2_max if any(a.endswith(":c_planned") for a in q2_dep) else 0) + (q3_max if any(a.endswith(":c_planned") for a in q3_dep) else 0)
        local_with_mfa = q1_choices["c3"] + q2_max + q3_max
        self.assertGreaterEqual(planned_max, local_with_mfa, f"SSO planned ({planned_max}) < local auth + pwd + MFA ({local_with_mfa})")
        self.assertLessEqual(q1_choices["c_planned"], q1_choices["c2"], f"Bare planned SSO ({q1_choices['c_planned']}) > active Hybrid SSO ({q1_choices['c2']})")

    @unittest.expectedFailure
    def test_appsec_os_patching_planned_automation_scores_strictly_below_100(self):
        """BUG (HIGH): os_patching q1=c_planned (20) + q2=c1 (20) + q3=c1 (60) == 100 (same as fully automated)."""
        nodes = {n["ref_id"]: n for n in self.appsec["objects"]["framework"]["requirement_nodes"] if n.get("ref_id")}
        qs = nodes["os_patching"]["questions"]
        q1_cp = next(c["add_score"] for c in qs["urn:intuitem:risk:req_node:appsec:os_patching:q1"]["choices"] if c["urn"].endswith(":c_planned"))
        q2_c1 = next(c["add_score"] for c in qs["urn:intuitem:risk:req_node:appsec:os_patching:q2"]["choices"] if c["urn"].endswith(":c1"))
        q3_c1 = next(c["add_score"] for c in qs["urn:intuitem:risk:req_node:appsec:os_patching:q3"]["choices"] if c["urn"].endswith(":c1"))
        self.assertLess(q1_cp + q2_c1 + q3_c1, 100, "Planned OS patching automation scored 100/100 (identical to fully automated)!")

    @unittest.expectedFailure
    def test_appsec_backup_q2_depends_on_has_explicit_condition_and_m2m_q3_depends_on_q2(self):
        """BUG (MEDIUM): backup_and_disaster_recovery:q2 omits condition:'any', and m2m_api_authentication:q3
        depends on q1:c2 instead of q2 in [c1, c_planned], letting unsupported M2M platforms score +60."""
        nodes = {n["ref_id"]: n for n in self.appsec["objects"]["framework"]["requirement_nodes"] if n.get("ref_id")}
        bdr_dep = nodes["backup_and_disaster_recovery"]["questions"]["urn:intuitem:risk:req_node:appsec:backup_and_disaster_recovery:q2"]["depends_on"]
        self.assertEqual(bdr_dep.get("condition"), "any")

        m2m_q3_dep = nodes["m2m_api_authentication"]["questions"]["urn:intuitem:risk:req_node:appsec:m2m_api_authentication:q3"]["depends_on"]
        self.assertTrue(m2m_q3_dep["question"].endswith(":q2"), f"m2m q3 depends on {m2m_q3_dep['question']} instead of q2!")

    @unittest.expectedFailure
    def test_appsec_cots_scenario_has_threat_overlap_with_contractual_gap_and_vuln_controls_match(self):
        """BUG (MEDIUM/LOW): cots_misconfiguration_or_eol_exploitation has 0 threat overlap with contractual_gap,
        and inadequate_resilience_backup has mismatched associated_controls vs reference_controls."""
        objs = self.appsec["objects"]
        vulns = {v["urn"]: v for v in objs["vulnerabilities"]}
        sc = next(s for s in objs["risk_scenarios"] if s["ref_id"] == "cots_misconfiguration_or_eol_exploitation")
        cg_threats = set(vulns["urn:intuitem:risk:vulnerability:appsec:contractual_gap"]["threats"])
        self.assertTrue(set(sc["threats"]) & cg_threats, "Zero threat overlap between cots_misconfiguration_or_eol_exploitation and contractual_gap!")

        irb = vulns["urn:intuitem:risk:vulnerability:appsec:inadequate_resilience_backup"]
        self.assertEqual(set(irb["associated_controls"]), set(irb["reference_controls"]))

    @unittest.expectedFailure
    def test_vdd_cloud_infra_includes_encryption_tenant_isolation_and_exit_controls_and_has_test_metadata(self):
        """BUG (HIGH/MEDIUM): VDD IaaS/PaaS (cloud_infra) is omitted from DATA.02..04, APP.03..04, EXIT.01..03,
        and vendor-due-diligence.yaml lacks test_metadata."""
        self.assertIn("test_metadata", self.vdd)
        nodes = {n["ref_id"]: n for n in self.vdd["objects"]["framework"]["requirement_nodes"] if n.get("ref_id")}
        for ref in ("DATA.03", "APP.03", "APP.04", "EXIT.02"):
            igs = set(nodes[ref].get("implementation_groups") or [])
            self.assertIn("cloud_infra", igs, f"VDD node {ref} omits 'cloud_infra' IG (only has {sorted(igs)})!")

    @unittest.expectedFailure
    def test_newdpp_has_no_orphaned_vulnerabilities_and_explicit_yes_scores(self):
        """BUG (MEDIUM): newDPP.yml defines orphaned lack_of_data_classification vulnerability and
        omits add_score/compute_result on non_prod_data/data_exchange 'Yes' choices."""
        objs = self.dpp["objects"]
        referenced_vulns = set()
        for sc in objs.get("risk_scenarios") or []:
            referenced_vulns.update(sc.get("vulnerabilities") or [])
        for rn in objs["framework"]["requirement_nodes"]:
            referenced_vulns.update(rn.get("vulnerabilities") or [])
        self.assertIn("urn:intuitem:risk:vulnerability:mls:lack_of_data_classification", referenced_vulns)

        nodes = {n["ref_id"]: n for n in objs["framework"]["requirement_nodes"] if n.get("ref_id")}
        np_q0_yes = next(c for c in nodes["non_prod_data"]["questions"]["urn:intuitem:risk:req_node:mls:non_prod_data:question:0"]["choices"] if c["value"].startswith("Yes"))
        self.assertIn("add_score", np_q0_yes)
        self.assertIn("compute_result", np_q0_yes)

    @unittest.expectedFailure
    def test_recyf_parent_nodes_have_igs_and_partial_choices_do_not_compute_compliant(self):
        """BUG (MEDIUM): YML/recyf.yml omits implementation_groups on all 34 parent nodes and sets
        compute_result: true on all 91 partial (add_score: 50) choices, hiding gaps from findings."""
        nodes = self.recyf["objects"]["framework"]["requirement_nodes"]
        parents_missing_ig = [n["ref_id"] for n in nodes if not n.get("assessable") and not n.get("implementation_groups")]
        self.assertEqual(parents_missing_ig, [], f"{len(parents_missing_ig)} parent nodes missing implementation_groups!")

        partial_marked_compliant = []
        for n in nodes:
            for q_urn, q in (n.get("questions") or {}).items():
                for c in q.get("choices") or []:
                    if c.get("add_score") == 50 and c.get("compute_result") is True:
                        partial_marked_compliant.append(c["urn"])
        self.assertEqual(partial_marked_compliant, [], f"{len(partial_marked_compliant)} partial choices have compute_result: true!")

    @unittest.expectedFailure
    def test_nist_csf_score_1_french_translation_does_not_paste_score_2_text(self):
        """BUG (LOW): YML/nist-cst-2.0.yaml Score 1 French translation erroneously appends Score 2's definition."""
        fr_desc = self.nist["objects"]["framework"]["scores_definition"][0]["translations"]["fr"]["description"]
        self.assertNotIn("approuvées par la direction", fr_desc)


class TestProfileConsistencyBugsR2(unittest.TestCase):
    """Verified Round 2 inconsistencies in test_data/, edge_cases/, and bug_hunt_examples/."""

    @unittest.expectedFailure
    def test_saas_uncertified_profiles_do_not_double_count_saas_logging_to_200(self):
        """BUG (HIGH): app_appsec_saas_uncertified.yml and app_manual_saas_uncertified.yml contain a removed
        48h question under saas_logging_and_incidents, double-counting likelihood_score=200 (vs expected 100)."""
        sim = ApplicationRiskSimulator(str(APPSEC_YAML))
        for fname in ("app_appsec_saas_uncertified.yml", "app_manual_saas_uncertified.yml"):
            res = sim.evaluate_from_file(str(REPO_ROOT / "test_data" / fname))
            score = res["requirement_scores"].get("saas_logging_and_incidents")
            self.assertLessEqual(score, 100, f"{fname} double-counted saas_logging_and_incidents to {score}!")

    @unittest.expectedFailure
    def test_six_appsec_profiles_expected_os_patching_likelihood_score_matches_actual_80(self):
        """BUG (HIGH): 6 AppSec/Manual profiles still list expected likelihood_score=100 for os_patching
        while actual evaluated score is 80."""
        sim = ApplicationRiskSimulator(str(APPSEC_YAML))
        p = REPO_ROOT / "test_data" / "app_appsec_cots_internal.yml"
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        res = sim.evaluate_from_file(str(p))
        exp = next(s for s in doc["expected_risk_scenarios"] if s["likelihood_requirement"] == "os_patching")
        self.assertEqual(res["requirement_scores"]["os_patching"], exp["likelihood_score"])

    @unittest.expectedFailure
    def test_vdd_profiles_have_no_out_of_scope_ig_answers_or_contradictory_results(self):
        """BUG (MEDIUM): vendor_ai_transcription answers 10 software_dev nodes with q4='No', and
        vendor_shadow_payroll answers 4 ai_service nodes with q2='No' + marks 'Yes' answers partially_compliant."""
        payroll = yaml.safe_load((REPO_ROOT / "test_data" / "vendor_shadow_payroll.yml").read_text(encoding="utf-8"))
        ai_rows = [a for a in payroll["answers"] if str(a.get("requirement", "")).startswith("AI.")]
        self.assertEqual(ai_rows, [], "vendor_shadow_payroll answered AI.* nodes despite PROF.00:q2='No'!")
        bad_yes = [a["requirement"] for a in payroll["answers"] if a.get("answer") == "Yes" and a.get("result") == "partially_compliant"]
        self.assertEqual(bad_yes, [], f"Contradictory result='partially_compliant' on answer='Yes': {bad_yes}")

    @unittest.expectedFailure
    def test_round1_bug_hunt_examples_all_questions_and_choices_resolve(self):
        """BUG (HIGH): 3 Round 1 bug_hunt_examples contain paraphrased question/choice texts that fail resolution."""
        appsec_nodes = {n["ref_id"]: n for n in utils.load_yaml_file(str(APPSEC_YAML))["objects"]["framework"]["requirement_nodes"] if n.get("ref_id")}
        vdd_nodes = {n["ref_id"]: n for n in utils.load_yaml_file(str(VDD_YAML))["objects"]["framework"]["requirement_nodes"] if n.get("ref_id")}

        unresolved = []
        checks = [
            (REPO_ROOT / "test_data" / "bug_hunt_examples" / "example_vdd_iaas_public_critical_avail.yml", vdd_nodes),
            (REPO_ROOT / "test_data" / "bug_hunt_examples" / "example_planned_remediation_cliffs_and_findings.yml", appsec_nodes),
            (REPO_ROOT / "test_data" / "bug_hunt_examples" / "example_saas_uncertified_new_design_ai.yml", appsec_nodes),
        ]
        for path, nodes in checks:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
            for row in doc.get("answers") or []:
                req = row["requirement"]
                qs = (nodes.get(req) or {}).get("questions") or {}
                q_urn = _resolve_question_urn(qs, row.get("question", ""))
                if not q_urn:
                    unresolved.append(f"{path.name}:{req}:question")
                    continue
                q_def = qs[q_urn]
                if q_def.get("choices"):
                    val, bad = _resolve_choice_value(q_def, row.get("answer"))
                    if bad or not val:
                        unresolved.append(f"{path.name}:{req}:choice={row.get('answer')!r}")
        self.assertEqual(unresolved, [], f"Unresolved items in bug_hunt_examples: {unresolved}")


if __name__ == "__main__":
    unittest.main()
