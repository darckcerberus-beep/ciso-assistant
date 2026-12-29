"""Automated Framework Consistency & Edge-Case Audit Test Suite.

Goes beyond basic schema/foreign-key integrity (`test_yaml_integrity.py`) to stress-test
AppSec (`YML/appsec.yml`), DPP (`YML/newDPP.yml`), and Vendor Due Diligence
(`YML/vendor-due-diligence.yaml`) for deeper semantic, scoring, scoping, and profile-drift
inconsistencies using both exhaustive graph checks and realistic edge-case profiles in
`test_data/edge_cases/`.

Usage:
    # Run as unittest (known framework inconsistencies are tracked via @expectedFailure)
    python3 -m unittest tests/test_framework_consistency_audit.py -v

    # Print a human-readable live inconsistency audit report
    python3 tests/test_framework_consistency_audit.py --report
"""

from pathlib import Path
import sys
import unittest
from typing import Any

from classes import utils
from classes.audits.implementation_groups import extract_design_controls_for_groups
from classes.integrations.answers_import import resolve_question_urn
from tests.test_application_scenarios import ApplicationRiskSimulator


REPO_ROOT = Path(__file__).resolve().parent.parent
EDGE_CASES_DIR = REPO_ROOT / "test_data" / "edge_cases"
APPSEC_YAML = REPO_ROOT / "YML" / "appsec.yml"
NEWDPP_YAML = REPO_ROOT / "YML" / "newDPP.yml"
VDD_YAML = REPO_ROOT / "YML" / "vendor-due-diligence.yaml"


def _scaled_likelihood(score: float) -> int:
    if score <= 0:
        return 4
    return min(4, max(1, 4 - (int(score) - 1) // 25))


def _load_fw(path: Path) -> dict[str, Any]:
    data = utils.load_yaml_file(path)
    objs = data.get("objects") or {}
    fw = objs.get("framework") or {}
    nodes = fw.get("requirement_nodes") or []
    return {
        "path": str(path),
        "version": data.get("version"),
        "data": data,
        "objs": objs,
        "fw": fw,
        "nodes": nodes,
        "nodes_by_urn": {n["urn"]: n for n in nodes if n.get("urn")},
        "nodes_by_ref": {n["ref_id"]: n for n in nodes if n.get("ref_id")},
        "scenarios": objs.get("risk_scenarios") or [],
        "vulns": {v["urn"]: v for v in (objs.get("vulnerabilities") or []) if v.get("urn")},
        "ref_ctrls": {c["urn"]: c for c in (objs.get("reference_controls") or []) if c.get("urn")},
    }


def find_parent_child_ig_mismatches(fw_info: dict[str, Any]) -> list[str]:
    """Return child nodes whose implementation_groups contain IGs missing from their parent node."""
    issues: list[str] = []
    by_urn = fw_info["nodes_by_urn"]
    for n in fw_info["nodes"]:
        p = by_urn.get(n.get("parent_urn"))
        if not p:
            continue
        missing = sorted(set(n.get("implementation_groups") or []) - set(p.get("implementation_groups") or []))
        if missing:
            issues.append(
                f"{n['ref_id']} declares IGs {missing} missing from parent '{p['ref_id']}' "
                f"({sorted(p.get('implementation_groups') or [])})"
            )
    return issues


def find_scenario_vs_req_node_control_mismatches(fw_info: dict[str, Any]) -> list[str]:
    """Return risk scenarios whose reference_controls diverge from their likelihood requirement node."""
    issues: list[str] = []
    by_urn = fw_info["nodes_by_urn"]
    for sc in fw_info["scenarios"]:
        rn = by_urn.get(sc.get("likelihood"))
        if not rn:
            continue
        sc_ctrls = {c.rsplit(":", 1)[-1] for c in (sc.get("reference_controls") or [])}
        rn_ctrls = {c.rsplit(":", 1)[-1] for c in (rn.get("reference_controls") or [])}
        if sc_ctrls != rn_ctrls:
            overlap = sc_ctrls & rn_ctrls
            tag = " [ZERO OVERLAP]" if not overlap else ""
            issues.append(
                f"{sc['ref_id']}{tag}: scenario={sorted(sc_ctrls)} != node({rn['ref_id']})={sorted(rn_ctrls)}"
            )
    return issues


def find_scenario_vs_vulnerability_control_mismatches(fw_info: dict[str, Any]) -> list[str]:
    """Return risk scenarios listing reference_controls absent from their linked vulnerabilities."""
    issues: list[str] = []
    vulns = fw_info["vulns"]
    for sc in fw_info["scenarios"]:
        sc_ctrls = set(sc.get("reference_controls") or [])
        v_ctrls: set[str] = set()
        for vu in sc.get("vulnerabilities") or []:
            v_ctrls.update((vulns.get(vu) or {}).get("reference_controls") or [])
        missing = sorted(c.rsplit(":", 1)[-1] for c in (sc_ctrls - v_ctrls))
        if missing:
            issues.append(f"{sc['ref_id']}: scenario controls {missing} missing from linked vulnerability controls")
    return issues


def find_c_planned_depends_on_cliffs(fw_info: dict[str, Any]) -> list[str]:
    """Return multi-question nodes where answering c_planned on parent q hides follow-up q and drops to L4."""
    issues: list[str] = []
    for n in fw_info["nodes"]:
        if not n.get("assessable"):
            continue
        qs = n.get("questions") or {}
        if len(qs) < 2:
            continue
        for q_urn, q_def in qs.items():
            dep = q_def.get("depends_on") or {}
            pq_urn = dep.get("question")
            if not pq_urn or pq_urn not in qs:
                continue
            pq_choices = {c["urn"].rsplit(":", 1)[-1]: c for c in (qs[pq_urn].get("choices") or [])}
            dep_sufs = {a.rsplit(":", 1)[-1] for a in (dep.get("answers") or [])}
            if "c_planned" in pq_choices and "c1" in dep_sufs and "c_planned" not in dep_sufs:
                p_score = pq_choices["c_planned"].get("add_score") or 0
                c_max = max((c.get("add_score") or 0) for c in (q_def.get("choices") or []))
                issues.append(
                    f"{n['ref_id']}: {pq_urn.rsplit(':', 1)[-1]}=c_planned ({p_score} pts) hides "
                    f"{q_urn.rsplit(':', 1)[-1]} ({c_max} pts) -> score={p_score}% (L{_scaled_likelihood(p_score)})"
                )
    return issues


def find_missing_c_planned_on_non_gating_questions(fw_info: dict[str, Any]) -> list[str]:
    """Return assessable security non-gating scoring questions that omit a c_planned choice."""
    profiling_refs = {
        "application_lifecycle",
        "application_description",
        "stakeholder_identification",
        "data_classification",
        "availability_classification",
        "design_hosting",
        "hosting",
    }
    # Factual / binary / vendor-state questions on production apps where a
    # "planned for rollout" / "in progress" choice does not make sense.
    factual_binary_questions = {
        "vendor_secure_development:q1",
        "cots_deployment_hardening:q2",
        "os_patching:q3",
        "software_patchability_and_obsolescence:q1",
        "software_patchability_and_obsolescence:q2",
        "software_patchability_and_obsolescence:q3",
        "saas_pci_dss:q2",
    }
    issues: list[str] = []
    for n in fw_info["nodes"]:
        if not n.get("assessable") or n.get("ref_id") in profiling_refs:
            continue
        qs = n.get("questions") or {}
        for q_urn, q_def in qs.items():
            if q_def.get("type", "unique_choice") == "text":
                continue
            choices = q_def.get("choices") or []
            if not any(c.get("add_score") is not None for c in choices):
                continue
            q_short = f"{n['ref_id']}:{q_urn.rsplit(':', 1)[-1]}"
            sufs = {c["urn"].rsplit(":", 1)[-1] for c in choices}
            if q_short in factual_binary_questions:
                if "c_planned" in sufs:
                    issues.append(f"{q_short} is a factual/binary question and must not have a c_planned choice")
                continue
            if "c_planned" in sufs:
                continue
            # Ignore pure binary gating questions (2 choices: 100 vs 0, where another question depends on it)
            is_gating = len(choices) == 2 and sorted((c.get("add_score") or 0) for c in choices) == [0, 100] and any(
                (other.get("depends_on") or {}).get("question") == q_urn
                for other_u, other in qs.items()
                if other_u != q_urn
            )
            if is_gating:
                continue
            issues.append(f"{q_short} lacks a c_planned choice")
    return issues


def find_stale_answers_in_test_data(fw_info: dict[str, Any], test_data_dir: Path | None = None) -> list[str]:
    """Return unresolved requirement/question references across AppSec test_data profiles."""
    target_dir = test_data_dir or (REPO_ROOT / "test_data")
    by_ref = fw_info["nodes_by_ref"]
    issues: list[str] = []
    for yml_path in sorted(target_dir.glob("app_*.yml")):
        data = utils.load_yaml_file(yml_path)
        app = data.get("application") or {}
        fw_ref = str(app.get("framework") or app.get("framework_ref") or "").lower()
        if "appsec" not in fw_ref and "appsec" not in yml_path.name and "manual" not in yml_path.name:
            continue
        for ans in data.get("answers") or []:
            req_ref = ans.get("requirement")
            q_text = ans.get("question")
            rn = by_ref.get(req_ref)
            if not rn:
                issues.append(f"{yml_path.name}: missing requirement '{req_ref}'")
                continue
            if not resolve_question_urn(q_text, rn.get("questions") or {}):
                issues.append(f"{yml_path.name}: unresolved question on '{req_ref}' -> '{str(q_text)[:60]}'")
    return issues


class TestFrameworkConsistencyAudit(unittest.TestCase):
    """Deep consistency, scoring-reachability, control-scoping, and edge-case profile audit tests."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.appsec = _load_fw(APPSEC_YAML)
        cls.newdpp = _load_fw(NEWDPP_YAML)
        cls.vdd = _load_fw(VDD_YAML)

    # -----------------------------------------------------------------------
    # A. Passing Structural & Mathematical Invariants (Regression Guards)
    # -----------------------------------------------------------------------

    def test_all_scoring_branches_reachable_and_never_overshoot_100(self):
        """Exhaustively verify every valid depends_on branch in AppSec, DPP, and VDD reaches 100 and never overshoots."""
        for fw_info in (self.appsec, self.newdpp, self.vdd):
            with self.subTest(framework=Path(fw_info["path"]).name):
                for n in fw_info["nodes"]:
                    qs = n.get("questions") or {}
                    q_items = [
                        (u, d) for u, d in qs.items()
                        if d.get("type", "unique_choice") != "text"
                    ]
                    if not q_items or len(q_items) > 8:
                        continue
                    if not any(
                        any(c.get("add_score") is not None for c in d.get("choices", []))
                        for _, d in q_items
                    ):
                        continue

                    max_score = -1
                    overshoots: list[int] = []

                    def dfs(idx: int, chosen: dict[str, Any]):
                        nonlocal max_score
                        if idx == len(q_items):
                            s = sum((v[1].get("add_score") or 0) for v in chosen.values() if v is not None)
                            if s > max_score:
                                max_score = s
                            if s > 100:
                                overshoots.append(s)
                            return
                        u, d = q_items[idx]
                        dep = d.get("depends_on")
                        active = True
                        if dep:
                            pq = chosen.get(dep["question"])
                            if pq is None or pq[1]["urn"] not in dep.get("answers", []):
                                active = False
                        if not active:
                            chosen[u] = None
                            dfs(idx + 1, chosen)
                            del chosen[u]
                        else:
                            for c in d.get("choices", []):
                                chosen[u] = (u, c)
                                dfs(idx + 1, chosen)
                            del chosen[u]

                    dfs(0, {})
                    self.assertEqual(
                        overshoots,
                        [],
                        f"{n['ref_id']} has valid answer branch(es) exceeding 100 pts: {overshoots[:3]}",
                    )
                    self.assertEqual(
                        max_score,
                        100,
                        f"{n['ref_id']} max reachable score is {max_score} (expected 100)",
                    )

    def test_implementation_group_dependencies_match_actual_choices_verbatim(self):
        """Every implementation_groups_dependencies rule must point to a real question, choice URN, and verbatim choice text."""
        all_qs = {}
        for n in self.appsec["nodes"]:
            all_qs.update(n.get("questions") or {})
        for dep in self.appsec["fw"].get("implementation_groups_dependencies") or []:
            q_urn = dep["question_urn"]
            self.assertIn(q_urn, all_qs, f"Missing dependency question_urn {q_urn}")
            choices_by_urn = {c["urn"]: c["value"] for c in all_qs[q_urn].get("choices", [])}
            c_urn = dep["choice_urn"]
            self.assertIn(c_urn, choices_by_urn, f"Missing dependency choice_urn {c_urn}")
            self.assertEqual(
                dep["choice_value"],
                choices_by_urn[c_urn],
                f"Choice text drift on {c_urn}",
            )

    def test_c_planned_weights_are_half_of_c1(self):
        """Every c_planned choice paired with a positive c1 choice must award ~50% (45%-55%) of c1 points."""
        for n in self.appsec["nodes"]:
            for q_urn, q_def in (n.get("questions") or {}).items():
                by_suf = {c["urn"].rsplit(":", 1)[-1]: c for c in (q_def.get("choices") or [])}
                if "c_planned" in by_suf and "c1" in by_suf:
                    c1_s = by_suf["c1"].get("add_score")
                    cp_s = by_suf["c_planned"].get("add_score")
                    if isinstance(c1_s, (int, float)) and isinstance(cp_s, (int, float)) and c1_s > 0:
                        ratio = cp_s / c1_s
                        self.assertTrue(
                            0.45 <= ratio <= 0.55,
                            f"{q_urn}: c_planned ({cp_s}) is not ~50% of c1 ({c1_s}) (ratio={ratio:.2f})",
                        )

    def test_edge_case_profiles_resolve_100_percent_and_simulate_accurately(self):
        """All 5 edge-case profiles in test_data/edge_cases/ must have zero stale refs and match simulated scores."""
        edge_files = sorted(EDGE_CASES_DIR.glob("edge_*.yml"))
        self.assertEqual(len(edge_files), 5, "Expected 5 edge-case profiles under test_data/edge_cases/")

        sim = ApplicationRiskSimulator(str(APPSEC_YAML))
        by_ref = self.appsec["nodes_by_ref"]

        for yml_path in edge_files:
            with self.subTest(profile=yml_path.name):
                data = utils.load_yaml_file(yml_path)
                for ans in data.get("answers") or []:
                    req_ref = ans["requirement"]
                    self.assertIn(req_ref, by_ref, f"{yml_path.name}: unknown requirement '{req_ref}'")
                    q_urn = resolve_question_urn(ans["question"], by_ref[req_ref].get("questions") or {})
                    self.assertIsNotNone(
                        q_urn,
                        f"{yml_path.name}: failed to resolve question '{ans['question']}' on '{req_ref}'",
                    )

                sim_res = sim.evaluate_from_file(str(yml_path))
                exp_eval = data.get("expected_evaluation") or {}
                self.assertEqual(sim_res["impact_level"], exp_eval["impact_level"])
                if "availability_impact" in exp_eval:
                    self.assertEqual(sim_res["availability_impact"], exp_eval["availability_impact"])

                for exp_sc in data.get("expected_risk_scenarios") or []:
                    sc_name = exp_sc["scenario"]
                    self.assertIn(sc_name, sim_res["scenarios"], f"Missing scenario '{sc_name}' in {yml_path.name}")
                    actual = sim_res["scenarios"][sc_name]
                    self.assertEqual(actual["likelihood_score"], exp_sc["likelihood_score"], f"Score mismatch on {sc_name}")
                    self.assertEqual(actual["scaled_likelihood"], exp_sc["scaled_likelihood"], f"Likelihood mismatch on {sc_name}")
                    self.assertEqual(actual["scaled_impact"], exp_sc["scaled_impact"], f"Impact mismatch on {sc_name}")

    # -----------------------------------------------------------------------
    # B. Permanent Consistency Regression Guards (All 12 Fixed Inconsistencies)
    # -----------------------------------------------------------------------

    def test_appsec_parent_child_ig_consistency(self):
        """GUARD #1: Every AppSec parent chapter must include all IGs declared on its child nodes."""
        issues = find_parent_child_ig_mismatches(self.appsec)
        self.assertEqual(issues, [], "AppSec parent-child IG mismatches:\n  - " + "\n  - ".join(issues))

    def test_vdd_parent_child_ig_consistency(self):
        """GUARD #2: Every VDD parent chapter must include all IGs declared on its child nodes."""
        issues = find_parent_child_ig_mismatches(self.vdd)
        self.assertEqual(issues, [], f"VDD parent-child IG mismatches ({len(issues)}):\n  - " + "\n  - ".join(issues[:10]))

    def test_scenario_vs_requirement_node_control_consistency(self):
        """GUARD #3: Every AppSec Risk Scenario's reference_controls must match its likelihood RequirementNode."""
        issues = find_scenario_vs_req_node_control_mismatches(self.appsec)
        self.assertEqual(issues, [], "Scenario vs ReqNode control mismatches:\n  - " + "\n  - ".join(issues))

    def test_scenario_vs_vulnerability_control_consistency(self):
        """GUARD #4: Every AppSec Risk Scenario's reference_controls must be covered by its linked vulnerabilities."""
        issues = find_scenario_vs_vulnerability_control_mismatches(self.appsec)
        self.assertEqual(issues, [], "Scenario vs Vulnerability control mismatches:\n  - " + "\n  - ".join(issues))

    def test_no_self_hosted_controls_leaked_into_saas_design_checklists(self):
        """GUARD #5: Self-hosted controls (Cloudflare WAF, Pentest, Backup/DR, TLS, SIEM) must never leak into SaaS SbD checklists."""
        self_hosted_only = {
            "api_security_and_rate_limiting",  # Cloudflare reverse proxy WAF
            "regular_penetration_testing",     # Self-hosted internet-facing pentest
            "backup_and_disaster_recovery",    # Self-hosted infra backups
            "encrypt_data_in_transit",         # Self-hosted infra TLS
            "centralized_security_logging",    # Self-hosted infra SIEM
        }
        leaks: list[str] = []
        for label, cert in [("SaaS Certified", "Yes - Certified"), ("SaaS Uncertified", "No - Not certified")]:
            ext = extract_design_controls_for_groups(
                "appsec",
                answers={"application_lifecycle": {"q1": "To be built"}, "design_hosting": {"q1": "SaaS", "q3": cert}},
                yaml_path=str(APPSEC_YAML),
            )
            for ctrl in ext["controls"]:
                if ctrl["ref_id"] in self_hosted_only:
                    leaks.append(f"{label}: '{ctrl['ref_id']}' leaked via {ctrl['requirement_ref_ids']}")
        self.assertEqual(leaks, [], "Self-hosted controls leaked into SaaS checklists:\n  - " + "\n  - ".join(leaks))

    def test_no_internet_facing_controls_leaked_into_internal_design_checklists(self):
        """GUARD #6: 'regular_penetration_testing' must never leak onto Internal-Only Custom, COTS/ESB, or WFH/Contractor apps."""
        leaks: list[str] = []
        for label, model, exposure in [
            ("Internal Custom", "Custom software", "Internal network / M2M systems only"),
            ("Internal COTS (ESB)", "Bought software", "Internal network / M2M systems only"),
            ("WFH/Contractor COTS", "Bought software", "Internal users (incl. work-from-home)"),
        ]:
            ext = extract_design_controls_for_groups(
                "appsec",
                answers={"application_lifecycle": {"q1": "To be built"}, "design_hosting": {"q1": model, "q2": exposure}},
                yaml_path=str(APPSEC_YAML),
            )
            for ctrl in ext["controls"]:
                if ctrl["ref_id"] == "regular_penetration_testing":
                    leaks.append(f"{label}: 'regular_penetration_testing' leaked via {ctrl['requirement_ref_ids']}")
        self.assertEqual(leaks, [], "Internet-facing pentest control leaked into internal apps:\n  - " + "\n  - ".join(leaks))

    def test_no_c_planned_depends_on_scoring_cliffs(self):
        """GUARD #7: No node may hide follow-up questions when parent is answered c_planned."""
        issues = find_c_planned_depends_on_cliffs(self.appsec)
        self.assertEqual(issues, [], "c_planned depends_on scoring cliffs:\n  - " + "\n  - ".join(issues))

    def test_all_non_gating_questions_have_c_planned(self):
        """GUARD #8: Every non-gating technical/contractual question in AppSec must provide a c_planned choice."""
        issues = find_missing_c_planned_on_non_gating_questions(self.appsec)
        self.assertEqual(issues, [], "Non-gating questions missing c_planned:\n  - " + "\n  - ".join(issues))

    def test_dual_audience_exposure_supported_via_multiple_choice_in_hosting_q2(self):
        """GUARD #9: hosting:q2 & design_hosting:q2 must support multiple_choice so dual Public + WFH/Contractor apps trigger both tracks."""
        h_q2 = self.appsec["nodes_by_ref"]["hosting"]["questions"]["urn:intuitem:risk:req_node:appsec:hosting:q2"]
        dh_q2 = self.appsec["nodes_by_ref"]["design_hosting"]["questions"]["urn:intuitem:risk:req_node:appsec:design_hosting:q2"]
        self.assertEqual(h_q2.get("type"), "multiple_choice")
        self.assertEqual(dh_q2.get("type"), "multiple_choice")

        ext = extract_design_controls_for_groups(
            "appsec",
            answers={
                "application_lifecycle": {"q1": "To be built"},
                "design_hosting": {
                    "q1": "Custom software",
                    "q2": [
                        "Public / External users (B2C customers, B2B partners, or public APIs) — Internet-facing",
                        "Internal users (incl. work-from-home) and/or outsourced contractors (e.g. accounting, call centers) — Internet-exposed",
                    ],
                },
            },
            yaml_path=str(APPSEC_YAML),
        )
        igs = set(ext["implementation_groups"])
        self.assertIn("internet_facing", igs)
        self.assertIn("internal_internet_exposed", igs)
        ctrl_refs = {c["ref_id"] for c in ext["controls"]}
        self.assertIn("api_security_and_rate_limiting", ctrl_refs)
        self.assertIn("azure_app_proxy_or_vpn", ctrl_refs)

    def test_vdd_no_scoring_overshoot_above_100(self):
        """GUARD #12: No VDD requirement node may overshoot 100 pts (PROF.00 = 4x25 = 100)."""
        overshoot_nodes: list[str] = []
        for n in self.vdd["nodes"]:
            qs = n.get("questions") or {}
            q_items = [(u, d) for u, d in qs.items() if d.get("type", "unique_choice") != "text"]
            if not q_items or len(q_items) > 8:
                continue
            max_sum = sum(
                max(((c.get("add_score") or 0) for c in (d.get("choices") or [])), default=0)
                for _, d in q_items
            )
            if max_sum > 100:
                overshoot_nodes.append(f"{n['ref_id']} (max sum = {max_sum} pts > 100)")
        self.assertEqual(overshoot_nodes, [], "VDD nodes overshooting 100 pts:\n  - " + "\n  - ".join(overshoot_nodes))

    def test_availability_impact_on_mission_critical_obsolete_storefront(self):
        """GUARD #10: Unpatchable EOL software on a 24x7 public storefront must inherit Availability Impact 4."""
        sim = ApplicationRiskSimulator(str(APPSEC_YAML))
        res = sim.evaluate_from_file(str(EDGE_CASES_DIR / "edge_public_storefront_critical_avail_dual_audience.yml"))
        eol_sc = res["scenarios"]["Exploitation of obsolete or unpatchable software components"]
        self.assertEqual(eol_sc["scaled_impact"], 4)

    def test_zero_stale_answers_in_existing_test_data_profiles(self):
        """GUARD #11: All existing AppSec test_data/*.yml profiles must resolve 100% of requirement/question references."""
        issues = find_stale_answers_in_test_data(self.appsec)
        self.assertEqual(
            issues,
            [],
            f"Found {len(issues)} stale answer reference(s) across test_data/*.yml:\n  - " + "\n  - ".join(issues[:12]),
        )


def print_audit_report() -> None:
    """Print a structured console report of all live framework inconsistencies."""
    appsec = _load_fw(APPSEC_YAML)
    vdd = _load_fw(VDD_YAML)
    sections = [
        ("1. AppSec Parent-Child IG Mismatches", find_parent_child_ig_mismatches(appsec)),
        ("2. VDD Parent-Child IG Mismatches", find_parent_child_ig_mismatches(vdd)),
        ("3. AppSec Scenario vs RequirementNode Control Mismatches", find_scenario_vs_req_node_control_mismatches(appsec)),
        ("4. AppSec Scenario vs Vulnerability Control Mismatches", find_scenario_vs_vulnerability_control_mismatches(appsec)),
        ("5. AppSec c_planned depends_on Scoring Cliffs", find_c_planned_depends_on_cliffs(appsec)),
        ("6. AppSec Non-Gating Questions Missing c_planned", find_missing_c_planned_on_non_gating_questions(appsec)),
        ("7. Stale Answer References in test_data/*.yml", find_stale_answers_in_test_data(appsec)),
    ]
    print("=" * 80)
    print(f"FRAMEWORK CONSISTENCY AUDIT REPORT (AppSec v{appsec['version']}, VDD v{vdd['version']})")
    print("=" * 80)
    total = 0
    for title, items in sections:
        total += len(items)
        print(f"\n[{len(items)}] {title}")
        for item in items:
            print(f"  - {item}")
    print("\n" + "=" * 80)
    print(f"TOTAL DETECTED INCONSISTENCIES: {total}")
    print("=" * 80)


if __name__ == "__main__":
    if "--report" in sys.argv:
        print_audit_report()
    else:
        unittest.main()
