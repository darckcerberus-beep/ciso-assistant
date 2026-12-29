"""Framework and application independent integration test suite for risk scenario evaluation.

Tests relational integrity, schema consistency, and risk scenario derivation dynamically:
1. Framework Integrity & Consistency:
   - Validates schema, foreign keys, risk matrix dimensions, and criticality mappings
     against each framework's embedded test_metadata in YML/*.
2. Application Scenario Evaluation Consistency:
   - Evaluates each application profile against its associated framework.
   - Validates computed impact levels, scenario counts, likelihoods, matrix risks,
     and control priorities against expected_evaluation and expected_risk_scenarios in test_data/*.
   - Validates that evaluating live RequirementAssessment objects yields identical results.
"""

from pathlib import Path
import unittest
import yaml

from classes import utils
from classes.audits.requirement_assessment import RequirementAssessment
from classes.controls.applied import AppliedControlDict
from classes.examples_manager import FRAMEWORK_CATALOG
from classes.integrations.answers_import import (
    _resolve_choice_value,
    read_answers_file,
    resolve_question_urn,
)


class ApplicationRiskSimulator:
    """Simulates compliance questionnaire scoring and risk scenario derivation."""

    def __init__(self, framework_yaml_path="YML/newDPP.yml"):
        self.framework_yaml_path = Path(framework_yaml_path)
        self.framework_data = utils.load_yaml_file(self.framework_yaml_path)

        self.req_nodes = {
            rn.get("ref_id"): rn
            for rn in self.framework_data["objects"]["framework"]["requirement_nodes"]
        }
        self.req_nodes_by_urn = {
            rn.get("urn"): rn
            for rn in self.framework_data["objects"]["framework"]["requirement_nodes"]
        }
        self.risk_scenarios = self.framework_data["objects"]["risk_scenarios"]
        self.risk_matrix = self.framework_data["objects"]["risk_matrix"][0]
        self.criticality_mapping = self.framework_data.get("criticality_mapping", {})
        self.test_metadata = self.framework_data.get("test_metadata", {})
        self.applied_control_dict = AppliedControlDict.__new__(AppliedControlDict)

    def load_answers_from_file(self, file_path):
        """Read YAML answers profile into a dictionary grouped by requirement ref_id."""
        answers_by_req = {}
        rows = read_answers_file(file_path)
        for row in rows:
            raw_req = row.get("requirement", "")
            req = raw_req.strip() if isinstance(raw_req, str) else str(raw_req or "").strip()
            raw_q = row.get("question", "")
            question = raw_q.strip() if isinstance(raw_q, str) else str(raw_q or "").strip()
            raw_ans = row.get("answer", "")
            if isinstance(raw_ans, str):
                answer = raw_ans.strip()
            elif isinstance(raw_ans, (list, tuple)):
                answer = [
                    item.strip() if isinstance(item, str) else item
                    for item in raw_ans
                    if item is not None
                ]
            elif raw_ans is None:
                answer = ""
            else:
                answer = raw_ans
            item = {"question": question, "answer": answer}
            if row.get("result") is not None:
                item["result"] = str(row.get("result")).strip()
            if req not in answers_by_req:
                answers_by_req[req] = []
            answers_by_req[req].append(item)
        return answers_by_req

    @staticmethod
    def _match_choice_urns(q_def, raw_answer):
        """Resolve choice URN(s) safely without raw substring false positives."""
        choices = q_def.get("choices", []) or []
        if not choices:
            return []
        resolved, unresolved = _resolve_choice_value(q_def, raw_answer)
        if not unresolved and resolved:
            return resolved if isinstance(resolved, list) else [resolved]
        # Fallback: exact URN / value match only (never raw substring `ans in c_val`)
        candidates = raw_answer if isinstance(raw_answer, (list, tuple)) else [raw_answer]
        matched = []
        for cand in candidates:
            if cand is None:
                continue
            cand_norm = (
                ("yes" if cand else "no")
                if isinstance(cand, bool)
                else str(cand).strip().lower()
            )
            if not cand_norm:
                continue
            for choice in choices:
                c_val = str(choice.get("value", "")).strip().lower()
                c_urn = str(choice.get("urn", "")).strip().lower()
                if c_val == cand_norm or c_urn == cand_norm:
                    matched.append(choice.get("urn"))
                    break
        return matched

    def build_mock_requirement_assessments(self, yml_path_or_dict):
        """Construct RequirementAssessment objects from a YAML application profile's answers."""
        if isinstance(yml_path_or_dict, (str, Path)):
            with open(yml_path_or_dict, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
        else:
            data = yml_path_or_dict

        answers_by_req = {}
        for a in data.get("answers", []):
            req = a.get("requirement")
            if req:
                answers_by_req.setdefault(req, []).append(a)

        ras = []
        for idx, (req_ref, ans_list) in enumerate(answers_by_req.items(), 1):
            rn = self.req_nodes.get(req_ref) or self.req_nodes_by_urn.get(req_ref)
            if not rn:
                for cand in self.req_nodes.values():
                    if cand.get("ref_id", "").lower() == req_ref.lower():
                        rn = cand
                        break

            rn_urn = rn.get("urn") if rn else f"urn:mock:{req_ref}"
            rn_ref_id = rn.get("ref_id") if rn else req_ref
            q_dict = rn.get("questions", {}) if rn else {}

            answers_dict = {}
            total_score = 0
            has_score = False
            seen_q_urns = set()
            explicit_result = None

            for a in ans_list:
                raw_ans = a.get("answer", "")
                raw_q = a.get("question", "")
                q_text = raw_q.strip() if isinstance(raw_q, str) else str(raw_q or "").strip()
                if a.get("result"):
                    explicit_result = str(a.get("result")).strip().lower()

                matched_urn = resolve_question_urn(q_text, q_dict)
                if matched_urn and matched_urn not in seen_q_urns:
                    seen_q_urns.add(matched_urn)
                    q_def = q_dict[matched_urn]
                    q_type = q_def.get("type")
                    choices_by_urn = {c.get("urn"): c for c in q_def.get("choices", []) or []}
                    if q_def.get("choices"):
                        matched_urns = self._match_choice_urns(q_def, raw_ans)
                        if matched_urns:
                            answers_dict[matched_urn] = (
                                matched_urns if q_type == "multiple_choice" else matched_urns[0]
                            )
                            for c_urn in matched_urns:
                                add_score = (choices_by_urn.get(c_urn) or {}).get("add_score")
                                if add_score is not None:
                                    total_score += int(add_score)
                                    has_score = True
                    elif raw_ans not in (None, ""):
                        answers_dict[matched_urn] = raw_ans

            clamped_score = min(100, max(0, total_score)) if has_score else 0
            if not answers_dict:
                res_status = "not_assessed"
            elif total_score > 0 or not has_score:
                res_status = "compliant"
            else:
                res_status = "non_compliant"

            ras.append(RequirementAssessment({
                "id": f"ra-{idx}",
                "requirement": {"ref_id": rn_ref_id, "urn": rn_urn},
                "answers": answers_dict,
                "score": clamped_score,
                "result": res_status,
            }))
        return ras

    def evaluate_application(self, source):
        """Evaluate an application from a YAML file path or live RequirementAssessment objects."""
        if isinstance(source, (list, tuple, dict)):
            items = list(source.values()) if isinstance(source, dict) else list(source)
            return self.evaluate_from_requirement_assessments(items)
        return self.evaluate_from_file(source)

    def evaluate_from_requirement_assessments(self, req_assessments):
        """Evaluate dynamic risk scenarios directly from a collection of RequirementAssessment objects."""
        scores = {}
        answers_present_by_urn = set()
        answers_present_by_ref = set()
        conf_node_ref = self.test_metadata.get("classification_node_ref")
        avail_node_ref = self.test_metadata.get("availability_node_ref")
        integ_node_ref = self.test_metadata.get("integrity_node_ref")
        data_class_choice_urn = None
        data_impact_choice_urn = None
        data_aggregation_choice_urn = None
        data_personal_choice_urn = None
        data_qty_choice_urn = None
        data_avail_choice_urn = None
        data_integ_choice_urn = None

        confidentiality_map = self.criticality_mapping.get("confidentiality", {})
        quantity_multiplier_map = self.criticality_mapping.get("quantity_multiplier", {})
        availability_map = self.criticality_mapping.get("availability", {})
        integrity_map = self.criticality_mapping.get("integrity", {})

        conf_node_ref = self.test_metadata.get("classification_node_ref")
        avail_node_ref = self.test_metadata.get("availability_node_ref")
        integ_node_ref = self.test_metadata.get("integrity_node_ref")

        for ra in req_assessments:
            urn = ra.get_urn() if hasattr(ra, "get_urn") else (ra.get("urn") if isinstance(ra, dict) else None)
            req_json = ra.get_requirement_json() if hasattr(ra, "get_requirement_json") else ra
            rn_ref = None
            if isinstance(req_json, dict):
                req_obj = req_json.get("requirement")
                if isinstance(req_obj, dict):
                    rn_ref = req_obj.get("ref_id")
                    if not urn:
                        urn = req_obj.get("urn")
            if not rn_ref and urn:
                rn_ref = urn.rsplit(":", 1)[-1]

            raw_result = (
                ra.get_assessment_results()
                if hasattr(ra, "get_assessment_results")
                else (ra.get("result") if isinstance(ra, dict) else "")
            )
            if isinstance(raw_result, str) and raw_result.strip().lower() in ("not_applicable", "n/a", "na"):
                continue

            answers_dict = ra.get_answers() if hasattr(ra, "get_answers") else (ra.get("answers") if isinstance(ra, dict) else {})
            has_answers = (
                ra.has_selected_answer()
                if hasattr(ra, "has_selected_answer")
                else (isinstance(answers_dict, dict) and any(v is not None for v in answers_dict.values()))
            )

            if not has_answers or not answers_dict:
                continue

            if urn:
                answers_present_by_urn.add(urn)
                answers_present_by_urn.add(urn.lower())
            if rn_ref:
                answers_present_by_ref.add(rn_ref)
                answers_present_by_ref.add(rn_ref.lower())

            # Check for data / vendor classification (confidentiality & GDPR)
            is_conf_node = (
                rn_ref in (conf_node_ref, "data_classification", "PROF.01", "vendor_classification")
                or (urn and any(k in urn.lower() for k in ["data_classification", "vendor_classification", "prof.01"]))
            )
            if is_conf_node and answers_dict:
                is_4q = (
                    any(":q3" in str(k) for k in confidentiality_map.keys())
                    or any(":q4" in str(k) for k in quantity_multiplier_map.keys())
                    or any(":q4" in str(k) or ":q4" in str(v) for k, v in answers_dict.items())
                )
                for q_key, a_val in answers_dict.items():
                    q_str = str(q_key)
                    a_str = str(a_val)
                    if a_str in quantity_multiplier_map:
                        data_qty_choice_urn = a_val
                    elif is_4q and (":q4" in a_str or ":q4" in q_str):
                        data_qty_choice_urn = a_val
                    elif not is_4q and (":q3" in a_str or ":q3" in q_str):
                        data_qty_choice_urn = a_val
                    elif is_4q and (":q3" in a_str or ":q3" in q_str):
                        data_personal_choice_urn = a_val
                    elif is_4q and (":q2" in a_str or ":q2" in q_str):
                        data_impact_choice_urn = a_val
                    elif not is_4q and (":q2" in a_str or ":q2" in q_str):
                        data_personal_choice_urn = a_val
                    elif a_str in confidentiality_map or ":q1" in a_str or ":q1" in q_str:
                        data_class_choice_urn = a_val

            # Check for availability classification (appsec availability_classification or vendor_availability / PROF.02)
            is_avail_node = (
                rn_ref in (avail_node_ref, "availability_classification", "vendor_availability", "PROF.02")
                or (urn and any(k in urn.lower() for k in ["availability_classification", "vendor_availability", "prof.02"]))
            )
            if is_avail_node and answers_dict:
                for a_val in answers_dict.values():
                    if a_val:
                        data_avail_choice_urn = a_val
                        break

            # Check for data integrity
            is_integ_node = (
                rn_ref in (integ_node_ref, "integrity_classification")
                or (urn and "integrity_classification" in urn.lower())
            )
            if is_integ_node and answers_dict:
                for a_val in answers_dict.values():
                    if a_val:
                        data_integ_choice_urn = a_val
                        break

            # Score calculation
            score_val = ra.get_score() if hasattr(ra, "get_score") else (ra.get("score") if isinstance(ra, dict) else None)
            if score_val is not None and score_val != "":
                try:
                    num_score = int(round(float(score_val)))
                    if urn:
                        scores[urn] = num_score
                    if rn_ref:
                        scores[rn_ref] = num_score
                        scores[rn_ref.lower()] = num_score
                    continue
                except (ValueError, TypeError):
                    pass

            rn = self.req_nodes_by_urn.get(urn) or self.req_nodes.get(rn_ref)
            if not rn and rn_ref:
                for cand in self.req_nodes.values():
                    if cand.get("ref_id", "").lower() == rn_ref.lower():
                        rn = cand
                        break
            if rn:
                total_score = 0
                questions_dict = rn.get("questions", {})
                for q_urn, choice_urn in answers_dict.items():
                    q_def = questions_dict.get(q_urn, {})
                    for choice in q_def.get("choices", []):
                        if choice.get("urn") == choice_urn or choice.get("value") == choice_urn:
                            add_score = choice.get("add_score")
                            if add_score is not None:
                                total_score += int(add_score)
                            break
                if urn:
                    scores[urn] = total_score
                if rn_ref:
                    scores[rn_ref] = total_score
                    scores[rn_ref.lower()] = total_score

        # Determine Impact Levels
        qty_multiplier = 1.0
        if data_qty_choice_urn:
            if data_qty_choice_urn in quantity_multiplier_map:
                qty_multiplier = float(quantity_multiplier_map[data_qty_choice_urn])
            else:
                for k, v in quantity_multiplier_map.items():
                    if k in str(data_qty_choice_urn) or str(data_qty_choice_urn).lower() in k.lower():
                        qty_multiplier = float(v)
                        break

        # Matrix / Cumulative calculation for business classification
        d_val = None
        if data_class_choice_urn:
            if data_class_choice_urn in confidentiality_map:
                d_val = confidentiality_map[data_class_choice_urn]
            else:
                for k, v in confidentiality_map.items():
                    if ":q1" in k and (k in str(data_class_choice_urn) or str(data_class_choice_urn).lower() in k.lower()):
                        d_val = v
                        break

        i_val = None
        if data_impact_choice_urn:
            if data_impact_choice_urn in confidentiality_map:
                i_val = confidentiality_map[data_impact_choice_urn]
            else:
                for k, v in confidentiality_map.items():
                    if ":q2" in k and (k in str(data_impact_choice_urn) or str(data_impact_choice_urn).lower() in k.lower()):
                        i_val = v
                        break

        MATRIX = [
            [0, 0, 1, 2],  # D=0 (Public)
            [0, 1, 2, 3],  # D=1 (Internal)
            [1, 2, 2, 3],  # D=2 (Confidential)
            [2, 2, 3, 3],  # D=3 (Secret)
        ]

        if d_val is not None and i_val is not None:
            d = min(3, max(0, d_val))
            i = min(3, max(0, i_val))
            derived_business_conf = MATRIX[d][i]
        elif d_val is not None:
            derived_business_conf = d_val
        elif i_val is not None:
            derived_business_conf = i_val
        else:
            derived_business_conf = 0

        q1_impact = derived_business_conf + 1

        gdpr_impact = 0
        if data_personal_choice_urn:
            q2_val = None
            if data_personal_choice_urn in confidentiality_map:
                q2_val = confidentiality_map[data_personal_choice_urn]
            else:
                for k, v in confidentiality_map.items():
                    if (":q3" in k or ":q2" in k or ":q4" in k) and (k in str(data_personal_choice_urn) or str(data_personal_choice_urn).lower() in k.lower()):
                        q2_val = v
                        break
            if q2_val is not None and q2_val > 0:
                base_gdpr = q2_val + 1
                gdpr_impact = min(4, max(1, round(base_gdpr * qty_multiplier)))

        conf_impact = max(q1_impact, gdpr_impact)

        avail_impact = conf_impact
        if data_avail_choice_urn and availability_map:
            if data_avail_choice_urn in availability_map:
                avail_impact = availability_map[data_avail_choice_urn] + 1
            else:
                for k, v in availability_map.items():
                    if k in str(data_avail_choice_urn) or str(data_avail_choice_urn).lower() in k.lower():
                        avail_impact = v + 1
                        break

        integ_impact = conf_impact
        if data_integ_choice_urn and integrity_map:
            if data_integ_choice_urn in integrity_map:
                integ_impact = integrity_map[data_integ_choice_urn] + 1
            else:
                for k, v in integrity_map.items():
                    if k in str(data_integ_choice_urn) or str(data_integ_choice_urn).lower() in k.lower():
                        integ_impact = v + 1
                        break

        # Evaluate each Risk Scenario
        scenario_results = {}
        for scenario in self.risk_scenarios:
            sc_name = scenario.get("name")
            likelihood_urn = scenario.get("likelihood")
            impact_urn = scenario.get("impact")

            rn = self.req_nodes_by_urn.get(likelihood_urn)
            lh_ref_id = rn.get("ref_id") if rn else (likelihood_urn.rsplit(":", 1)[-1] if likelihood_urn else None)

            lh_present = (
                likelihood_urn in answers_present_by_urn
                or (likelihood_urn and likelihood_urn.lower() in answers_present_by_urn)
                or lh_ref_id in answers_present_by_ref
                or (lh_ref_id and lh_ref_id.lower() in answers_present_by_ref)
            )
            if not lh_present:
                continue

            is_avail_impact = (
                impact_urn and ("vendor_availability" in impact_urn.lower() or "availability" in impact_urn.lower())
            )
            sc_impact = avail_impact if is_avail_impact else conf_impact

            impact_present = False
            if is_avail_impact:
                impact_present = (
                    (avail_node_ref and (avail_node_ref in answers_present_by_ref or avail_node_ref.lower() in answers_present_by_ref))
                    or "availability_classification" in answers_present_by_ref
                    or "vendor_availability" in answers_present_by_ref
                    or "prof.02" in answers_present_by_ref
                    or (impact_urn and (impact_urn in answers_present_by_urn or impact_urn.lower() in answers_present_by_urn))
                    # Backward compatibility: fall back to data_classification when availability node is unanswered
                    or "data_classification" in answers_present_by_ref
                )
            else:
                impact_present = (
                    "data_classification" in answers_present_by_ref
                    or "vendor_classification" in answers_present_by_ref
                    or "prof.01" in answers_present_by_ref
                    or (impact_urn and (impact_urn in answers_present_by_urn or impact_urn.lower() in answers_present_by_urn))
                )

            if not impact_present:
                continue

            lh_score = scores.get(likelihood_urn, scores.get(lh_ref_id, scores.get(lh_ref_id.lower() if lh_ref_id else None, 0)))
            scaled_score = max(0, min(100, int(lh_score)))
            scaled_likelihood = min(4, max(1, 4 - ((scaled_score - 1) // 25)))

            proba_idx = scaled_likelihood - 1
            impact_idx = sc_impact - 1
            risk_grid = self.risk_matrix["grid"]
            matrix_risk_id = risk_grid[proba_idx][impact_idx]
            risk_level_1_based = matrix_risk_id + 1
            control_priority = self.applied_control_dict.get_priority_from_risk_level(risk_level_1_based)

            scenario_results[sc_name] = {
                "likelihood_score": lh_score,
                "scaled_likelihood": scaled_likelihood,
                "scaled_impact": sc_impact,
                "matrix_risk_id": matrix_risk_id,
                "risk_level_1_based": risk_level_1_based,
                "control_priority": control_priority,
            }

        return {
            "impact_level": conf_impact,
            "confidentiality_impact": conf_impact,
            "availability_impact": avail_impact,
            "integrity_impact": integ_impact,
            "requirement_scores": scores,
            "scenarios": scenario_results,
        }

    def evaluate_from_file(self, file_path):
        """Evaluate an application YAML file and return computed scores and scenarios."""
        answers_by_req = self.load_answers_from_file(file_path)

        scores = {}
        confidentiality_map = self.criticality_mapping.get("confidentiality", {})
        quantity_multiplier_map = self.criticality_mapping.get("quantity_multiplier", {})
        availability_map = self.criticality_mapping.get("availability", {})
        integrity_map = self.criticality_mapping.get("integrity", {})
        conf_node_ref = self.test_metadata.get("classification_node_ref")
        avail_node_ref = self.test_metadata.get("availability_node_ref")
        integ_node_ref = self.test_metadata.get("integrity_node_ref")
        data_class_choice_urn = None
        data_impact_choice_urn = None
        data_aggregation_choice_urn = None
        data_personal_choice_urn = None
        data_qty_choice_urn = None
        data_avail_choice_urn = None
        data_integ_choice_urn = None

        for req_id, answers in answers_by_req.items():
            req_id_clean = req_id.strip()
            req_id_lower = req_id_clean.lower()
            rn = self.req_nodes.get(req_id_clean) or self.req_nodes_by_urn.get(req_id_clean)
            if not rn:
                for node in self.req_nodes.values():
                    if (
                        node.get("ref_id", "").lower() == req_id_lower
                        or node.get("urn", "").lower() == req_id_lower
                        or req_id_lower in node.get("urn", "").lower()
                    ):
                        rn = node
                        break
            if not rn:
                continue

            is_conf_node = (
                req_id_clean in (conf_node_ref, "data_classification", "PROF.01", "vendor_classification")
                or (rn and any(k in rn.get("urn", "").lower() for k in ["data_classification", "vendor_classification", "prof.01"]))
            )
            is_avail_node = (
                req_id_clean in (avail_node_ref, "availability_classification", "vendor_availability", "PROF.02")
                or (rn and any(k in rn.get("urn", "").lower() for k in ["availability_classification", "vendor_availability", "prof.02"]))
            )
            is_integ_node = (
                req_id_clean in (integ_node_ref, "integrity_classification")
                or (rn and "integrity_classification" in rn.get("urn", "").lower())
            )

            questions_dict = rn.get("questions", {})
            total_score = 0
            seen_q_urns = set()

            for ans_item in answers:
                q_text = str(ans_item.get("question", "")).strip()
                raw_ans = ans_item.get("answer", "")

                matched_urn = resolve_question_urn(q_text, questions_dict)
                if matched_urn and matched_urn not in seen_q_urns:
                    seen_q_urns.add(matched_urn)
                    q_def = questions_dict[matched_urn]
                    choices_by_urn = {c.get("urn"): c for c in q_def.get("choices", []) or []}
                    matched_urns = self._match_choice_urns(q_def, raw_ans)
                    for c_real_urn in matched_urns:
                        choice = choices_by_urn.get(c_real_urn) or {}
                        add_score = choice.get("add_score")
                        if add_score is not None:
                            total_score += int(add_score)

                        if is_conf_node:
                            is_4q = (
                                any(":q3" in str(k) for k in confidentiality_map.keys())
                                or any(":q4" in str(k) for k in quantity_multiplier_map.keys())
                            )
                            if c_real_urn in quantity_multiplier_map or (is_4q and (":q4" in c_real_urn or ":q4" in matched_urn)) or (not is_4q and (":q3" in c_real_urn or ":q3" in matched_urn)):
                                data_qty_choice_urn = c_real_urn
                            elif is_4q and (":q3" in c_real_urn or ":q3" in matched_urn):
                                data_personal_choice_urn = c_real_urn
                            elif is_4q and (":q2" in c_real_urn or ":q2" in matched_urn):
                                data_impact_choice_urn = c_real_urn
                            elif not is_4q and (":q2" in c_real_urn or ":q2" in matched_urn):
                                data_personal_choice_urn = c_real_urn
                            elif c_real_urn in confidentiality_map or ":q1" in c_real_urn or ":q1" in matched_urn:
                                data_class_choice_urn = c_real_urn
                        elif is_avail_node or c_real_urn in availability_map:
                            data_avail_choice_urn = c_real_urn
                        elif is_integ_node or c_real_urn in integrity_map:
                            data_integ_choice_urn = c_real_urn

            total_score = min(100, max(0, total_score))
            node_ref = rn.get("ref_id")
            node_urn = rn.get("urn")
            if node_ref:
                scores[node_ref] = total_score
                scores[node_ref.lower()] = total_score
            if node_urn:
                scores[node_urn] = total_score
                scores[node_urn.lower()] = total_score

        # Determine Impact Levels
        qty_multiplier = 1.0
        if data_qty_choice_urn:
            if data_qty_choice_urn in quantity_multiplier_map:
                qty_multiplier = float(quantity_multiplier_map[data_qty_choice_urn])
            else:
                for k, v in quantity_multiplier_map.items():
                    if k in str(data_qty_choice_urn) or str(data_qty_choice_urn).lower() in k.lower():
                        qty_multiplier = float(v)
                        break

        # Matrix / Cumulative calculation for business classification
        d_val = None
        if data_class_choice_urn and confidentiality_map:
            if data_class_choice_urn in confidentiality_map:
                d_val = confidentiality_map[data_class_choice_urn]
            else:
                for k, v in confidentiality_map.items():
                    if ":q1" in k and (k in str(data_class_choice_urn) or str(data_class_choice_urn).lower() in k.lower()):
                        d_val = v
                        break

        i_val = None
        if data_impact_choice_urn and confidentiality_map:
            if data_impact_choice_urn in confidentiality_map:
                i_val = confidentiality_map[data_impact_choice_urn]
            else:
                for k, v in confidentiality_map.items():
                    if ":q2" in k and (k in str(data_impact_choice_urn) or str(data_impact_choice_urn).lower() in k.lower()):
                        i_val = v
                        break

        MATRIX = [
            [0, 0, 1, 2],  # D=0 (Public)
            [0, 1, 2, 3],  # D=1 (Internal)
            [1, 2, 2, 3],  # D=2 (Confidential)
            [2, 2, 3, 3],  # D=3 (Secret)
        ]

        if d_val is not None and i_val is not None:
            d = min(3, max(0, d_val))
            i = min(3, max(0, i_val))
            derived_business_conf = MATRIX[d][i]
        elif d_val is not None:
            derived_business_conf = d_val
        elif i_val is not None:
            derived_business_conf = i_val
        else:
            derived_business_conf = 0

        q1_impact = derived_business_conf + 1

        gdpr_impact = 0
        if data_personal_choice_urn:
            q2_val = None
            if data_personal_choice_urn in confidentiality_map:
                q2_val = confidentiality_map[data_personal_choice_urn]
            else:
                for k, v in confidentiality_map.items():
                    if (":q3" in k or ":q2" in k or ":q4" in k) and (k in str(data_personal_choice_urn) or str(data_personal_choice_urn).lower() in k.lower()):
                        q2_val = v
                        break
            if q2_val is not None and q2_val > 0:
                base_gdpr = q2_val + 1
                gdpr_impact = min(4, max(1, round(base_gdpr * qty_multiplier)))

        conf_impact = max(q1_impact, gdpr_impact)

        avail_node_ref = self.test_metadata.get("availability_node_ref")
        avail_impact = conf_impact
        if data_avail_choice_urn and availability_map:
            avail_impact = availability_map.get(data_avail_choice_urn, 0) + 1
        elif availability_map:
            for k in ([avail_node_ref] if avail_node_ref else []) + ["vendor_availability", "PROF.02", "prof.02"]:
                ans_list = answers_by_req.get(k)
                if ans_list:
                    chosen_text = ans_list[0]["answer"].strip().lower()
                    for c_urn, c_idx in availability_map.items():
                        if chosen_text in c_urn.lower():
                            avail_impact = c_idx + 1
                            break
                    break

        integ_node_ref = self.test_metadata.get("integrity_node_ref")
        integ_impact = conf_impact
        if data_integ_choice_urn and integrity_map:
            integ_impact = integrity_map.get(data_integ_choice_urn, 0) + 1
        elif integrity_map:
            for k in ([integ_node_ref] if integ_node_ref else []) + ["integrity_classification"]:
                ans_list = answers_by_req.get(k)
                if ans_list:
                    chosen_text = ans_list[0]["answer"].strip().lower()
                    for c_urn, c_idx in integrity_map.items():
                        if chosen_text in c_urn.lower():
                            integ_impact = c_idx + 1
                            break
                    break

        # Evaluate each Risk Scenario
        scenario_results = {}
        for scenario in self.risk_scenarios:
            sc_name = scenario.get("name")
            likelihood_urn = scenario.get("likelihood")
            impact_urn = scenario.get("impact")

            rn = self.req_nodes_by_urn.get(likelihood_urn)
            lh_ref_id = rn.get("ref_id") if rn else (likelihood_urn.rsplit(":", 1)[-1] if likelihood_urn else None)

            lh_answers = (
                answers_by_req.get(lh_ref_id)
                or answers_by_req.get(lh_ref_id.lower() if lh_ref_id else None)
                or answers_by_req.get(likelihood_urn)
                or answers_by_req.get(likelihood_urn.lower() if likelihood_urn else None)
                or []
            )
            if not lh_answers or not any(a.get("answer") for a in lh_answers):
                continue

            is_avail_impact = (
                impact_urn and ("vendor_availability" in impact_urn.lower() or "availability" in impact_urn.lower())
            )
            sc_impact = avail_impact if is_avail_impact else conf_impact

            impact_answered = False
            if is_avail_impact:
                impact_answered = (
                    (avail_node_ref and (avail_node_ref in answers_by_req or avail_node_ref.lower() in answers_by_req))
                    or "availability_classification" in answers_by_req
                    or "vendor_availability" in answers_by_req
                    or "prof.02" in answers_by_req
                    or "PROF.02" in answers_by_req
                    or (impact_urn and impact_urn in answers_by_req)
                    # Backward compatibility: fall back to data_classification when availability node is unanswered
                    or "data_classification" in answers_by_req
                )
            else:
                impact_answered = (
                    "data_classification" in answers_by_req
                    or "vendor_classification" in answers_by_req
                    or "prof.01" in answers_by_req
                    or "PROF.01" in answers_by_req
                    or (impact_urn and impact_urn in answers_by_req)
                )

            if not impact_answered:
                continue

            lh_score = scores.get(likelihood_urn, scores.get(lh_ref_id, scores.get(lh_ref_id.lower() if lh_ref_id else None, 0)))
            scaled_score = max(0, min(100, int(lh_score)))
            scaled_likelihood = min(4, max(1, 4 - ((scaled_score - 1) // 25)))

            proba_idx = scaled_likelihood - 1
            impact_idx = sc_impact - 1
            risk_grid = self.risk_matrix["grid"]
            matrix_risk_id = risk_grid[proba_idx][impact_idx]
            risk_level_1_based = matrix_risk_id + 1
            control_priority = self.applied_control_dict.get_priority_from_risk_level(risk_level_1_based)

            scenario_results[sc_name] = {
                "likelihood_score": lh_score,
                "scaled_likelihood": scaled_likelihood,
                "scaled_impact": sc_impact,
                "matrix_risk_id": matrix_risk_id,
                "risk_level_1_based": risk_level_1_based,
                "control_priority": control_priority,
            }

        return {
            "impact_level": conf_impact,
            "confidentiality_impact": conf_impact,
            "availability_impact": avail_impact,
            "integrity_impact": integ_impact,
            "requirement_scores": scores,
            "scenarios": scenario_results,
        }


class TestFrameworkIntegrityAndConsistency(unittest.TestCase):
    """Verifies relational integrity, foreign keys, and logic consistency across all frameworks."""

    @classmethod
    def _assert_framework_integrity(cls, test_case, framework_yaml_path):
        """Generic assertion verifying schema, counts, and relational integrity of any framework."""
        yaml_file = Path(framework_yaml_path)
        test_case.assertTrue(yaml_file.exists(), f"Framework file {yaml_file} does not exist")

        fw_data = utils.load_yaml_file(yaml_file)

        # 1. Required top-level fields
        for field in ["urn", "locale", "ref_id", "name", "objects"]:
            test_case.assertIn(field, fw_data, f"Missing required top-level key '{field}' in {yaml_file.name}")

        objects = fw_data.get("objects", {})
        test_case.assertIn("framework", objects, f"Missing 'framework' object in {yaml_file.name}")
        framework = objects["framework"]
        test_case.assertIn("requirement_nodes", framework, f"Missing 'requirement_nodes' in {yaml_file.name}")

        req_nodes = {rn["urn"]: rn for rn in framework.get("requirement_nodes", [])}
        req_nodes_by_ref = {rn["ref_id"]: rn for rn in framework.get("requirement_nodes", []) if rn.get("ref_id")}
        risk_scenarios = objects.get("risk_scenarios", [])
        threats = {t["urn"]: t for t in objects.get("threats", [])}
        vulns = {v["urn"]: v for v in objects.get("vulnerabilities", [])}
        ref_ctrls = {c["urn"]: c for c in objects.get("reference_controls", [])}
        risk_matrix_list = objects.get("risk_matrix", [])

        # 2. Validate against embedded test_metadata if specified
        test_metadata = fw_data.get("test_metadata", {})
        if test_metadata:
            if "expected_risk_scenarios_count" in test_metadata:
                test_case.assertEqual(
                    len(risk_scenarios), test_metadata["expected_risk_scenarios_count"],
                    f"Risk scenario count mismatch in {yaml_file.name}",
                )
            if "expected_threats_count" in test_metadata:
                test_case.assertEqual(
                    len(threats), test_metadata["expected_threats_count"],
                    f"Threat count mismatch in {yaml_file.name}",
                )
            if "expected_vulnerabilities_count" in test_metadata:
                test_case.assertEqual(
                    len(vulns), test_metadata["expected_vulnerabilities_count"],
                    f"Vulnerability count mismatch in {yaml_file.name}",
                )
            if "expected_reference_controls_count" in test_metadata:
                test_case.assertEqual(
                    len(ref_ctrls), test_metadata["expected_reference_controls_count"],
                    f"Reference controls count mismatch in {yaml_file.name}",
                )
            if "expected_requirement_nodes_count" in test_metadata:
                test_case.assertEqual(
                    len(req_nodes), test_metadata["expected_requirement_nodes_count"],
                    f"Requirement nodes count mismatch in {yaml_file.name}",
                )

        # 3. Risk matrix grid dimensions and consistency
        test_case.assertGreater(len(risk_matrix_list), 0, f"No risk_matrix found in {yaml_file.name}")
        matrix = risk_matrix_list[0]
        grid = matrix.get("grid")
        test_case.assertIsInstance(grid, list, f"Risk matrix grid must be a list in {yaml_file.name}")

        dims = test_metadata.get("matrix_dimensions", {})
        expected_rows = dims.get("likelihood_levels", len(grid))
        expected_cols = dims.get("impact_levels", len(grid[0]) if grid else 0)
        test_case.assertEqual(len(grid), expected_rows, f"Grid row count mismatch in {yaml_file.name}")
        for r_idx, row in enumerate(grid):
            test_case.assertEqual(len(row), expected_cols, f"Grid column count mismatch at row {r_idx} in {yaml_file.name}")
            for cell in row:
                test_case.assertIsInstance(cell, int, f"Matrix cell must be an int in {yaml_file.name}")
                test_case.assertTrue(0 <= cell < max(expected_rows, expected_cols) + 1)

        # 4. Criticality mapping integrity
        crit_map = fw_data.get("criticality_mapping", {})
        conf_map = crit_map.get("confidentiality", {})
        test_case.assertGreater(len(conf_map), 0, f"Confidentiality criticality mapping empty in {yaml_file.name}")
        for choice_urn, impact_idx in conf_map.items():
            test_case.assertTrue(0 <= impact_idx < expected_cols, f"Invalid confidentiality impact index {impact_idx}")

        avail_map = crit_map.get("availability", {})
        for choice_urn, impact_idx in avail_map.items():
            test_case.assertTrue(0 <= impact_idx < expected_cols, f"Invalid availability impact index {impact_idx}")

        # 5. Risk scenarios relational integrity (foreign keys)
        for sc in risk_scenarios:
            sc_name = sc.get("name")
            lh_ref = sc.get("likelihood")
            imp_ref = sc.get("impact")

            test_case.assertIsNotNone(lh_ref, f"Scenario '{sc_name}' missing likelihood reference")
            test_case.assertIsNotNone(imp_ref, f"Scenario '{sc_name}' missing impact reference")

            lh_exists = lh_ref in req_nodes or lh_ref in req_nodes_by_ref or any(lh_ref.endswith(f":{k}") for k in req_nodes_by_ref)
            imp_exists = imp_ref in req_nodes or imp_ref in req_nodes_by_ref or any(imp_ref.endswith(f":{k}") for k in req_nodes_by_ref)
            test_case.assertTrue(lh_exists, f"Scenario '{sc_name}' likelihood '{lh_ref}' not in requirement nodes")
            test_case.assertTrue(imp_exists, f"Scenario '{sc_name}' impact '{imp_ref}' not in requirement nodes")

            for t_urn in sc.get("threats", []):
                test_case.assertIn(t_urn, threats, f"Scenario '{sc_name}' references unknown threat: {t_urn}")
            for v_urn in sc.get("vulnerabilities", []):
                test_case.assertIn(v_urn, vulns, f"Scenario '{sc_name}' references unknown vulnerability: {v_urn}")

        # 6. Requirement nodes hierarchy and depth
        for urn, rn in req_nodes.items():
            parent_urn = rn.get("parent_urn")
            depth = rn.get("depth")
            if parent_urn is None:
                test_case.assertEqual(depth, 1, f"Root requirement node {urn} must have depth=1")
            else:
                test_case.assertIn(parent_urn, req_nodes, f"Node {urn} has invalid parent_urn: {parent_urn}")
                parent_depth = req_nodes[parent_urn].get("depth", 1)
                test_case.assertEqual(depth, parent_depth + 1, f"Node {urn} depth mismatch with parent {parent_urn}")

    def test_all_registered_frameworks_integrity(self):
        """Verify schema, foreign key, and matrix integrity across all catalog frameworks."""
        for cat in FRAMEWORK_CATALOG:
            with self.subTest(framework=cat["ref_id"]):
                self._assert_framework_integrity(self, cat["yaml_path"])


class TestApplicationProfileScenarioConsistency(unittest.TestCase):
    """Verifies that each application profile evaluates consistently with its embedded test data."""

    @classmethod
    def _assert_profile_evaluation(cls, test_case, app_yaml_path):
        """Generic assertion verifying an application's computed risk scenarios against its test data."""
        yaml_file = Path(app_yaml_path)
        test_case.assertTrue(yaml_file.exists(), f"Application profile {yaml_file} missing")

        with open(yaml_file, "r", encoding="utf-8") as f:
            app_data = yaml.safe_load(f)

        app_block = app_data.get("application", {})
        fw_ref = app_block.get("framework_ref")
        catalog_entry = next((c for c in FRAMEWORK_CATALOG if c["ref_id"] == fw_ref or c["name"] == app_block.get("framework_name")), None)
        fw_path = catalog_entry["yaml_path"] if catalog_entry else "YML/newDPP.yml"

        simulator = ApplicationRiskSimulator(fw_path)
        eval_results = simulator.evaluate_application(str(yaml_file))

        expected_eval = app_data.get("expected_evaluation", {})
        expected_scenarios = {s["scenario"]: s for s in app_data.get("expected_risk_scenarios", [])}

        # 1. Assert impact levels
        if "impact_level" in expected_eval:
            test_case.assertEqual(
                eval_results["impact_level"], expected_eval["impact_level"],
                f"Impact level mismatch in {yaml_file.name}",
            )
        if "confidentiality_impact" in expected_eval:
            test_case.assertEqual(
                eval_results["confidentiality_impact"], expected_eval["confidentiality_impact"],
                f"Confidentiality impact mismatch in {yaml_file.name}",
            )
        if "availability_impact" in expected_eval:
            test_case.assertEqual(
                eval_results["availability_impact"], expected_eval["availability_impact"],
                f"Availability impact mismatch in {yaml_file.name}",
            )
        if "integrity_impact" in expected_eval:
            test_case.assertEqual(
                eval_results["integrity_impact"], expected_eval["integrity_impact"],
                f"Integrity impact mismatch in {yaml_file.name}",
            )

        # 2. Assert scenario count
        evaluated_scenarios = eval_results["scenarios"]
        if "scenario_count" in expected_eval:
            test_case.assertEqual(
                len(evaluated_scenarios), expected_eval["scenario_count"],
                f"Evaluated scenario count mismatch in {yaml_file.name}",
            )
        if expected_scenarios:
            test_case.assertEqual(
                len(evaluated_scenarios), len(expected_scenarios),
                f"Scenario count does not match expected_risk_scenarios count in {yaml_file.name}",
            )

        # 3. Assert detailed scenario metrics
        for sc_name, sc_data in evaluated_scenarios.items():
            test_case.assertIn(sc_name, expected_scenarios, f"Unexpected scenario '{sc_name}' evaluated in {yaml_file.name}")
            exp = expected_scenarios[sc_name]
            test_case.assertEqual(
                sc_data["scaled_likelihood"], exp["scaled_likelihood"],
                f"Likelihood mismatch for '{sc_name}' in {yaml_file.name}",
            )
            test_case.assertEqual(
                sc_data["scaled_impact"], exp["scaled_impact"],
                f"Impact mismatch for '{sc_name}' in {yaml_file.name}",
            )
            test_case.assertEqual(
                sc_data["matrix_risk_id"], exp["matrix_risk_id"],
                f"Matrix risk ID mismatch for '{sc_name}' in {yaml_file.name}",
            )
            test_case.assertEqual(
                sc_data["control_priority"], exp["control_priority"],
                f"Control priority mismatch for '{sc_name}' in {yaml_file.name}",
            )
            if "risk_level" in exp:
                test_case.assertEqual(
                    sc_data["risk_level_1_based"], exp["risk_level"],
                    f"Risk level mismatch for '{sc_name}' in {yaml_file.name}",
                )

        # 4. Assert excluded scenarios are not evaluated
        for excluded_sc in expected_eval.get("excluded_scenarios", []):
            test_case.assertNotIn(
                excluded_sc, evaluated_scenarios,
                f"Excluded scenario '{excluded_sc}' should not be evaluated in {yaml_file.name}",
            )

        # 5. Assert evaluation from live RequirementAssessment objects matches
        mock_ras = simulator.build_mock_requirement_assessments(app_data)
        ra_eval_results = simulator.evaluate_from_requirement_assessments(mock_ras)
        test_case.assertEqual(
            len(ra_eval_results["scenarios"]), len(evaluated_scenarios),
            f"Scenario count mismatch when evaluating via RequirementAssessments in {yaml_file.name}",
        )
        for sc_name in evaluated_scenarios:
            test_case.assertIn(sc_name, ra_eval_results["scenarios"], f"Scenario '{sc_name}' missing in RA evaluation")
            ra_sc = ra_eval_results["scenarios"][sc_name]
            file_sc = evaluated_scenarios[sc_name]
            test_case.assertEqual(ra_sc["scaled_likelihood"], file_sc["scaled_likelihood"])
            test_case.assertEqual(ra_sc["scaled_impact"], file_sc["scaled_impact"])
            test_case.assertEqual(ra_sc["matrix_risk_id"], file_sc["matrix_risk_id"])
            test_case.assertEqual(ra_sc["control_priority"], file_sc["control_priority"])

    def test_all_application_profiles_scenario_evaluations(self):
        """Verify risk scenario evaluation consistency across all application profiles in test_data."""
        app_files = sorted(Path("test_data").glob("*.yml"))
        self.assertGreater(len(app_files), 0, "No application YAML profiles found in test_data")

        for app_file in app_files:
            with self.subTest(application=app_file.stem):
                self._assert_profile_evaluation(self, app_file)

    def test_appsec_saas_contract_defined_controls_evaluation(self):
        """Verify that a SaaS application whose controls are defined with a contract evaluates correctly."""
        yaml_file = Path("test_data/app_appsec_secure_api.yml")
        if not yaml_file.exists():
            return

        with open(yaml_file, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)

        simulator = ApplicationRiskSimulator("YML/appsec.yml")
        mock_ras = simulator.build_mock_requirement_assessments(data)
        results = simulator.evaluate_from_requirement_assessments(mock_ras)

        self.assertEqual(results["confidentiality_impact"], 4)
        self.assertEqual(len(results["scenarios"]), 10)
        for name, sc in results["scenarios"].items():
            self.assertEqual(sc["scaled_likelihood"], 1, f"Expected min likelihood for {name}")
            self.assertEqual(sc["matrix_risk_id"], 1, f"Expected low risk for {name}")

    def test_gdpr_quantity_multiplier_elevates_impact(self):
        """Verify that GDPR personal data quantity acts as an impact multiplier."""
        for fw_path in ["YML/appsec.yml"]:
            with self.subTest(framework=fw_path):
                sim = ApplicationRiskSimulator(fw_path)

                # Case 1: Internal data (D=1, I=1 -> base impact 2) + Employee contact (q3=c2 -> impact 2) + High volume (q4=c3 -> 1.5)
                # Evaluates to round(2 * 1.5) = 3 (Confidential)
                profile_high_qty = {
                    "answers": [
                        {"requirement": "data_classification", "question": "What primary category of retail, commercial, or operational data is handled by the application?", "answer": "Internal retail operations & logistics records (e.g. routine warehouse SOPs, staff training materials, aggregated order-volume dashboards, non-sensitive sales metrics)"},
                        {"requirement": "data_classification", "question": "What would be the estimated business, legal, or operational impact if the application's data were exposed, breached, or leaked?", "answer": "Minor operational friction (Internal workforce confusion or procedural inconvenience; no external financial, customer, or regulatory impact)"},
                        {"requirement": "data_classification", "question": "What category of personal data is processed by the application under GDPR?", "answer": "Contact data of employees"},
                        {"requirement": "data_classification", "question": "What is the volume of data subjects (individuals) whose personal data is processed?", "answer": "High volume / Large scale processing under GDPR (More than 100,000 individuals, or systemic nationwide monitoring)"},
                        {"requirement": "stakeholder_identification", "question": "Is there a designated business contact?", "answer": "Yes"},
                    ]
                }
                res_high = sim.evaluate_application(sim.build_mock_requirement_assessments(profile_high_qty))
                self.assertEqual(res_high["confidentiality_impact"], 3, f"High volume should elevate impact from 2 to 3 in {fw_path}")

                # Case 2: Internal data (D=1, I=1 -> base impact 2) + Employee contact (q3=c2 -> impact 2) + Low/Med volume (q4=c2 -> 1.0)
                # Evaluates to round(2 * 1.0) = 2 (Internal)
                profile_med_qty = {
                    "answers": [
                        {"requirement": "data_classification", "question": "What primary category of retail, commercial, or operational data is handled by the application?", "answer": "Internal retail operations & logistics records (e.g. routine warehouse SOPs, staff training materials, aggregated order-volume dashboards, non-sensitive sales metrics)"},
                        {"requirement": "data_classification", "question": "What would be the estimated business, legal, or operational impact if the application's data were exposed, breached, or leaked?", "answer": "Minor operational friction (Internal workforce confusion or procedural inconvenience; no external financial, customer, or regulatory impact)"},
                        {"requirement": "data_classification", "question": "What category of personal data is processed by the application under GDPR?", "answer": "Contact data of employees"},
                        {"requirement": "data_classification", "question": "What is the volume of data subjects (individuals) whose personal data is processed?", "answer": "Medium volume (1,000 to 100,000 individuals / data subjects)"},
                        {"requirement": "stakeholder_identification", "question": "Is there a designated business contact?", "answer": "Yes"},
                    ]
                }
                res_med = sim.evaluate_application(sim.build_mock_requirement_assessments(profile_med_qty))
                self.assertEqual(res_med["confidentiality_impact"], 2, f"Medium volume should keep impact at 2 in {fw_path}")

                # Case 3: Confidential data (D=2, I=2 -> base impact 3) + Customer orders (q3=c3 -> impact 3) + High volume (q4=c3 -> 1.5)
                # Evaluates to round(3 * 1.5) = 4 (Secret)
                profile_customer_high = {
                    "answers": [
                        {"requirement": "data_classification", "question": "What primary category of retail, commercial, or operational data is handled by the application?", "answer": "Confidential commercial, merchant, or customer data (e.g. supplier purchase costs and margins, unreleased pricing strategies, detailed inventory forecasts, customer support conversations, order & return records)"},
                        {"requirement": "data_classification", "question": "What would be the estimated business, legal, or operational impact if the application's data were exposed, breached, or leaked?", "answer": "Moderate to severe harm (Loss of competitive advantage, supplier disputes, customer churn, breach of commercial contracts, or standard regulatory scrutiny)"},
                        {"requirement": "data_classification", "question": "What category of personal data is processed by the application under GDPR?", "answer": "Contact and order details about customers"},
                        {"requirement": "data_classification", "question": "What is the volume of data subjects (individuals) whose personal data is processed?", "answer": "High volume / Large scale processing under GDPR (More than 100,000 individuals, or systemic nationwide monitoring)"},
                        {"requirement": "stakeholder_identification", "question": "Is there a designated business contact?", "answer": "Yes"},
                    ]
                }
                res_cust_high = sim.evaluate_application(sim.build_mock_requirement_assessments(profile_customer_high))
                self.assertEqual(res_cust_high["confidentiality_impact"], 4, f"High volume customer data should elevate impact from 3 to 4 in {fw_path}")

                # Case 4: No personal data (q3=c1) with High volume should NOT elevate impact
                profile_no_personal = {
                    "answers": [
                        {"requirement": "data_classification", "question": "What primary category of retail, commercial, or operational data is handled by the application?", "answer": "Internal retail operations & logistics records (e.g. routine warehouse SOPs, staff training materials, aggregated order-volume dashboards, non-sensitive sales metrics)"},
                        {"requirement": "data_classification", "question": "What would be the estimated business, legal, or operational impact if the application's data were exposed, breached, or leaked?", "answer": "Minor operational friction (Internal workforce confusion or procedural inconvenience; no external financial, customer, or regulatory impact)"},
                        {"requirement": "data_classification", "question": "What category of personal data is processed by the application under GDPR?", "answer": "No personal data"},
                        {"requirement": "stakeholder_identification", "question": "Is there a designated business contact?", "answer": "Yes"},
                    ]
                }
                res_no_personal = sim.evaluate_application(sim.build_mock_requirement_assessments(profile_no_personal))
                self.assertEqual(res_no_personal["confidentiality_impact"], 2, f"No personal data should keep base impact 2 in {fw_path}")


# -----------------------------------------------------------------------------
# Dynamic test method generation
# Enables individual test discovery and execution for every framework and profile
# -----------------------------------------------------------------------------

def _make_framework_test(yaml_path):
    def test_method(self):
        self._assert_framework_integrity(self, yaml_path)
    return test_method

for _fw_cat in FRAMEWORK_CATALOG:
    _method_name = f"test_framework_{_fw_cat['ref_id'].replace('-', '_')}"
    setattr(TestFrameworkIntegrityAndConsistency, _method_name, _make_framework_test(_fw_cat["yaml_path"]))

def _make_profile_test(app_path):
    def test_method(self):
        self._assert_profile_evaluation(self, app_path)
    return test_method

for _app_path in sorted(Path("test_data").glob("*.yml")):
    _method_name = f"test_profile_{_app_path.stem}"
    setattr(TestApplicationProfileScenarioConsistency, _method_name, _make_profile_test(_app_path))

if __name__ == "__main__":
    unittest.main()
