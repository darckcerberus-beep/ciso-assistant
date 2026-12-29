"""Import questionnaire answers from a YAML profile into a compliance assessment.

Expected answers YAML format:
application:
  ...
answers:
  - requirement: "data_classification"
    question: "What is the maximum classification level handled?"
    answer: "Secret"
    result: "compliant"
    observation: "Secret banking transaction records"

Rows referencing the same requirement (and different questions) are merged into a
single PATCH per requirement assessment.
"""

import logging
from pathlib import Path
import yaml

from .. import utils

_HEADER_ALIASES = {
    "requirement": "requirement",
    "requirement_urn": "requirement",
    "requirement_ref_id": "requirement",
    "ref_id": "requirement",
    "urn": "requirement",
    "question": "question",
    "question_urn": "question",
    "question_text": "question",
    "answer": "answer",
    "value": "answer",
    "result": "result",
    "observation": "observation",
    "comment": "observation",
    "comments": "observation",
}

_MULTI_VALUE_SEPARATORS = ["|", ";"]

_CHOICE_QUESTION_TYPES = {"unique_choice", "multiple_choice"}


def _normalize_row(row):
    """Return a dict keyed by the canonical column names understood by this module."""
    normalized = {}
    for key, value in row.items():
        if key is None:
            continue
        canonical = _HEADER_ALIASES.get(key.strip().lower())
        if canonical is None:
            continue
        normalized[canonical] = value.strip() if isinstance(value, str) else value
    return normalized


def read_answers_file(file_path):
    """Read a YAML file containing assessment answers and return normalized rows.

    Args:
        file_path: Path to the YAML answers file.

    Returns:
        List of normalized answer dictionaries.
    """
    path = Path(file_path)
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f)

    if isinstance(data, dict):
        raw_rows = data.get("answers", [])
    elif isinstance(data, list):
        raw_rows = data
    else:
        raw_rows = []

    return [_normalize_row(row) for row in raw_rows if isinstance(row, dict)]


def _split_multi_values(answer):
    """Split a raw answer string or list on the supported multi-value separators."""
    if isinstance(answer, (list, tuple)):
        out = []
        for item in answer:
            if item is None:
                continue
            out.extend(_split_multi_values(item))
        return out
    answer_str = str(answer).strip()
    for separator in _MULTI_VALUE_SEPARATORS:
        if separator in answer_str:
            return [part.strip() for part in answer_str.split(separator) if part.strip()]
    return [answer_str] if answer_str else []


_QUESTION_STOP_WORDS = {
    "a", "an", "and", "are", "as", "at", "be", "by", "do", "does", "for", "from",
    "has", "have", "how", "in", "is", "it", "of", "on", "or", "that", "the", "this",
    "to", "what", "when", "where", "which", "who", "will", "with", "your", "application",
}


def _resolve_question_urn(questions, identifier):
    """Resolve a question URN from an explicit URN or exact/semantic question text."""
    if identifier in questions:
        return identifier

    identifier_normalized = str(identifier or "").strip().lower()
    if not identifier_normalized:
        return None

    for question_urn, question in questions.items():
        if question_urn.strip().lower() == identifier_normalized:
            return question_urn
        if str(question.get("text", "")).strip().lower() == identifier_normalized:
            return question_urn

    # Prefix/substring fallback for questions with detailed guidance, clarifications, or conditional prefixes
    identifier_clean = identifier_normalized.rstrip("?:.,; ").strip()
    if identifier_clean:
        substring_candidates = []
        for question_urn, question in questions.items():
            q_text = str(question.get("text", "")).strip().lower()
            q_clean = q_text.rstrip("?:.,; ").strip()
            if not q_clean:
                continue
            if (
                q_text.startswith(identifier_normalized)
                or identifier_normalized.startswith(q_text)
                or identifier_normalized in q_text
                or q_text in identifier_normalized
                or q_clean.startswith(identifier_clean)
                or identifier_clean.startswith(q_clean)
                or identifier_clean in q_clean
                or q_clean in identifier_clean
            ):
                # Prefer the longest/most-specific question text match
                matched_len = min(len(q_clean), len(identifier_clean))
                substring_candidates.append((matched_len, len(q_clean), question_urn))
        if substring_candidates:
            substring_candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
            return substring_candidates[0][2]

        # Content-word overlap fallback (excluding generic stop-words) when wording is rephrased
        def _content_words(text: str) -> set[str]:
            tokens = text.replace("(", " ").replace(")", " ").replace("/", " ").replace(",", " ").split()
            return {t for t in tokens if len(t) > 2 and t not in _QUESTION_STOP_WORDS}

        identifier_words = _content_words(identifier_clean)
        best_urn = None
        best_overlap = 0
        for question_urn, question in questions.items():
            q_text = str(question.get("text", "")).strip().lower()
            q_clean = q_text.rstrip("?:.,; ").strip()
            if not q_clean:
                continue
            q_words = _content_words(q_clean)
            overlap = len(identifier_words & q_words)
            if overlap > best_overlap:
                best_overlap = overlap
                best_urn = question_urn
        if best_overlap >= 4:
            return best_urn

    if len(questions) == 1:
        only_urn, only_q = next(iter(questions.items()))
        if str(only_q.get("text", "")).strip():
            return only_urn

    return None


def resolve_question_urn(identifier, questions):
    """Public helper to resolve a question URN from identifier and questions dict."""
    return _resolve_question_urn(questions, identifier)


def _normalize_scalar_answer(val) -> str:
    """Convert YAML scalar values (including bool/int) to canonical string representations."""
    if isinstance(val, bool):
        return "Yes" if val else "No"
    return str(val).strip()


def _is_boolean_choice_question(choices: list[dict]) -> bool:
    """Return True if the question's choices represent a Yes/No or True/False decision."""
    if not choices:
        return False
    has_yes = False
    has_no = False
    for c in choices:
        val = str(c.get("value", "")).strip().lower()
        if val in ("yes", "true", "compliant") or val.startswith(("yes ", "yes-", "yes —", "yes:")):
            has_yes = True
        if val in ("no", "false", "non-compliant") or val.startswith(("no ", "no-", "no —", "no:", "no,")):
            has_no = True
    return has_yes and has_no


def _resolve_choice_value(question, raw_answer):
    """Resolve one or more choice URNs for a choice-type question's raw answer text or list."""
    choices = question.get("choices", []) or []
    question_type = question.get("type")
    if question_type == "multiple_choice":
        raw_values = [_normalize_scalar_answer(v) for v in _split_multi_values(raw_answer)]
    elif isinstance(raw_answer, (list, tuple)):
        raw_values = [_normalize_scalar_answer(v) for v in raw_answer if v is not None]
    else:
        raw_values = [_normalize_scalar_answer(raw_answer)]

    is_bool_q = _is_boolean_choice_question(choices)
    resolved_urns = []
    unresolved = []
    for raw_value in raw_values:
        match = None
        raw_value_normalized = raw_value.strip().lower()
        for choice in choices:
            if choice.get("urn", "") == raw_value:
                match = choice.get("urn")
                break
            if str(choice.get("value", "")).strip().lower() == raw_value_normalized:
                match = choice.get("urn")
                break
        if not match and raw_value_normalized:
            # Prefer unambiguous prefix matches (never raw substring matches like "no" in "non-critical" or "low" in "allowed")
            prefix_candidates = [
                choice.get("urn")
                for choice in choices
                if str(choice.get("value", "")).strip().lower().startswith(raw_value_normalized)
                and (
                    len(str(choice.get("value", "")).strip()) == len(raw_value_normalized)
                    or str(choice.get("value", "")).strip()[len(raw_value_normalized)] in " -—:,(/"
                )
            ]
            if len(prefix_candidates) == 1:
                match = prefix_candidates[0]
            elif not prefix_candidates and is_bool_q and raw_value_normalized in ("yes", "compliant", "true"):
                compliant = [
                    c.get("urn")
                    for c in choices
                    if c.get("compute_result") is True or (c.get("add_score") or 0) > 0
                ]
                if not compliant:
                    compliant = [
                        c.get("urn")
                        for c in choices
                        if str(c.get("value", "")).strip().lower().startswith(("yes", "true", "compliant"))
                    ]
                if compliant:
                    match = compliant[0]
            elif not prefix_candidates and is_bool_q and raw_value_normalized in ("no", "non-compliant", "false"):
                non_compliant = [
                    c.get("urn")
                    for c in choices
                    if c.get("compute_result") is False or (c.get("add_score") or 0) == 0
                ]
                if not non_compliant:
                    non_compliant = [
                        c.get("urn")
                        for c in choices
                        if str(c.get("value", "")).strip().lower().startswith(("no", "false", "non-compliant"))
                    ]
                if non_compliant:
                    match = non_compliant[-1]
        if match:
            resolved_urns.append(match)
        else:
            unresolved.append(raw_value)

    if unresolved:
        return None, unresolved

    if question_type == "multiple_choice":
        return resolved_urns, []
    return resolved_urns[0] if resolved_urns else None, []


def import_compliance_answers(answers_path, compliance_assessment_id, requirement_assessment_dict):
    """Import questionnaire answers from a YAML file into a compliance assessment.

    Args:
        answers_path: Path to the YAML file containing the answers.
        compliance_assessment_id: ID of the target compliance assessment.
        requirement_assessment_dict: An audit.RequirementAssessmentDict instance.

    Returns:
        A summary dict: {"updated": int, "errors": [{"row": int, "reason": str}, ...]}.
    """
    rows = read_answers_file(answers_path)
    utils.log(f"Loaded {len(rows)} answers from: {answers_path}")

    # Accumulate per-requirement-assessment updates so multiple question rows
    # for the same requirement are merged into a single PATCH.
    pending = {}
    errors = []

    for row_index, row in enumerate(rows, start=1):
        requirement_identifier = row.get("requirement")
        if not requirement_identifier:
            errors.append({"row": row_index, "reason": "Missing 'requirement' value"})
            continue

        ra = requirement_assessment_dict.get_requirement_assessment_by_identifier(
            compliance_assessment_id, requirement_identifier
        )
        if ra is None:
            # Backward compatibility: legacy YAML profiles stored lifecycle stage & business purpose
            # under 'application_description'. In v74+, business purpose is removed and lifecycle stage
            # lives under 'application_lifecycle'.
            if str(requirement_identifier).strip().lower() in (
                "application_description",
                "urn:intuitem:risk:req_node:appsec:application_description",
            ):
                q_id_str = str(row.get("question") or "").strip().lower()
                if "lifecycle" in q_id_str or q_id_str.endswith(":q3"):
                    ra = requirement_assessment_dict.get_requirement_assessment_by_identifier(
                        compliance_assessment_id, "application_lifecycle"
                    )
                if ra is None:
                    utils.log(
                        f"Skipping removed legacy requirement '{requirement_identifier}' (row {row_index}).",
                        level=logging.DEBUG,
                    )
                    continue
            else:
                errors.append({
                    "row": row_index,
                    "reason": f"No requirement assessment found for identifier '{requirement_identifier}'",
                })
                continue

        answer_raw = row.get("answer")
        if answer_raw is not None and answer_raw != "" and answer_raw != []:
            questions = ra.get_questions()
            question_identifier = row.get("question")
            if question_identifier:
                question_urn = _resolve_question_urn(questions, question_identifier)
            elif len(questions) == 1:
                question_urn = next(iter(questions))
            else:
                question_urn = None

            # Backward compatibility: legacy YAML profiles stored the lifecycle stage question
            # under 'application_description' (q3), whereas v73+ places it under 'application_lifecycle' (q1).
            if (
                question_urn is None
                and str(requirement_identifier).strip().lower() in ("application_description", "urn:intuitem:risk:req_node:appsec:application_description")
                and question_identifier
                and ("lifecycle" in str(question_identifier).lower() or str(question_identifier).strip().lower().endswith(":q3"))
            ):
                alt_ra = requirement_assessment_dict.get_requirement_assessment_by_identifier(
                    compliance_assessment_id, "application_lifecycle"
                )
                if alt_ra is not None:
                    alt_questions = alt_ra.get_questions()
                    alt_q_urn = _resolve_question_urn(alt_questions, question_identifier) or (
                        next(iter(alt_questions)) if len(alt_questions) == 1 else None
                    )
                    if alt_q_urn is not None:
                        ra = alt_ra
                        questions = alt_questions
                        question_urn = alt_q_urn

            entry = pending.setdefault(ra.get_id(), {"ra": ra, "answers": {}, "result": None, "observation": None})

            if question_urn is None:
                errors.append({
                    "row": row_index,
                    "reason": (
                        f"Could not resolve question for requirement '{requirement_identifier}' "
                        f"(identifier='{question_identifier}')"
                    ),
                })
            else:
                question = questions[question_urn]
                if question.get("type") in _CHOICE_QUESTION_TYPES:
                    resolved_value, unresolved = _resolve_choice_value(question, answer_raw)
                    if unresolved:
                        errors.append({
                            "row": row_index,
                            "reason": f"Unknown choice value(s) {unresolved} for question '{question_urn}'",
                        })
                    else:
                        entry["answers"][question_urn] = resolved_value
                else:
                    entry["answers"][question_urn] = answer_raw
        else:
            entry = pending.setdefault(ra.get_id(), {"ra": ra, "answers": {}, "result": None, "observation": None})

        if row.get("result"):
            entry["result"] = row.get("result")
        if row.get("observation"):
            entry["observation"] = row.get("observation")

    updated = 0
    for entry in pending.values():
        ra = entry["ra"]
        if not entry["answers"] and entry["result"] is None and entry["observation"] is None:
            continue
        if entry["answers"]:
            questions = ra.get_questions()
            final_answers = {}
            for q_urn in questions:
                if q_urn in entry["answers"]:
                    final_answers[q_urn] = entry["answers"][q_urn]
                else:
                    final_answers[q_urn] = None
            response = ra.update_answers(
                answers=final_answers,
                result=entry["result"],
                observation=entry["observation"],
                merge=False,
            )
        else:
            # Observation/result-only update: do not wipe existing saved answers
            response = ra.update_answers(
                answers={},
                result=entry["result"],
                observation=entry["observation"],
                merge=True,
            )
        if response is not None:
            updated += 1
        else:
            errors.append({
                "row": None,
                "reason": f"Failed to update requirement assessment '{ra.get_name()}' ({ra.get_id()})",
            })

    # Reset any requirement assessments belonging to this compliance assessment that are NOT in the answers file
    all_ra_ids = requirement_assessment_dict.get_requirement_assessment_id_list_from_compliance_assessment_id(compliance_assessment_id)
    cleared = 0
    for ra_id in all_ra_ids:
        if ra_id not in pending:
            ra = requirement_assessment_dict.requirement_assessments.get(ra_id)
            if ra and (not ra.is_unassessed_result() or ra.has_selected_answer()):
                questions = ra.get_questions()
                cleared_answers = {q_urn: None for q_urn in questions} if questions else {}
                res = ra.update_answers(
                    answers=cleared_answers,
                    result="not_assessed",
                    observation="",
                    merge=False,
                )
                if res is not None:
                    cleared += 1
    if cleared > 0:
        utils.log(f"Reset {cleared} untriggered/unmentioned requirement assessment(s) to not_assessed")

    for error in errors:
        utils.log(f"Answers import issue: {error}", level=logging.WARNING)
    utils.log(f"Answers import complete: {updated} requirement assessment(s) updated, {len(errors)} issue(s)")

    return {"updated": updated, "errors": errors}
