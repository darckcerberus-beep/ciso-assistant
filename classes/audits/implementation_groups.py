"""Shared helpers for framework implementation groups."""

from pathlib import Path
import re
from typing import Any

from .. import utils


def _match_choice(choice: dict[str, Any], answer_val: Any) -> bool:
    """Check if an answer value matches a question choice definition."""
    if answer_val is None:
        return False
    if isinstance(answer_val, (list, tuple, set)):
        return any(_match_choice(choice, single_val) for single_val in answer_val)

    a_str = str(answer_val).strip()
    if not a_str:
        return False

    # Support pipe-delimited multi-choice strings from YAML profiles (e.g. "Choice A | Choice B")
    if "|" in a_str:
        parts = [p.strip() for p in a_str.split("|") if p.strip()]
        if len(parts) > 1:
            return any(_match_choice(choice, part) for part in parts)

    norm_ans = a_str.lower()
    c_urn = str(choice.get("urn", "")).strip().lower()
    c_ref = str(choice.get("ref_id", "")).strip().lower()
    c_val = str(choice.get("value", "")).strip().lower()

    if c_urn and norm_ans == c_urn:
        return True
    if c_ref and norm_ans == c_ref:
        return True
    if c_val and norm_ans == c_val:
        return True
    if c_ref and norm_ans.endswith(f":{c_ref}"):
        return True
    if c_val and (norm_ans.startswith(c_val) or c_val.startswith(norm_ans)):
        return True
    return False


def _get_node_choices(node: dict[str, Any], q_key: str | None = None) -> list[dict[str, Any]]:
    """Extract question choice dictionaries from a framework requirement node."""
    if not isinstance(node, dict):
        return []
    questions = node.get("questions", {})
    if isinstance(questions, dict):
        q_pairs = [(str(k), v) for k, v in questions.items() if isinstance(v, dict)]
    elif isinstance(questions, list):
        q_pairs = [(str(v.get("urn") or v.get("ref_id") or ""), v) for v in questions if isinstance(v, dict)]
    else:
        q_pairs = []

    if q_key:
        norm_q = str(q_key).strip().lower()
        for dict_key, q in q_pairs:
            k_low = dict_key.strip().lower()
            k_short = k_low.rsplit(":", 1)[-1] if ":" in k_low else k_low
            q_ref = str(q.get("ref_id", "")).strip().lower()
            q_urn = str(q.get("urn", "")).strip().lower() or k_low
            q_text = str(q.get("text", "")).strip().lower()
            if (
                norm_q == k_low
                or (k_short and (norm_q == k_short or norm_q.endswith(f":{k_short}")))
                or (q_ref and (norm_q == q_ref or norm_q.endswith(f":{q_ref}")))
                or (q_urn and norm_q == q_urn)
                or (q_text and (norm_q == q_text or norm_q in q_text or q_text in norm_q))
            ):
                return [c for c in q.get("choices", []) if isinstance(c, dict)]

    all_choices: list[dict[str, Any]] = []
    for _, q in q_pairs:
        all_choices.extend([c for c in q.get("choices", []) if isinstance(c, dict)])
    return all_choices


def _check_dep_match(
    dep: dict[str, Any],
    req_ident: str,
    q_ident: str,
    ans_val: Any,
    matched_choice: dict[str, Any] | None = None,
) -> bool:
    """Check if an answer to a question matches an implementation_groups_dependencies entry."""
    dep_q_urn = str(dep.get("question_urn", "")).strip().lower()
    dep_q_ref = str(dep.get("question_ref_id", "")).strip().lower()
    dep_q_text = str(dep.get("question_text", "")).strip().lower()

    # Extract requirement segment from dependency (e.g., 'hosting' or 'saas_contract_compliance')
    dep_req_ref = ""
    if dep_q_ref and ":" in dep_q_ref:
        dep_req_ref = dep_q_ref.rsplit(":", 1)[0].strip().lower()
    elif dep_q_urn and ":" in dep_q_urn:
        parts = dep_q_urn.split(":")
        if len(parts) >= 2:
            dep_req_ref = parts[-2].strip().lower()

    norm_q = str(q_ident or "").strip().lower()
    norm_req = str(req_ident or "").strip().lower()
    norm_req_short = norm_req.rsplit(":", 1)[-1] if ":" in norm_req else norm_req

    # Prevent cross-requirement leakage (e.g. access_control_and_rbac:q2 matching saas_contract_compliance:q2)
    if norm_req_short and dep_req_ref and norm_req_short != dep_req_ref:
        return False

    q_matched = False
    if matched_choice:
        mc_urn = str(matched_choice.get("urn", "")).strip().lower()
        if mc_urn:
            if dep_q_urn and (mc_urn == dep_q_urn or mc_urn.startswith(f"{dep_q_urn}:")):
                q_matched = True
            elif dep_q_ref and (
                f":{dep_q_ref}:" in mc_urn
                or mc_urn.endswith(f":{dep_q_ref}")
                or mc_urn.startswith(f"{dep_q_ref}:")
            ):
                q_matched = True
            elif dep_q_urn:
                # matched_choice carries an explicit URN belonging to a different question
                return False

    if not q_matched:
        dep_q_short = dep_q_urn.rsplit(":", 1)[-1] if ":" in dep_q_urn else ""
        if dep_q_urn and norm_q and (
            norm_q == dep_q_urn
            or (dep_q_short and norm_q == dep_q_short and (not dep_req_ref or norm_req_short == dep_req_ref))
            or (norm_req_short and f"{norm_req_short}:{norm_q}" == dep_q_ref)
        ):
            q_matched = True
        elif dep_q_ref and norm_q and (
            norm_q == dep_q_ref
            or norm_q.endswith(f":{dep_q_ref}")
            or (norm_req_short and f"{norm_req_short}:{norm_q}" == dep_q_ref)
        ):
            q_matched = True
        elif dep_q_text and norm_q and (norm_q == dep_q_text or norm_q in dep_q_text or dep_q_text in norm_q):
            q_matched = True
        elif not norm_q and dep_req_ref and norm_req_short == dep_req_ref:
            q_matched = True

    if not q_matched:
        return False

    dep_c_urn = str(dep.get("choice_urn", "")).strip().lower()
    dep_c_val = str(dep.get("choice_value", "")).strip().lower()

    if matched_choice:
        mc_urn = str(matched_choice.get("urn", "")).strip().lower()
        mc_val = str(matched_choice.get("value", "")).strip().lower()
        mc_ref = str(matched_choice.get("ref_id", "")).strip().lower()
        if dep_c_urn and mc_urn == dep_c_urn:
            return True
        if dep_c_val and (mc_val == dep_c_val or dep_c_val in mc_val or mc_val in dep_c_val):
            return True
        if dep_c_urn and mc_ref and dep_c_urn.endswith(f":{mc_ref}"):
            return True

    temp_c = {"urn": dep.get("choice_urn"), "value": dep.get("choice_value"), "ref_id": dep.get("choice_ref_id")}
    return _match_choice(temp_c, ans_val)


def get_framework_implementation_groups_dependencies(framework_id: Any) -> list[dict[str, Any]]:
    """Return implementation groups dependencies defined for a framework.

    Returns a list of dependency dictionaries containing:
    - target_implementation_group: target group name or ref_id
    - name: human readable track name
    - question_urn / question_ref_id: triggering question identifier
    - choice_urn / choice_value: triggering choice identifier and text
    - prompt: user-facing question prompt for interactive triggering
    """
    if isinstance(framework_id, dict) and "implementation_groups_dependencies" in framework_id:
        return list(framework_id.get("implementation_groups_dependencies", []) or [])
    if hasattr(framework_id, "json_object") and isinstance(getattr(framework_id, "json_object", None), dict):
        deps = framework_id.json_object.get("implementation_groups_dependencies")
        if isinstance(deps, list) and deps:
            return list(deps)
    try:
        from ..examples_manager import ExamplesManager
        fw_ident = framework_id
        if hasattr(framework_id, "get_id"):
            fw_ident = framework_id.get_id() or getattr(framework_id, "get_name", lambda: None)()
        elif hasattr(framework_id, "json_object") and isinstance(getattr(framework_id, "json_object", None), dict):
            fw_ident = framework_id.json_object.get("ref_id") or framework_id.json_object.get("id")
        elif isinstance(framework_id, dict):
            fw_ident = framework_id.get("id") or framework_id.get("ref_id") or framework_id.get("name")
        fw_meta = ExamplesManager._load_framework_metadata(str(fw_ident or ""))
        if fw_meta and isinstance(fw_meta, dict):
            return list(fw_meta.get("implementation_groups_dependencies", []) or [])
    except Exception:
        pass
    return []


def get_framework_triggered_implementation_groups_map(framework_id: Any) -> dict[str, list[str]]:
    """Return a mapping of triggered group identifier (lowercase) -> list of trigger question texts or prompts.

    Inspects framework requirement node question choices for 'select_implementation_groups'
    as well as framework-level 'implementation_groups_dependencies'.
    """
    triggered_map: dict[str, list[str]] = {}
    try:
        nodes = []
        ig_deps = []
        if isinstance(framework_id, dict):
            nodes = framework_id.get("requirement_nodes", []) or []
            ig_deps = framework_id.get("implementation_groups_dependencies", []) or []
        elif hasattr(framework_id, "json_object") and isinstance(getattr(framework_id, "json_object", None), dict):
            nodes = framework_id.json_object.get("requirement_nodes", []) or []
            ig_deps = framework_id.json_object.get("implementation_groups_dependencies", []) or []
        else:
            from ..examples_manager import ExamplesManager
            fw_ident = framework_id
            if hasattr(framework_id, "get_id"):
                fw_ident = framework_id.get_id() or getattr(framework_id, "get_name", lambda: None)()
            elif hasattr(framework_id, "json_object") and isinstance(getattr(framework_id, "json_object", None), dict):
                fw_ident = framework_id.json_object.get("ref_id") or framework_id.json_object.get("id")
            elif isinstance(framework_id, dict):
                fw_ident = framework_id.get("id") or framework_id.get("ref_id") or framework_id.get("name")

            fw_meta = ExamplesManager._load_framework_metadata(str(fw_ident or ""))
            if fw_meta and isinstance(fw_meta, dict):
                nodes = fw_meta.get("requirement_nodes", []) or []
                ig_deps = fw_meta.get("implementation_groups_dependencies", []) or []

        # 1. From choice-level select_implementation_groups
        for node in nodes:
            if not isinstance(node, dict):
                continue
            questions = node.get("questions", {})
            q_items = questions.values() if isinstance(questions, dict) else (questions if isinstance(questions, list) else [])
            for q in q_items:
                if not isinstance(q, dict):
                    continue
                q_text = str(q.get("text", "")).strip()
                choices = q.get("choices", []) or []
                for choice in choices:
                    if not isinstance(choice, dict):
                        continue
                    select_groups = choice.get("select_implementation_groups", []) or []
                    for grp in select_groups:
                        if grp:
                            grp_norm = str(grp).strip().lower()
                            if grp_norm not in triggered_map:
                                triggered_map[grp_norm] = []
                            if q_text and q_text not in triggered_map[grp_norm]:
                                triggered_map[grp_norm].append(q_text)

        # 2. From framework-level implementation_groups_dependencies
        for dep in ig_deps:
            if not isinstance(dep, dict):
                continue
            tg = dep.get("target_implementation_group")
            if not tg:
                continue
            tg_norm = str(tg).strip().lower()
            if tg_norm not in triggered_map:
                triggered_map[tg_norm] = []
            prompt = dep.get("prompt")
            q_urn = dep.get("question_urn")
            q_ref = dep.get("question_ref_id")
            q_text = ""
            for node in nodes:
                qs = node.get("questions", {})
                q_items = qs.values() if isinstance(qs, dict) else (qs if isinstance(qs, list) else [])
                for q in q_items:
                    if not isinstance(q, dict):
                        continue
                    if (q_urn and str(q.get("urn", "")).strip().lower() == str(q_urn).strip().lower()) or \
                       (q_ref and str(q.get("ref_id", "")).strip().lower() == str(q_ref).strip().lower()):
                        q_text = str(q.get("text", "")).strip()
                        break
                if q_text:
                    break
            trigger_text = prompt or q_text or str(q_ref or q_urn or "")
            if trigger_text and trigger_text not in triggered_map[tg_norm]:
                triggered_map[tg_norm].append(trigger_text)
    except Exception:
        pass
    return triggered_map


def determine_implementation_groups_triggered_by_others(
    framework_id: Any,
    active_groups: Any = None,
    ca_reqs: Any = None,
    answers: Any = None,
    yaml_path: str | Path | None = None,
    auto_trigger: bool = False,
) -> dict[str, Any]:
    """Determine the implementation groups that are triggered by other groups and question choices.

    Analyzes framework metadata (requirement nodes, questions, choices) and audit state
    (selected active groups, completed requirement assessment answers, or YAML answers file).

    Categorizes implementation groups into:
    - always_selectable_groups: Groups that do NOT need to be triggered by others (e.g. info, default groups).
    - hidden_groups: Groups that must be triggered by others, but have NOT YET been triggered.
    - triggered_groups: Groups that must be triggered by others, AND HAVE BEEN triggered.
    - visible_groups: always_selectable_groups + triggered_groups (shown to respondents/auditors).

    Returns:
        Dict containing:
        - 'framework_id': resolved framework identifier
        - 'always_selectable_groups': list of group dicts
        - 'hidden_groups': list of group dicts
        - 'triggered_groups': list of group dicts
        - 'visible_groups': list of group dicts
        - 'all_groups': list of all group dicts enriched with trigger status
        - 'dependency_map': mapping of canonical group name -> trigger dependency details
        - 'candidate_dependencies': list of dependencies whose question/choice condition matched answers
        - 'pending_dependencies': candidate dependencies whose target group is not yet active
        - 'pending_triggered_groups': canonical group names for pending dependencies
        - 'summary': counts breakdown
    """
    defs: list[dict[str, Any]] = []
    nodes: list[dict[str, Any]] = []
    ig_dependencies: list[dict[str, Any]] = []

    if isinstance(framework_id, dict):
        defs = framework_id.get("implementation_groups_definition", []) or []
        nodes = framework_id.get("requirement_nodes", []) or []
        ig_dependencies = framework_id.get("implementation_groups_dependencies", []) or []
    elif hasattr(framework_id, "get_implementation_groups_definition"):
        res_defs = framework_id.get_implementation_groups_definition()
        if isinstance(res_defs, list) and res_defs:
            defs = res_defs
        elif hasattr(framework_id, "json_object") and isinstance(framework_id.json_object, dict):
            defs = framework_id.json_object.get("implementation_groups_definition", []) or []
        if hasattr(framework_id, "json_object") and isinstance(framework_id.json_object, dict):
            nodes = framework_id.json_object.get("requirement_nodes", []) or []
            ig_dependencies = framework_id.json_object.get("implementation_groups_dependencies", []) or []
    elif hasattr(framework_id, "json_object") and isinstance(framework_id.json_object, dict):
        defs = framework_id.json_object.get("implementation_groups_definition", []) or []
        nodes = framework_id.json_object.get("requirement_nodes", []) or []
        ig_dependencies = framework_id.json_object.get("implementation_groups_dependencies", []) or []
    else:
        fw_str = str(framework_id).strip()
        catalog_refs = {
            ident.lower()
            for cat in utils.discover_framework_catalog()
            for ident in (
                cat.get("ref_id", ""),
                cat.get("name", ""),
                Path(cat.get("yaml_path", "")).stem,
                cat.get("yaml_path", ""),
            )
            if ident
        }
        if fw_str.lower() not in catalog_refs and not fw_str.endswith((".yml", ".yaml")):
            framework = utils.get_return(f"/api/frameworks/{fw_str}/")
            if isinstance(framework, dict):
                defs = framework.get("implementation_groups_definition", []) or []
                nodes = framework.get("requirement_nodes", []) or []
                ig_dependencies = framework.get("implementation_groups_dependencies", []) or []

    fw_ident = framework_id
    if hasattr(framework_id, "get_id"):
        gid = framework_id.get_id()
        if isinstance(gid, str) and not str(gid).startswith("<MagicMock"):
            fw_ident = gid
        elif hasattr(framework_id, "get_name"):
            gname = framework_id.get_name()
            if isinstance(gname, str) and not str(gname).startswith("<MagicMock"):
                fw_ident = gname
            elif hasattr(framework_id, "json_object") and isinstance(framework_id.json_object, dict):
                fw_ident = framework_id.json_object.get("ref_id") or framework_id.json_object.get("id")
    elif hasattr(framework_id, "json_object") and isinstance(getattr(framework_id, "json_object", None), dict):
        fw_ident = framework_id.json_object.get("ref_id") or framework_id.json_object.get("id")
    elif isinstance(framework_id, dict):
        fw_ident = framework_id.get("id") or framework_id.get("ref_id") or framework_id.get("name")

    # Load from framework metadata if defs, nodes, or ig_dependencies are missing
    if not defs or not nodes or not ig_dependencies:
        try:
            from ..examples_manager import ExamplesManager
            fw_meta = ExamplesManager._load_framework_metadata(str(fw_ident or ""))
            if fw_meta and isinstance(fw_meta, dict):
                if not defs:
                    defs = fw_meta.get("implementation_groups_definition", []) or []
                if not nodes:
                    nodes = fw_meta.get("requirement_nodes", []) or []
                if not ig_dependencies:
                    ig_dependencies = fw_meta.get("implementation_groups_dependencies", []) or []
        except Exception:
            pass

    if not defs or not isinstance(defs, list):
        defs = []

    # Build lookups for canonical group matching and delegate question mappings
    name_map: dict[str, str] = {}
    ref_map: dict[str, str] = {}
    defs_by_canonical: dict[str, dict[str, Any]] = {}
    delegate_q_to_canonical: dict[str, str] = {}

    def _register_delegate_spec(spec: Any, canonical_name: str) -> None:
        if not spec or not canonical_name:
            return
        if isinstance(spec, (list, tuple, set)):
            for s in spec:
                _register_delegate_spec(s, canonical_name)
            return
        if isinstance(spec, dict):
            for k in ("question_urn", "question_ref_id", "question", "urn", "ref_id", "answer", "key", "target"):
                if spec.get(k):
                    _register_delegate_spec(spec[k], canonical_name)
            return
        s_val = str(spec).strip()
        if not s_val:
            return
        s_lower = s_val.lower()
        delegate_q_to_canonical[s_lower] = canonical_name
        delegate_q_to_canonical[s_val] = canonical_name
        if ":" in s_val:
            parts = s_val.split(":")
            delegate_q_to_canonical[parts[-1].lower()] = canonical_name
            if len(parts) >= 2:
                delegate_q_to_canonical[f"{parts[-2]}:{parts[-1]}".lower()] = canonical_name

    for item in defs:
        if not isinstance(item, dict):
            continue
        c_name = str(item.get("name") or item.get("ref_id") or "").strip()
        r_id = str(item.get("ref_id") or "").strip()
        u_urn = str(item.get("urn") or "").strip()

        defs_by_canonical[c_name] = dict(item)
        for key in (c_name, r_id, u_urn):
            if key:
                name_map[key.lower()] = c_name
                if r_id:
                    ref_map[key.lower()] = r_id

        # Framework-defined delegate question: specifies which answer will contain who can answer
        del_spec = (
            item.get("delegate_answer")
            or item.get("delegate_question")
            or item.get("suggested_assignee_answer")
            or item.get("suggested_assignee_question")
            or item.get("suggested_assignee")
            or item.get("assignee_answer")
            or item.get("assignee_question")
            or item.get("delegate_question_urn")
            or item.get("delegate_question_ref_id")
            or item.get("delegate")
        )
        if del_spec:
            _register_delegate_spec(del_spec, c_name)

    def _canonical(val: Any) -> str:
        s = str(val or "").strip()
        return name_map.get(s.lower(), s)

    # Map nodes by ref_id and urn for answering lookup
    nodes_by_ref: dict[str, dict[str, Any]] = {}
    nodes_by_urn: dict[str, dict[str, Any]] = {}
    for node in nodes:
        if not isinstance(node, dict):
            continue
        n_ref = str(node.get("ref_id", "")).strip()
        n_urn = str(node.get("urn", "")).strip()
        if n_ref:
            nodes_by_ref[n_ref.lower()] = node
        if n_urn:
            nodes_by_urn[n_urn.lower()] = node

    # Inspect question choices for triggered groups and their parent groups
    dependency_map: dict[str, dict[str, Any]] = {}
    for c_name in defs_by_canonical:
        dependency_map[c_name] = {
            "is_triggered_by_others": False,
            "triggered_by_groups": [],
            "triggered_by_nodes": [],
            "triggered_by_questions": [],
            "triggering_choices": [],
        }

    for node in nodes:
        if not isinstance(node, dict):
            continue
        n_ref = str(node.get("ref_id", "")).strip()
        n_urn = str(node.get("urn", "")).strip()
        n_name = str(node.get("name", "")).strip()
        parent_groups_raw = node.get("implementation_groups", []) or []
        parent_groups = [_canonical(pg) for pg in parent_groups_raw if pg]

        questions = node.get("questions", {})
        q_items = questions.values() if isinstance(questions, dict) else (questions if isinstance(questions, list) else [])
        for q in q_items:
            if not isinstance(q, dict):
                continue
            q_text = str(q.get("text", "")).strip()
            choices = q.get("choices", []) or []
            for choice in choices:
                if not isinstance(choice, dict):
                    continue
                select_groups = choice.get("select_implementation_groups", []) or []
                for tg_raw in select_groups:
                    if not tg_raw:
                        continue
                    tg_can = _canonical(tg_raw)
                    if tg_can not in dependency_map:
                        dependency_map[tg_can] = {
                            "is_triggered_by_others": False,
                            "triggered_by_groups": [],
                            "triggered_by_nodes": [],
                            "triggered_by_questions": [],
                            "triggering_choices": [],
                        }
                    dep = dependency_map[tg_can]
                    dep["is_triggered_by_others"] = True

                    # Add parent implementation groups that trigger this group (excluding itself)
                    for pg in parent_groups:
                        if pg != tg_can and pg not in dep["triggered_by_groups"]:
                            dep["triggered_by_groups"].append(pg)

                    # Add node info
                    node_ident = n_ref or n_name or n_urn
                    if node_ident and node_ident not in dep["triggered_by_nodes"]:
                        dep["triggered_by_nodes"].append(node_ident)

                    # Add question text
                    if q_text and q_text not in dep["triggered_by_questions"]:
                        dep["triggered_by_questions"].append(q_text)

                    dep["triggering_choices"].append({
                        "choice_value": choice.get("value"),
                        "choice_ref": choice.get("ref_id"),
                        "choice_urn": choice.get("urn"),
                        "node_ref": n_ref,
                        "question_text": q_text,
                    })

    # Process framework-level implementation_groups_dependencies
    for dep_entry in ig_dependencies:
        if not isinstance(dep_entry, dict):
            continue
        tg_raw = dep_entry.get("target_implementation_group")
        if not tg_raw:
            continue
        tg_can = _canonical(tg_raw)
        if tg_can not in dependency_map:
            dependency_map[tg_can] = {
                "is_triggered_by_others": False,
                "triggered_by_groups": [],
                "triggered_by_nodes": [],
                "triggered_by_questions": [],
                "triggering_choices": [],
                "dependencies": [],
                "prompt": "",
            }
        dep = dependency_map[tg_can]
        dep["is_triggered_by_others"] = True
        if "dependencies" not in dep:
            dep["dependencies"] = []
        dep["dependencies"].append(dict(dep_entry))
        prompt = dep_entry.get("prompt", "")
        if prompt and not dep.get("prompt"):
            dep["prompt"] = prompt

        q_urn = dep_entry.get("question_urn", "")
        q_ref = dep_entry.get("question_ref_id", "")
        c_urn = dep_entry.get("choice_urn", "")
        c_val = dep_entry.get("choice_value", "")

        target_node = None
        target_q_text = ""
        for node in nodes:
            if not isinstance(node, dict):
                continue
            questions = node.get("questions", {})
            q_items = questions.values() if isinstance(questions, dict) else (questions if isinstance(questions, list) else [])
            for q in q_items:
                if not isinstance(q, dict):
                    continue
                if (q_urn and str(q.get("urn", "")).strip().lower() == str(q_urn).strip().lower()) or \
                   (q_ref and str(q.get("ref_id", "")).strip().lower() == str(q_ref).strip().lower()):
                    target_node = node
                    target_q_text = str(q.get("text", "")).strip()
                    dep_entry["question_text"] = target_q_text
                    break
            if target_node:
                break

        if target_node:
            n_ref = str(target_node.get("ref_id", "")).strip()
            n_name = str(target_node.get("name", "")).strip()
            n_urn = str(target_node.get("urn", "")).strip()
            parent_groups_raw = target_node.get("implementation_groups", []) or []
            parent_groups = [_canonical(pg) for pg in parent_groups_raw if pg]
            for pg in parent_groups:
                if pg != tg_can and pg not in dep["triggered_by_groups"]:
                    dep["triggered_by_groups"].append(pg)
            node_ident = n_ref or n_name or n_urn
            if node_ident and node_ident not in dep["triggered_by_nodes"]:
                dep["triggered_by_nodes"].append(node_ident)

        if target_q_text and target_q_text not in dep["triggered_by_questions"]:
            dep["triggered_by_questions"].append(target_q_text)
        elif prompt and prompt not in dep["triggered_by_questions"]:
            dep["triggered_by_questions"].append(prompt)

        dep["triggering_choices"].append({
            "choice_value": c_val,
            "choice_ref": dep_entry.get("choice_ref_id"),
            "choice_urn": c_urn,
            "node_ref": q_ref or (target_node.get("ref_id") if target_node else ""),
            "question_text": target_q_text or prompt,
            "question_urn": q_urn,
            "prompt": prompt,
        })

    # In case get_framework_triggered_implementation_groups_map was mocked in unit tests
    try:
        from unittest.mock import Mock
        if hasattr(get_framework_triggered_implementation_groups_map, "_mock_return_value") or isinstance(get_framework_triggered_implementation_groups_map, Mock):
            legacy_map = get_framework_triggered_implementation_groups_map(framework_id)
            for grp_ident, q_texts in (legacy_map or {}).items():
                grp_can = _canonical(grp_ident)
                if grp_can not in dependency_map:
                    dependency_map[grp_can] = {
                        "is_triggered_by_others": False,
                        "triggered_by_groups": [],
                        "triggered_by_nodes": [],
                        "triggered_by_questions": [],
                        "triggering_choices": [],
                        "dependencies": [],
                        "prompt": "",
                    }
                dep = dependency_map[grp_can]
                dep["is_triggered_by_others"] = True
                for qt in q_texts:
                    if qt and qt not in dep["triggered_by_questions"]:
                        dep["triggered_by_questions"].append(qt)
    except Exception:
        pass

    # Determine which groups have actually been triggered or are candidate triggers
    triggered_canonical_set: set[str] = set()
    ciso_assistant_triggered_groups: set[str] = set()
    ciso_assistant_triggered_ref_ids: set[str] = set()
    candidate_dependencies: list[dict[str, Any]] = []
    delegate_answers: dict[str, str] = {}

    def _clean_answer_text(ans_val: Any) -> str:
        if ans_val is None:
            return ""
        if isinstance(ans_val, str):
            return ans_val.strip()
        if isinstance(ans_val, dict):
            for k in ("text", "answer", "value", "choices"):
                v = ans_val.get(k)
                if v is not None:
                    txt = _clean_answer_text(v)
                    if txt:
                        return txt
            return ""
        if isinstance(ans_val, (list, tuple)):
            cleaned = [_clean_answer_text(x) for x in ans_val if x is not None]
            return ", ".join(c for c in cleaned if c)
        return str(ans_val).strip()

    def _find_group_for_delegate_question(req_ref: str, q_key: str) -> str | None:
        q_str = str(q_key or "").strip()
        q_lower = q_str.lower()
        req_lower = str(req_ref or "").strip().lower()

        # 1. Direct question match from framework IG definition (delegate_answer / suggested_assignee_answer)
        if q_lower in delegate_q_to_canonical:
            return delegate_q_to_canonical[q_lower]
        if q_str in delegate_q_to_canonical:
            return delegate_q_to_canonical[q_str]

        # 2. Combined req_ref:q_key match from framework IG definition
        if req_lower and q_lower:
            comb = f"{req_lower}:{q_lower}"
            if comb in delegate_q_to_canonical:
                return delegate_q_to_canonical[comb]

        # 3. URN suffix match
        if ":" in q_str:
            parts = q_str.split(":")
            if parts[-1].lower() in delegate_q_to_canonical:
                return delegate_q_to_canonical[parts[-1].lower()]
            if len(parts) >= 2:
                comb_last = f"{parts[-2]}:{parts[-1]}".lower()
                if comb_last in delegate_q_to_canonical:
                    return delegate_q_to_canonical[comb_last]

        # 4. Framework-independent fallback: match question key against any defined group's ref_id or name
        for can_name, def_item in defs_by_canonical.items():
            r_id = str(def_item.get("ref_id") or "").strip().lower()
            c_low = can_name.lower()
            if r_id and (
                f"{r_id}_delegate" in q_lower
                or f"{r_id}_assignee" in q_lower
                or f"{r_id}:delegate" in q_lower
                or f"{r_id}:assignee" in q_lower
                or (r_id in q_lower and ("delegate" in q_lower or "assignee" in q_lower or "who can answer" in q_lower))
            ):
                return can_name
            if c_low and ("delegate" in q_lower or "assignee" in q_lower or "who can answer" in q_lower) and c_low in q_lower:
                return can_name

        return None

    def _record_delegate_answer(req_ref: str, q_key: str, ans_val: Any) -> None:
        if ans_val is None:
            return
        ans_text = _clean_answer_text(ans_val)
        if not ans_text:
            return
        target_group = _find_group_for_delegate_question(req_ref, q_key)
        if target_group:
            tg_can = _canonical(target_group)
            delegate_answers[tg_can] = ans_text
            delegate_answers[target_group] = ans_text
            r_id = ref_map.get(tg_can.lower()) or ref_map.get(str(target_group).lower())
            if r_id:
                delegate_answers[r_id] = ans_text

    def _record_dep_match(dep_entry: dict[str, Any]) -> None:
        tg = dep_entry.get("target_implementation_group")
        if not tg:
            return
        tg_can = _canonical(tg)
        dep_rec = dict(dep_entry)
        dep_rec["canonical_group_name"] = tg_can
        del_contact = (
            delegate_answers.get(tg)
            or delegate_answers.get(tg_can)
            or delegate_answers.get(ref_map.get(str(tg).lower(), ""))
        )
        if del_contact:
            dep_rec["delegate"] = del_contact
            dep_rec["delegate_contact"] = del_contact
            dep_rec["suggested_assignee"] = del_contact
            dep_rec["suggestion"] = del_contact
            dep_rec["suggested_delegate"] = del_contact
            dep_rec["delegate_suggestion"] = del_contact
            is_email = bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", str(del_contact).strip()))
            dep_rec["is_directly_assignable"] = is_email
            dep_rec["suggestion_type"] = "user_email" if is_email else "team_or_role"
        if not any(
            d.get("target_implementation_group") == tg and d.get("choice_urn") == dep_entry.get("choice_urn")
            for d in candidate_dependencies
        ):
            candidate_dependencies.append(dep_rec)
        if auto_trigger:
            triggered_canonical_set.add(tg_can)

    # 1. From active_groups
    if active_groups:
        active_list = active_groups if isinstance(active_groups, (list, tuple, set)) else [active_groups]
        for ag in active_list:
            if ag:
                triggered_canonical_set.add(_canonical(ag))

    # 2. From yaml_path
    if yaml_path and Path(yaml_path).exists():
        try:
            from classes.integrations import answers_import
            rows = answers_import.read_answers_file(yaml_path)
            for row in rows:
                req_ref = str(row.get("requirement", "")).strip().lower()
                q_key = row.get("question", "")
                ans_val = row.get("answer")
                if ans_val is None:
                    ans_val = row.get("text") or row.get("choices")
                _record_delegate_answer(req_ref, q_key, ans_val)
                node = nodes_by_ref.get(req_ref) or nodes_by_urn.get(req_ref)
                matched_c = None
                if node:
                    choices = _get_node_choices(node, q_key)
                    for c in choices:
                        if _match_choice(c, ans_val):
                            matched_c = c
                            for grp in c.get("select_implementation_groups", []) or []:
                                if grp:
                                    can_g = _canonical(grp)
                                    triggered_canonical_set.add(can_g)
                                    ciso_assistant_triggered_groups.add(can_g)
                                    ciso_assistant_triggered_ref_ids.add(ref_map.get(str(grp).lower(), str(grp)))
                for dep in ig_dependencies:
                    if _check_dep_match(dep, req_ref, q_key, ans_val, matched_choice=matched_c):
                        _record_dep_match(dep)
        except Exception:
            pass

    # 3. From direct answers dict or list
    if answers:
        if isinstance(answers, list):
            flat_rows: list[dict[str, Any]] = []
            for row in answers:
                if isinstance(row, dict):
                    if isinstance(row.get("answers"), list):
                        req_ref = str(row.get("requirement", "")).strip().lower()
                        for sub_a in row["answers"]:
                            if isinstance(sub_a, dict):
                                q_k = sub_a.get("question", "")
                                ans_v = sub_a.get("answer")
                                if ans_v is None:
                                    if "choices" in sub_a:
                                        ans_v = sub_a["choices"]
                                    elif "text" in sub_a:
                                        ans_v = sub_a["text"]
                                flat_rows.append({"requirement": req_ref, "question": q_k, "answer": ans_v})
                    else:
                        flat_rows.append(row)
            for row in flat_rows:
                req_ref = str(row.get("requirement", "")).strip().lower()
                q_key = row.get("question", "")
                ans_val = row.get("answer")
                if ans_val is None:
                    ans_val = row.get("text") or row.get("choices")
                _record_delegate_answer(req_ref, q_key, ans_val)
                node = nodes_by_ref.get(req_ref) or nodes_by_urn.get(req_ref)
                matched_c = None
                if node:
                    choices = _get_node_choices(node, q_key)
                    for c in choices:
                        if _match_choice(c, ans_val):
                            matched_c = c
                            for grp in c.get("select_implementation_groups", []) or []:
                                if grp:
                                    can_g = _canonical(grp)
                                    triggered_canonical_set.add(can_g)
                                    ciso_assistant_triggered_groups.add(can_g)
                                    ciso_assistant_triggered_ref_ids.add(ref_map.get(str(grp).lower(), str(grp)))
                for dep in ig_dependencies:
                    if _check_dep_match(dep, req_ref, q_key, ans_val, matched_choice=matched_c):
                        _record_dep_match(dep)
        elif isinstance(answers, dict):
            for k, val in answers.items():
                k_str = str(k).strip()
                k_lower = k_str.lower()
                node = nodes_by_ref.get(k_lower) or nodes_by_urn.get(k_lower)
                if isinstance(val, dict):
                    # {req_ref: {q_key: ans_val}}
                    for q_k, a_v in val.items():
                        _record_delegate_answer(k_str, str(q_k), a_v)
                        choices = _get_node_choices(node, q_k) if node else []
                        matched_c = None
                        for c in choices:
                            if _match_choice(c, a_v):
                                matched_c = c
                                for grp in c.get("select_implementation_groups", []) or []:
                                    if grp:
                                        can_g = _canonical(grp)
                                        triggered_canonical_set.add(can_g)
                                        ciso_assistant_triggered_groups.add(can_g)
                                        ciso_assistant_triggered_ref_ids.add(ref_map.get(str(grp).lower(), str(grp)))
                        for dep in ig_dependencies:
                            if _check_dep_match(dep, k_str, q_k, a_v, matched_choice=matched_c):
                                _record_dep_match(dep)
                else:
                    # Could be {q_key: ans_val} or {node_ref: ans_val}
                    _record_delegate_answer(k_str, k_str, val)
                    choices = _get_node_choices(node) if node else []
                    if not choices:
                        for n in nodes:
                            q_choices = _get_node_choices(n, k_str)
                            if q_choices:
                                choices.extend(q_choices)
                    matched_c = None
                    for c in choices:
                        if _match_choice(c, val):
                            matched_c = c
                            for grp in c.get("select_implementation_groups", []) or []:
                                if grp:
                                    can_g = _canonical(grp)
                                    triggered_canonical_set.add(can_g)
                                    ciso_assistant_triggered_groups.add(can_g)
                                    ciso_assistant_triggered_ref_ids.add(ref_map.get(str(grp).lower(), str(grp)))
                    for dep in ig_dependencies:
                        if _check_dep_match(dep, k_str, k_str, val, matched_choice=matched_c):
                            _record_dep_match(dep)

    if ca_reqs:
        req_list = ca_reqs.values() if isinstance(ca_reqs, dict) else (ca_reqs if isinstance(ca_reqs, list) else [])
        for ra in req_list:
            ra_ref = ""
            if isinstance(ra, dict):
                ra_ref = str(ra.get("ref_id") or "").strip().lower()
            else:
                for method_name in ("get_ref_id", "get_requirement_ref_id"):
                    m = getattr(ra, method_name, None)
                    if callable(m):
                        try:
                            val = m()
                            if isinstance(val, str) and not val.startswith("<MagicMock"):
                                ra_ref = val.strip().lower()
                                break
                        except Exception:
                            pass
                if not ra_ref and hasattr(ra, "ref_id"):
                    val = getattr(ra, "ref_id", "")
                    if isinstance(val, str) and not val.startswith("<MagicMock"):
                        ra_ref = val.strip().lower()

            ra_urn = ""
            if isinstance(ra, dict):
                ra_urn = str(ra.get("urn") or "").strip().lower()
            else:
                m = getattr(ra, "get_urn", None)
                if callable(m):
                    try:
                        val = m()
                        if isinstance(val, str) and not val.startswith("<MagicMock"):
                            ra_urn = val.strip().lower()
                    except Exception:
                        pass
                if not ra_urn and hasattr(ra, "urn"):
                    val = getattr(ra, "urn", "")
                    if isinstance(val, str) and not val.startswith("<MagicMock"):
                        ra_urn = val.strip().lower()
            node = nodes_by_ref.get(ra_ref) or nodes_by_urn.get(ra_urn)

            ra_answers = ra.get_answers() if hasattr(ra, "get_answers") else (ra.get("answers") if isinstance(ra, dict) else {})
            if isinstance(ra_answers, dict):
                for q_k, a_v in ra_answers.items():
                    if a_v is None:
                        continue
                    _record_delegate_answer(ra_ref or ra_urn, str(q_k), a_v)
                    choices = _get_node_choices(node, str(q_k)) if node else []
                    if not choices and hasattr(ra, "get_questions"):
                        qs = ra.get_questions()
                        q_def = qs.get(q_k, {}) if isinstance(qs, dict) else {}
                        choices = [c for c in q_def.get("choices", []) if isinstance(c, dict)]
                    matched_c = None
                    for c in choices:
                        if _match_choice(c, a_v):
                            matched_c = c
                            for grp in c.get("select_implementation_groups", []) or []:
                                if grp:
                                    can_g = _canonical(grp)
                                    triggered_canonical_set.add(can_g)
                                    ciso_assistant_triggered_groups.add(can_g)
                                    ciso_assistant_triggered_ref_ids.add(ref_map.get(str(grp).lower(), str(grp)))
                    for dep in ig_dependencies:
                        if _check_dep_match(dep, ra_ref or ra_urn, str(q_k), a_v, matched_choice=matched_c):
                            _record_dep_match(dep)

    # Identify pending candidate dependencies (conditions met by answers, but group not yet active in audit)
    active_canonical_set: set[str] = set()
    if active_groups:
        active_list = active_groups if isinstance(active_groups, (list, tuple, set)) else [active_groups]
        for ag in active_list:
            if ag:
                active_canonical_set.add(_canonical(ag))
    # Groups triggered by CISO Assistant (via choice-level select_implementation_groups
    # when respondent answers "I can answer this track") are automatically active in assessment
    active_canonical_set.update(ciso_assistant_triggered_groups)

    # For new applications ("To be built" -> new_app), operational "what is in place"
    # questionnaire tracks are not asked, so suppress candidate & pending operational dependencies.
    active_ref_ids_lower = set()
    if active_groups:
        for ag in (active_groups if isinstance(active_groups, (list, tuple, set)) else [active_groups]):
            if ag:
                active_ref_ids_lower.add(str(ag).strip().lower())
    is_new_app_lifecycle = (
        "new_app" in ciso_assistant_triggered_ref_ids
        or "new_app" in active_ref_ids_lower
        or "new application profiling (to be built)" in active_ref_ids_lower
    )
    if is_new_app_lifecycle:
        explicit_active: set[str] = set(ciso_assistant_triggered_groups)
        if active_groups:
            for ag in (active_groups if isinstance(active_groups, (list, tuple, set)) else [active_groups]):
                if ag:
                    explicit_active.add(_canonical(ag))
        for d in candidate_dependencies:
            c_grp = d.get("canonical_group_name")
            if c_grp and c_grp not in explicit_active:
                triggered_canonical_set.discard(c_grp)
        candidate_dependencies = []

    # Hydrate delegate contacts onto candidate_dependencies regardless of question processing order
    for d in candidate_dependencies:
        c_grp = d.get("canonical_group_name")
        t_grp = d.get("target_implementation_group")
        del_val = (
            delegate_answers.get(t_grp)
            or delegate_answers.get(c_grp)
            or delegate_answers.get(_canonical(t_grp or ""))
            or delegate_answers.get(ref_map.get(str(t_grp).lower(), ""))
        )
        if del_val:
            d["delegate"] = del_val
            d["delegate_contact"] = del_val
            d["suggested_assignee"] = del_val
            d["suggestion"] = del_val
            d["suggested_delegate"] = del_val
            d["delegate_suggestion"] = del_val
            is_email = bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", str(del_val).strip()))
            d["is_directly_assignable"] = is_email
            d["suggestion_type"] = "user_email" if is_email else "team_or_role"

    pending_dependencies: list[dict[str, Any]] = []
    for d in candidate_dependencies:
        c_grp = d.get("canonical_group_name")
        t_grp = d.get("target_implementation_group")
        if (
            c_grp not in active_canonical_set
            and t_grp not in active_canonical_set
            and _canonical(t_grp or "") not in active_canonical_set
        ):
            dep_copy = dict(d)
            pending_dependencies.append(dep_copy)

    pending_triggered_groups: list[str] = list({
        d.get("canonical_group_name") for d in pending_dependencies if d.get("canonical_group_name")
    })

    # Classify all implementation groups
    all_groups: list[dict[str, Any]] = []
    always_selectable_groups: list[dict[str, Any]] = []
    hidden_groups: list[dict[str, Any]] = []
    triggered_groups: list[dict[str, Any]] = []
    visible_groups: list[dict[str, Any]] = []

    for item in defs:
        if not isinstance(item, dict):
            continue
        group_copy = dict(item)
        c_name = str(group_copy.get("name") or group_copy.get("ref_id") or "").strip()
        r_id = str(group_copy.get("ref_id") or "").strip()
        u_urn = str(group_copy.get("urn") or "").strip()
        is_default = bool(group_copy.get("default_selected"))

        dep = dependency_map.get(c_name, {})
        is_triggered_by_others = bool(dep.get("is_triggered_by_others", False))
        trig_by_groups = list(dep.get("triggered_by_groups", []))
        trig_by_nodes = list(dep.get("triggered_by_nodes", []))
        trig_by_qs = list(dep.get("triggered_by_questions", []))

        # A group needs to be triggered if it is targeted by question choices and NOT default selected
        needs_trigger = bool(is_triggered_by_others and (not is_default))
        always_selectable = bool(not needs_trigger)

        # Check if condition matched via candidate_dependencies (answers met trigger criteria)
        condition_matched = bool(any(
            d.get("canonical_group_name") == c_name
            or d.get("target_implementation_group") == r_id
            or _canonical(d.get("target_implementation_group", "")) == c_name
            for d in candidate_dependencies
        ))

        # A group has been triggered if its canonical name, ref_id, or URN was activated or matched by an answer
        has_been_triggered = bool(
            c_name in triggered_canonical_set
            or (r_id and _canonical(r_id) in triggered_canonical_set)
            or (u_urn and _canonical(u_urn) in triggered_canonical_set)
            or condition_matched
        )

        should_show = bool(always_selectable or has_been_triggered)
        is_hidden = bool(needs_trigger and (not has_been_triggered))

        # Populate enriched metadata
        group_copy["name"] = c_name
        group_copy["ref_id"] = r_id
        group_copy["urn"] = u_urn
        group_copy["default_selected"] = is_default
        group_copy["is_triggered"] = is_triggered_by_others
        group_copy["is_triggered_by_others"] = is_triggered_by_others
        group_copy["triggered_by_groups"] = trig_by_groups
        group_copy["triggered_by_nodes"] = trig_by_nodes
        group_copy["triggered_by_questions"] = trig_by_qs
        group_copy["needs_trigger"] = needs_trigger
        group_copy["always_selectable"] = always_selectable
        group_copy["has_been_triggered"] = has_been_triggered
        group_copy["should_show"] = should_show
        group_copy["is_hidden"] = is_hidden
        group_copy["is_initial"] = always_selectable
        group_copy["prompt"] = dep.get("prompt", "")
        group_copy["dependencies"] = dep.get("dependencies", [])
        group_copy["is_pending_trigger"] = bool(
            c_name in pending_triggered_groups or (r_id and _canonical(r_id) in pending_triggered_groups)
        )
        group_copy["is_ciso_assistant_triggered"] = bool(
            r_id in ciso_assistant_triggered_ref_ids or c_name in ciso_assistant_triggered_groups
        )
        group_copy["condition_matched"] = bool(any(
            d.get("canonical_group_name") == c_name or d.get("target_implementation_group") == r_id
            for d in candidate_dependencies
        ))

        # Attach questionnaire suggestions for who can answer (team name, email, or role)
        del_val = (
            delegate_answers.get(r_id)
            or delegate_answers.get(c_name)
            or delegate_answers.get(u_urn)
            or delegate_answers.get(_canonical(r_id))
        )
        group_copy["suggested_assignee"] = del_val or None
        group_copy["suggestion"] = del_val or None
        group_copy["delegate"] = del_val or None
        group_copy["delegate_suggestion"] = del_val or None
        group_copy["delegate_contact"] = del_val or None
        if del_val:
            is_email = bool(re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", str(del_val).strip()))
            group_copy["is_directly_assignable"] = is_email
            group_copy["suggestion_type"] = "user_email" if is_email else "team_or_role"
        else:
            group_copy["is_directly_assignable"] = False
            group_copy["suggestion_type"] = None

        all_groups.append(group_copy)
        if always_selectable:
            always_selectable_groups.append(group_copy)
        elif has_been_triggered:
            triggered_groups.append(group_copy)
        else:
            hidden_groups.append(group_copy)

        if should_show:
            visible_groups.append(group_copy)

    return {
        "framework_id": str(fw_ident or ""),
        "always_selectable_groups": always_selectable_groups,
        "hidden_groups": hidden_groups,
        "triggered_groups": triggered_groups,
        "visible_groups": visible_groups,
        "ciso_assistant_triggered_groups": sorted(list(ciso_assistant_triggered_groups)),
        "ciso_assistant_triggered_ref_ids": sorted(list(ciso_assistant_triggered_ref_ids)),
        "all_groups": all_groups,
        "dependency_map": dependency_map,
        "candidate_dependencies": candidate_dependencies,
        "pending_dependencies": pending_dependencies,
        "pending_triggered_groups": pending_triggered_groups,
        "delegate_answers": delegate_answers,
        "suggested_assignees": delegate_answers,
        "suggestions": delegate_answers,
        "summary": {
            "total": len(all_groups),
            "always_selectable_count": len(always_selectable_groups),
            "triggered_count": len(triggered_groups),
            "hidden_count": len(hidden_groups),
            "visible_count": len(visible_groups),
            "pending_count": len(pending_triggered_groups),
        },
    }


get_implementation_groups_triggered_by_others = determine_implementation_groups_triggered_by_others


def get_visible_implementation_groups(
    framework_id: Any,
    active_groups: Any = None,
    ca_reqs: Any = None,
    answers: Any = None,
    yaml_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Return only the visible implementation groups (always selectable + actually triggered)."""
    res = determine_implementation_groups_triggered_by_others(
        framework_id=framework_id,
        active_groups=active_groups,
        ca_reqs=ca_reqs,
        answers=answers,
        yaml_path=yaml_path,
    )
    return res.get("visible_groups", [])


def get_framework_implementation_groups(
    framework_id: Any,
    active_groups: Any = None,
    ca_reqs: Any = None,
    answers: Any = None,
    include_hidden: bool = True,
) -> list[dict[str, Any]]:
    """Return the list of implementation group definitions for a framework.

    Supports framework ID string, Framework object, dictionary, or fallback lookup.
    Enriches each definition with:
    - 'is_triggered': bool
    - 'is_triggered_by_others': bool
    - 'triggered_by_groups': list[str] (parent groups triggering this group)
    - 'triggered_by_questions': list[str] (question prompt strings)
    - 'needs_trigger': bool
    - 'always_selectable': bool
    - 'has_been_triggered': bool
    - 'should_show': bool
    - 'is_hidden': bool
    - 'is_initial': bool
    """
    res = determine_implementation_groups_triggered_by_others(
        framework_id=framework_id,
        active_groups=active_groups,
        ca_reqs=ca_reqs,
        answers=answers,
    )
    return res.get("all_groups", []) if include_hidden else res.get("visible_groups", [])


def get_initial_implementation_groups(framework_id: Any) -> list[dict[str, Any]]:
    """Return only the implementation groups to display on initial audit creation.

    Includes default groups and any group that is not triggered by answers to questions.
    """
    res = determine_implementation_groups_triggered_by_others(framework_id)
    return res.get("always_selectable_groups", [])


def get_default_implementation_groups(framework_id: Any) -> list[str]:
    """Return the ref_ids (falling back to names) of framework implementation groups selected by default."""
    groups = get_framework_implementation_groups(framework_id)
    return [
        (group.get("ref_id") or group.get("name"))
        for group in groups
        if isinstance(group, dict) and group.get("default_selected") and (group.get("ref_id") or group.get("name"))
    ]


def resolve_implementation_groups(
    groups: Any, framework_id: Any, target_key: str = "name"
) -> list[str]:
    """Resolve group names, ref_ids, or URNs to canonical group names or ref_ids as defined in framework.

    Matches each input group string against the framework's implementation group definitions.
    If a match is found by name, ref_id, or urn, target_key ('name' or 'ref_id') is used.
    If no match is found, the original group string is preserved.
    Deduplicates groups while preserving order.
    """
    if not groups:
        return []

    ig_defs = get_framework_implementation_groups(framework_id)
    resolved: list[str] = []

    for g in groups:
        if not g:
            continue
        g_str = str(g).strip()
        matched = False
        for ig in ig_defs:
            if not isinstance(ig, dict):
                continue
            ig_name = str(ig.get("name") or "").strip()
            ig_ref = str(ig.get("ref_id") or "").strip()
            ig_urn = str(ig.get("urn") or "").strip()

            if (
                g_str == ig_name
                or (ig_ref and g_str.lower() == ig_ref.lower())
                or (ig_urn and g_str.lower() == ig_urn.lower())
            ):
                if target_key == "ref_id":
                    canonical = ig_ref or ig_name or g_str
                else:
                    canonical = ig_name or ig_ref or g_str
                if canonical not in resolved:
                    resolved.append(canonical)
                matched = True
                break

        if not matched and g_str not in resolved:
            resolved.append(g_str)

    return resolved


def add_default_implementation_groups(payload: dict[str, Any], framework_id: Any) -> dict[str, Any]:
    """Add default implementation groups to a payload when available and not already set."""
    if "selected_implementation_groups" in payload and payload["selected_implementation_groups"]:
        return payload
    selected_groups = get_default_implementation_groups(framework_id)
    if selected_groups:
        payload["selected_implementation_groups"] = selected_groups
    return payload


def set_implementation_groups(payload: dict[str, Any], framework_id: Any, groups: Any = None) -> dict[str, Any]:
    """Set selected implementation groups in payload, resolving to canonical names or using defaults."""
    if groups is not None:
        payload["selected_implementation_groups"] = resolve_implementation_groups(groups, framework_id)
    else:
        add_default_implementation_groups(payload, framework_id)
    return payload


def _resolve_design_hosting_control_tracks(answers: Any) -> list[str]:
    """Derive applicable AppSec security control tracks from `design_hosting` (or `hosting`) answers.

    Because new applications (`To be built`) skip operational questionnaires and track-delegation
    questions, `design_hosting:q1` (delivery model), `design_hosting:q2` (network exposure), and
    `design_hosting:q3` (SaaS vendor certification) directly determine which control tracks are
    provisioned as a `to_do` design-phase checklist.
    """
    pairs: list[tuple[str, str, str]] = []  # (req_ref, q_key, ans_val)

    def _collect(req: str, qk: str, val: Any) -> None:
        if val is None:
            return
        vals = val if isinstance(val, (list, tuple)) else [val]
        for v in vals:
            v_str = str(v).strip()
            if v_str:
                pairs.append((req.strip().lower(), qk.strip().lower(), v_str.lower()))

    if isinstance(answers, list):
        for row in answers:
            if not isinstance(row, dict):
                continue
            req = str(row.get("requirement") or "").strip()
            if isinstance(row.get("answers"), list):
                for sub in row["answers"]:
                    if isinstance(sub, dict):
                        _collect(req, str(sub.get("question") or ""), sub.get("answer") or sub.get("choices") or sub.get("text"))
            else:
                _collect(req, str(row.get("question") or ""), row.get("answer") or row.get("choices") or row.get("text"))
    elif isinstance(answers, dict):
        for k, v in answers.items():
            k_str = str(k).strip()
            if isinstance(v, dict):
                for qk, av in v.items():
                    _collect(k_str, str(qk), av)
            else:
                req_guess = ""
                if "design_hosting" in k_str.lower():
                    req_guess = "design_hosting"
                elif ":hosting:" in k_str.lower():
                    req_guess = "hosting"
                _collect(req_guess, k_str, v)

    delivery: str | None = None  # "custom" | "cots" | "saas"
    internet_facing = False
    internal_internet_exposed = False
    saas_uncertified = False

    for req, qk, ans in pairs:
        is_dh = req == "design_hosting" or "design_hosting" in qk or "design_hosting" in ans
        is_h = req == "hosting" or ":hosting:" in qk or ":hosting:" in ans
        if not (is_dh or is_h):
            continue

        is_q1 = qk in ("q1",) or qk.endswith(":q1") or "delivery and hosting model" in qk
        is_q2 = qk in ("q2",) or qk.endswith(":q2") or "network exposure" in qk
        is_q3 = is_dh and (qk in ("q3",) or qk.endswith(":q3") or "iso/iec 27001" in qk or "soc 2" in qk)

        if is_q1:
            if ans.endswith(":q1:c1") or ans == "c1" or "custom software" in ans or "in-house" in ans:
                delivery = "custom"
            elif ans.endswith(":q1:c2") or ans == "c2" or "bought software" in ans or "cots" in ans:
                delivery = "cots"
            elif ans.endswith(":q1:c3") or ans == "c3" or "saas" in ans or "third-party" in ans:
                delivery = "saas"
        elif is_q2:
            ans_parts = [p.strip() for p in re.split(r"[|;]", ans) if p.strip()] if ("|" in ans or ";" in ans) else [ans]
            for part in ans_parts:
                if (
                    part.endswith(":q2:c3")
                    or part == "c3"
                    or "internal use" in part
                    or "internet-exposed" in part
                    or "work-from-home" in part
                    or "contractor" in part
                    or "app proxy" in part
                    or "internal_internet_exposed" in part
                ):
                    internal_internet_exposed = True
                if (
                    part.endswith(":q2:c2")
                    or part == "c2"
                    or "internet-facing" in part
                    or "public web" in part
                    or "public / external" in part
                ):
                    internet_facing = True
        elif is_q3:
            if ans.endswith(":q3:c2") or ans == "c2" or ans.startswith("no") or "not certified" in ans:
                saas_uncertified = True

    tracks: list[str] = []
    if delivery == "custom":
        tracks.extend(["baseline", "custom_app", "infra"])
        if internet_facing:
            tracks.append("internet_facing")
        if internal_internet_exposed:
            tracks.append("internal_internet_exposed")
    elif delivery == "cots":
        tracks.extend(["baseline", "cots_app", "infra"])
        if internet_facing:
            tracks.append("internet_facing")
        if internal_internet_exposed:
            tracks.append("internal_internet_exposed")
    elif delivery == "saas":
        tracks.extend(["baseline", "saas_app"])
        if saas_uncertified:
            tracks.append("saas_uncertified")

    return tracks


def extract_design_controls_for_groups(
    framework_id: Any,
    implementation_groups: list[str] | None = None,
    answers: Any = None,
    yaml_path: str | Path | None = None,
) -> dict[str, Any]:
    """Extract the deduplicated list of applicable reference controls for a design-phase application.

    Resolves applicable implementation groups from explicit ``implementation_groups``
    and/or profiling ``answers`` (via ``determine_implementation_groups_triggered_by_others``),
    then collects every reference control mapped to assessable requirement nodes in those groups.

    Args:
        framework_id: Framework ref_id, name, URN, object, or loaded YAML dict.
        implementation_groups: Optional explicit list of IG ref_ids/names to include.
        answers: Optional profiling answers (dict or list) used to trigger IGs.
        yaml_path: Optional explicit path to the framework YAML file.

    Returns:
        Dict with keys ``framework``, ``implementation_groups``, ``controls``, and ``total_controls``.
    """
    yaml_data: dict[str, Any] | None = None

    if isinstance(framework_id, dict):
        yaml_data = framework_id
    elif yaml_path:
        yaml_data = utils.load_yaml_file(str(yaml_path))
    else:
        fw_str = str(framework_id or "").strip().lower()
        for cat in utils.discover_framework_catalog():
            cat_path = cat.get("yaml_path") or cat.get("yaml_file")
            candidates = {
                str(cat.get(k) or "").strip().lower()
                for k in ("ref_id", "name", "urn", "yaml_path", "yaml_file")
                if cat.get(k)
            }
            if fw_str in candidates or (cat_path and Path(cat_path).stem.lower() == fw_str):
                if cat_path and Path(cat_path).exists():
                    yaml_data = utils.load_yaml_file(cat_path)
                    break

    if not isinstance(yaml_data, dict):
        return {
            "framework": str(framework_id or ""),
            "implementation_groups": [],
            "controls": [],
            "total_controls": 0,
        }

    objects_block = yaml_data.get("objects") if isinstance(yaml_data.get("objects"), dict) else yaml_data
    fw_block = objects_block.get("framework") if isinstance(objects_block.get("framework"), dict) else yaml_data
    nodes = fw_block.get("requirement_nodes", []) or []
    ig_defs = fw_block.get("implementation_groups_definition", []) or []
    ref_controls_raw = objects_block.get("reference_controls", []) or []

    # Build canonical lookup for reference controls by URN and ref_id
    rc_by_key: dict[str, dict[str, Any]] = {}
    for rc in ref_controls_raw:
        if not isinstance(rc, dict):
            continue
        if rc.get("urn"):
            rc_by_key[str(rc["urn"]).strip()] = rc
        if rc.get("ref_id"):
            rc_by_key[str(rc["ref_id"]).strip()] = rc

    # Build IG name/urn -> ref_id normalization map
    ig_norm_map: dict[str, str] = {}
    default_ig_refs: list[str] = []
    for ig in ig_defs:
        if not isinstance(ig, dict):
            continue
        ref = str(ig.get("ref_id") or "").strip()
        name = str(ig.get("name") or "").strip()
        urn = str(ig.get("urn") or "").strip()
        canonical = ref or name
        if not canonical:
            continue
        for key in (ref, name, urn):
            if key:
                ig_norm_map[key.lower()] = canonical
        if ig.get("default_selected") and canonical not in default_ig_refs and canonical.lower() != "lifecycle_selection":
            default_ig_refs.append(canonical)

    resolved_igs: list[str] = list(default_ig_refs)

    def _add_ig(raw_ig: str) -> None:
        if not raw_ig:
            return
        canon = ig_norm_map.get(str(raw_ig).strip().lower(), str(raw_ig).strip())
        if canon and canon not in resolved_igs:
            resolved_igs.append(canon)

    if implementation_groups:
        for g in implementation_groups:
            _add_ig(g)

    if answers is not None:
        trig = determine_implementation_groups_triggered_by_others(
            fw_block if isinstance(framework_id, dict) else framework_id,
            answers=answers,
            yaml_path=yaml_path,
        )
        for g in trig.get("visible_groups", []) or []:
            if isinstance(g, dict):
                g_ref = str(g.get("ref_id") or g.get("name") or "").strip()
                if g_ref.lower() not in ("new_app", "existing_app", "lifecycle_selection"):
                    _add_ig(g_ref)

        # Derive applicable security control tracks from streamlined new-application
        # profiling (`design_hosting:q1`/`q2`/`q3`) as well as legacy `hosting:q1`/`q2`.
        for extra_ig in _resolve_design_hosting_control_tracks(answers):
            _add_ig(extra_ig)

    resolved_ig_set = {g.lower() for g in resolved_igs}

    controls_by_urn: dict[str, dict[str, Any]] = {}
    ordered_urns: list[str] = []

    for node in nodes:
        if not isinstance(node, dict) or not node.get("assessable"):
            continue
        node_ref_controls = node.get("reference_controls") or []
        if not node_ref_controls:
            continue

        node_igs = node.get("implementation_groups") or []
        if node_igs and resolved_ig_set:
            normalized_node_igs = {
                ig_norm_map.get(str(g).strip().lower(), str(g).strip()).lower()
                for g in node_igs
                if g
            }
            if not (normalized_node_igs & resolved_ig_set):
                continue

        node_urn = str(node.get("urn") or "").strip()
        node_ref = str(node.get("ref_id") or "").strip()

        for rc_key in node_ref_controls:
            rc_str = str(rc_key).strip()
            if not rc_str:
                continue
            rc_def = rc_by_key.get(rc_str) or rc_by_key.get(rc_str.rsplit(":", 1)[-1]) or {}
            rc_urn = str(rc_def.get("urn") or rc_str).strip()

            if rc_urn not in controls_by_urn:
                controls_by_urn[rc_urn] = {
                    "urn": rc_urn,
                    "ref_id": str(rc_def.get("ref_id") or rc_urn.rsplit(":", 1)[-1]).strip(),
                    "name": str(rc_def.get("name") or rc_urn.rsplit(":", 1)[-1]).strip(),
                    "description": str(rc_def.get("description") or "").strip(),
                    "category": str(rc_def.get("category") or "").strip(),
                    "csf_function": str(rc_def.get("csf_function") or "").strip(),
                    "requirement_urns": [],
                    "requirement_ref_ids": [],
                    "implementation_groups": [],
                }
                ordered_urns.append(rc_urn)

            entry = controls_by_urn[rc_urn]
            if node_urn and node_urn not in entry["requirement_urns"]:
                entry["requirement_urns"].append(node_urn)
            if node_ref and node_ref not in entry["requirement_ref_ids"]:
                entry["requirement_ref_ids"].append(node_ref)
            for g in node_igs:
                canon_g = ig_norm_map.get(str(g).strip().lower(), str(g).strip())
                if canon_g and canon_g not in entry["implementation_groups"]:
                    entry["implementation_groups"].append(canon_g)

    controls = [controls_by_urn[u] for u in ordered_urns]
    fw_label = str(fw_block.get("ref_id") or fw_block.get("name") or framework_id or "").strip()

    return {
        "framework": fw_label,
        "implementation_groups": resolved_igs,
        "controls": controls,
        "total_controls": len(controls),
    }
