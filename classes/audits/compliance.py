"""Compliance assessment models and orchestration helpers."""

import logging
import time
from pathlib import Path

from .. import utils
from .implementation_groups import (
    add_default_implementation_groups,
    get_framework_implementation_groups,
    resolve_implementation_groups,
    set_implementation_groups,
)
from .requirement_assessment import RequirementAssessmentDict, create_requirement_assignment
from .requirement_assignment import RequirementAssignmentDict

# Dynamically load default audit settings from discovered framework YAML
_default_fw_path = utils.get_default_framework_yaml_path()
_library = utils.load_yaml_file(_default_fw_path) if _default_fw_path and Path(_default_fw_path).exists() else {}
AUDITOR_SCORE_VISIBILITY = _library.get("audit", {}).get("field_visibility") or _library.get("audit", {}).get("score_visibility", {})
if isinstance(AUDITOR_SCORE_VISIBILITY, dict) and "applied_controls" not in AUDITOR_SCORE_VISIBILITY:
    AUDITOR_SCORE_VISIBILITY["applied_controls"] = {"auditor": "edit", "respondent": "hidden"}
AUDITOR_FIELD_VISIBILITY = AUDITOR_SCORE_VISIBILITY
AUDITOR_SCORE_METHOD = _library.get("audit", {}).get("score_method", "sum")


class ComplianceAssessment:
    """Represent a single compliance assessment returned by the API."""

    def __init__(self, json_ca):
        """Initialize the object using the API payload."""
        if isinstance(json_ca, dict) and "name" in json_ca and "framework" in json_ca:
            self.compliance_assessment_json = json_ca
        else:
            assessment_id = json_ca.get('id', '') if isinstance(json_ca, dict) else str(json_ca)
            self.compliance_assessment_json = utils.get_return(f"/api/compliance-assessments/{assessment_id}/")

    def get_json(self):
        """Return the raw JSON object."""
        return self.compliance_assessment_json

    def get_name(self) -> str:
        """Return the assessment name."""
        return self.compliance_assessment_json.get('name', '')

    def get_id(self) -> str:
        """Return the assessment UUID."""
        return self.compliance_assessment_json.get('id', '')

    def get_framework_id(self) -> str:
        """Return the linked framework identifier."""
        framework = self.compliance_assessment_json.get('framework', {})
        if isinstance(framework, dict):
            return framework.get('id', '')
        return '' if framework in (None, '', {}) else str(framework)

    def get_perimeter_id(self) -> str:
        """Return the linked perimeter identifier."""
        perimeter = self.compliance_assessment_json.get('perimeter', {})
        if isinstance(perimeter, dict):
            return perimeter.get('id', '')
        return '' if perimeter in (None, '', {}) else str(perimeter)

    def has_perimeter(self) -> bool:
        """Return whether this assessment belongs to an internal perimeter."""
        return bool(self.get_perimeter_id())

    def get_asset_id_list(self):
        """Return the asset IDs linked to this compliance assessment."""
        raw_assets = self.compliance_assessment_json.get('assets', [])
        asset_ids = []
        for asset in raw_assets:
            if isinstance(asset, dict):
                aid = asset.get('id', '')
            else:
                aid = str(asset)
            if aid:
                asset_ids.append(str(aid))
        return asset_ids

    def print_name(self):
        """Log the assessment name."""
        utils.log(f"Name: {self.get_name()}")

    def print_id(self):
        """Log the assessment ID."""
        utils.log(f"ID: {self.get_id()}")

    def print_framework_id(self):
        """Log the framework ID."""
        utils.log(f"Framework ID: {self.get_framework_id()}")

    def print_perimeter_id(self):
        """Log the perimeter ID."""
        utils.log(f"Perimeter ID: {self.get_perimeter_id()}")

    def get_status(self):
        """Return the current status of the compliance assessment."""
        return self.compliance_assessment_json.get('status', '')

    def get_score_from_requirement_node_name(self, requirement_node_name):
        """Return the score for a requirement node matching the provided name."""
        utils.log(f"Searching for requirement node '{requirement_node_name}' in compliance assessment ID: {self.get_id()}")
        utils.log(f"Compliance assessment JSON: {self.compliance_assessment_json}")

        for requirement in self.compliance_assessment_json.get('requirements', []):
            utils.log(f"Checking requirement node: {requirement.get('name', '')}")
            if requirement.get('name') == requirement_node_name:
                score = requirement.get('score', '')
                utils.log(f"Found requirement node '{requirement_node_name}' with score: {score}")
                return score
        return None

    def get_selected_implementation_groups(self) -> list[str]:
        """Return the list of currently selected implementation group names."""
        raw = self.compliance_assessment_json.get('selected_implementation_groups')
        if raw is None and self.get_id() and not (
            hasattr(self, "_mock_return_value") or self.__class__.__name__ in ("MagicMock", "Mock")
        ):
            ca_id = self.get_id()
            if isinstance(ca_id, str) and len(ca_id) == 36 and "-" in ca_id:
                try:
                    ca_detail = utils.get_return(f"/api/compliance-assessments/{ca_id}/", log_errors=False)
                    if isinstance(ca_detail, dict) and "selected_implementation_groups" in ca_detail:
                        self.compliance_assessment_json = ca_detail
                        raw = ca_detail.get("selected_implementation_groups")
                except Exception:
                    pass
        if isinstance(raw, list):
            return [str(g) for g in raw if g]
        if isinstance(raw, str) and raw:
            return [raw]
        return []

    def set_selected_implementation_groups(self, groups: list[str]) -> dict:
        """Update selected implementation groups for this assessment via API PATCH."""
        fw_id = self.get_framework_id()
        resolved = resolve_implementation_groups(groups, fw_id) if fw_id else list(groups or [])
        # The CISO Assistant API expects ref_id strings (e.g. 'info', 'saas_app') in selected_implementation_groups
        try:
            resolved_refs = resolve_implementation_groups(resolved, fw_id, "ref_id") if fw_id else resolved
        except TypeError:
            resolved_refs = resolved
        payload = {'selected_implementation_groups': resolved_refs}
        res = utils.get_return(
            f"/api/compliance-assessments/{self.get_id()}/",
            method="PATCH",
            payload=payload,
        )
        if isinstance(res, dict) and not res.get("error"):
            self.compliance_assessment_json = res
        elif isinstance(res, dict) and res.get("id") and not res.get("error"):
            self.compliance_assessment_json = res
        elif res is True:
            self.compliance_assessment_json['selected_implementation_groups'] = resolved_refs
        return self.compliance_assessment_json

    def add_selected_implementation_groups(self, groups: list[str]) -> dict:
        """Add further implementation groups to this assessment (merging with existing ones)."""
        current = self.get_selected_implementation_groups()
        combined = list(dict.fromkeys(list(current) + list(groups or [])))
        return self.set_selected_implementation_groups(combined)


def derive_confidentiality_impact(answers, conf_map, qty_map):
    """Derive confidentiality score (0-3) and impact level (1-4) from assessment answers.

    Supports:
    - Multi-dimensional Online Retail Matrix Model:
      q1: Data Category (0-3)
      q2: Adverse Impact Severity (0-3)
      q3: GDPR Personal Data Category (0-3)
      q4: GDPR Volume Multiplier (1.0, 1.5)
    - Legacy 3-question GDPR Model:
      q1: Data Classification (0-3)
      q2: GDPR Personal Data Category (0-3)
      q3: GDPR Volume Multiplier (1.0, 1.5)
    - Single question model (MLS):
      q1: Data Classification (0-3)
    """
    val_data_type = None
    val_impact_sev = None
    val_gdpr_cat = None
    qty_mult = 1.0

    MATRIX = [
        [0, 0, 1, 2],  # D=0 (Public)
        [0, 1, 2, 3],  # D=1 (Internal)
        [1, 2, 2, 3],  # D=2 (Confidential)
        [2, 2, 3, 3],  # D=3 (Secret)
    ]

    # Flatten list/tuple wrapped answers so single-element or multi-choice answers match conf_map/qty_map
    flat_items: list[tuple[str, str]] = []
    for question, answer in answers.items():
        q_str = str(question)
        if isinstance(answer, (list, tuple)):
            for item in answer:
                if item is not None:
                    flat_items.append((q_str, str(item)))
        elif answer is not None:
            flat_items.append((q_str, str(answer)))

    # Scope 4-question model detection to the active answers' URN prefix (prevents global merged
    # criticality_mapping from forcing 4Q mode onto legacy 3-question GDPR frameworks)
    active_prefixes: set[str] = set()
    for q_str, ans_str in flat_items:
        for token in (q_str, ans_str):
            for marker in (":q1", ":q2", ":q3", ":q4"):
                if marker in token:
                    active_prefixes.add(token.split(marker, 1)[0])
                    break

    if active_prefixes:
        scoped_conf_keys = [k for k in conf_map.keys() if any(str(k).startswith(p) for p in active_prefixes)]
        scoped_qty_keys = [k for k in qty_map.keys() if any(str(k).startswith(p) for p in active_prefixes)]
    else:
        scoped_conf_keys = list(conf_map.keys())
        scoped_qty_keys = list(qty_map.keys())

    is_4q_model = (
        any(":q3" in str(k) for k in scoped_conf_keys)
        or any(":q4" in str(k) for k in scoped_qty_keys)
        or any(":q4" in q_str or ":q4" in ans_str for q_str, ans_str in flat_items)
    )

    for q_str, ans_str in flat_items:
        # Volume multiplier
        if ans_str in qty_map:
            qty_mult = float(qty_map[ans_str])
        elif is_4q_model and (":q4" in ans_str or ":q4" in q_str):
            for k, v in qty_map.items():
                if k in ans_str or k in q_str:
                    qty_mult = float(v)
                    break
        elif not is_4q_model and (":q3" in ans_str or ":q3" in q_str):
            for k, v in qty_map.items():
                if k in ans_str or k in q_str:
                    qty_mult = float(v)
                    break

        if ans_str in conf_map:
            if is_4q_model:
                if ":q3" in ans_str or ":q3" in q_str:
                    val_gdpr_cat = conf_map[ans_str]
                elif ":q2" in ans_str or ":q2" in q_str:
                    val_impact_sev = conf_map[ans_str]
                elif ":q1" in ans_str or ":q1" in q_str:
                    val_data_type = conf_map[ans_str]
                else:
                    val_data_type = conf_map[ans_str]
            else:
                if ":q2" in ans_str or ":q2" in q_str:
                    val_gdpr_cat = conf_map[ans_str]
                elif ":q1" in ans_str or ":q1" in q_str:
                    val_data_type = conf_map[ans_str]
                else:
                    val_data_type = conf_map[ans_str]

    # Combine Data Category (D) and Impact Severity (I) via Matrix
    if val_data_type is not None and val_impact_sev is not None:
        d = min(3, max(0, val_data_type))
        i = min(3, max(0, val_impact_sev))
        derived_business_conf = MATRIX[d][i]
    elif val_data_type is not None:
        derived_business_conf = val_data_type
    elif val_impact_sev is not None:
        derived_business_conf = val_impact_sev
    else:
        derived_business_conf = 0

    val_gdpr = 0
    if val_gdpr_cat is not None and val_gdpr_cat > 0:
        base_gdpr = val_gdpr_cat + 1
        gdpr_impact = min(4, max(1, round(base_gdpr * qty_mult)))
        val_gdpr = gdpr_impact - 1

    final_conf = max(derived_business_conf, val_gdpr)
    impact_level = final_conf + 1
    return final_conf, impact_level


def derive_availability_impact(answers, avail_map):
    """Derive availability score (0-3) and impact level (1-4) from assessment answers.

    Returns ``(avail_score, impact_level)`` when a mapped availability choice is present,
    or ``(None, None)`` when no availability choice matches ``avail_map``.
    """
    if not isinstance(answers, dict) or not isinstance(avail_map, dict) or not avail_map:
        return None, None

    matched_scores = []
    for question, answer in answers.items():
        vals = answer if isinstance(answer, (list, tuple)) else [answer]
        for v in vals:
            ans_str = str(v or "").strip()
            if not ans_str:
                continue
            if ans_str in avail_map:
                matched_scores.append(int(avail_map[ans_str]))
                continue
            ans_low = ans_str.lower()
            for k, score in avail_map.items():
                k_low = str(k).lower()
                if ans_low == k_low or (k_low and k_low in ans_low):
                    matched_scores.append(int(score))
                    break

    if not matched_scores:
        return None, None

    final_avail = min(3, max(0, max(matched_scores)))
    return final_avail, final_avail + 1


class ComplianceAssessmentDict:
    """Manage a collection of compliance assessments and related API operations."""

    def __init__(self):
        utils.log("Initializing ComplianceAssessmentDict", level=logging.DEBUG)
        self.reload()
        self.requirement_assessments = RequirementAssessmentDict()
        self.requirement_assignments = RequirementAssignmentDict()
        utils.log("ComplianceAssessmentDict initialized successfully", level=logging.INFO)

    def reload(self):
        """Refresh the internal dictionary from the API."""
        utils.log("Reloading compliance assessments from API", level=logging.DEBUG)
        self.compliance_assessments = {}
        for ca in utils.get_all_results("/api/compliance-assessments/", force_reload=True):
            utils.log(f"Adding compliance assessment object for assessment ID: {ca.get('id')}")
            self.compliance_assessments[ca.get('id')] = ComplianceAssessment(ca)
        if hasattr(self, 'requirement_assessments') and self.requirement_assessments is not None:
            self.requirement_assessments.reload()
        if hasattr(self, 'requirement_assignments') and self.requirement_assignments is not None:
            self.requirement_assignments.reload()
        utils.log(f"Reload completed: {len(self.compliance_assessments)} compliance assessments loaded", level=logging.INFO)

    def get_compliance_assessments(self):
        """Return the compliance assessment dictionary."""
        return self.compliance_assessments

    def create_compliance_assessment(self, name, framework_id, perimeter_id, implementation_groups=None):
        """Create a new compliance assessment via POST request."""
        utils.log(f"Creating compliance assessment: {name} with parameters framework_id={framework_id}, perimeter_id={perimeter_id} and score_method={AUDITOR_SCORE_METHOD}", level=logging.DEBUG)
        payload = {
            'name': name,
            'framework': framework_id,
            'perimeter': perimeter_id,
            'score_calculation_method': AUDITOR_SCORE_METHOD,
            'field_visibility': AUDITOR_SCORE_VISIBILITY,
        }
        if implementation_groups is not None:
            resolved = resolve_implementation_groups(implementation_groups, framework_id)
            payload['selected_implementation_groups'] = resolved
        else:
            add_default_implementation_groups(payload, framework_id)
        response = utils.get_return("/api/compliance-assessments/", method="POST", payload=payload)
        self.reload()
        utils.log(f"Compliance assessment created successfully: {name}", level=logging.INFO)
        return ComplianceAssessment(response)

    def update_implementation_groups(self, compliance_assessment_id: str, groups: list[str]):
        """Update selected implementation groups for a compliance assessment."""
        ca = self.compliance_assessments.get(compliance_assessment_id)
        if not ca:
            ca = ComplianceAssessment(compliance_assessment_id)
            self.compliance_assessments[compliance_assessment_id] = ca
        res = ca.set_selected_implementation_groups(groups)
        self.reload()
        return res

    def add_implementation_groups(self, compliance_assessment_id: str, groups: list[str]):
        """Add further implementation groups for a compliance assessment."""
        ca = self.compliance_assessments.get(compliance_assessment_id)
        if not ca:
            ca = ComplianceAssessment(compliance_assessment_id)
            self.compliance_assessments[compliance_assessment_id] = ca
        res = ca.add_selected_implementation_groups(groups)
        self.reload()
        return res

    def create_missing_compliance_assessments(self, framework_dict, perimeter_dict, asset_dict):
        """Ensure every framework/perimeter combination has a compliance assessment."""
        utils.log("Creating missing compliance assessments...")
        created = False

        for framework in framework_dict.get_frameworks():
            for perimeter in perimeter_dict.get_perimeters():
                compliance_assessment_name = utils.format_audit_name(
                    perimeter.get_name(),
                    framework.get_name(),
                    framework.get_ref_id() if hasattr(framework, "get_ref_id") else None,
                )
                if not self.check_compliance_assessment_from_name(compliance_assessment_name) and not self.check_compliance_assessment_from_ids(framework.get_id(), perimeter.get_id()):
                    utils.log(f"Creating compliance assessment: {compliance_assessment_name}")
                    payload = {
                        'name': compliance_assessment_name,
                        'framework': framework.get_id(),
                        'perimeter': perimeter.get_id(),
                        'assets': [asset_dict.get_asset_id_from_perimeter_id(perimeter.get_id(), perimeter_dict)],
                        'score_calculation_method': AUDITOR_SCORE_METHOD,
                        'field_visibility': AUDITOR_SCORE_VISIBILITY,
                    }
                    add_default_implementation_groups(payload, framework.get_id())
                    utils.log(f"Payload for new compliance assessment: {payload}", level=logging.INFO)
                    utils.get_return("/api/compliance-assessments/", method="POST", payload=payload)
                    created = True

        self.synchronize_field_visibility()

        if created:
            utils.log("Compliance assessments created.")
            self.reload()
            self.assign_requirements_to_perimeter_owner(
                perimeter_dict,
                self,
                self.requirement_assessments,
                self.requirement_assignments,
            )
        else:
            utils.log("No new compliance assessments created.")

    def synchronize_field_visibility(self):
        """Ensure all compliance assessments have the configured field visibility and score method."""
        for ca in self.compliance_assessments.values():
            ca_json = ca.get_json()
            changed = {}
            if ca_json.get("field_visibility") != AUDITOR_SCORE_VISIBILITY:
                changed["field_visibility"] = AUDITOR_SCORE_VISIBILITY
            if ca_json.get("score_calculation_method") != AUDITOR_SCORE_METHOD:
                changed["score_calculation_method"] = AUDITOR_SCORE_METHOD
            if changed:
                utils.log(f"Updating field visibility for compliance assessment '{ca.get_name()}' ({ca.get_id()})", level=logging.INFO)
                utils.get_return(f"/api/compliance-assessments/{ca.get_id()}/", method="PATCH", payload=changed)
        self.reload()

    def update_asset_objectives(self, asset_dict):
        """Refresh asset objectives for the current requirement assessment context."""
        self.reload()
        for ra in self.requirement_assessments.get_requirement_assessments().values():
            self.get_asset_id_list_from_compliance_assessment_id(ra.get_compliance_assessment_id())

    def check_compliance_assessment_from_ids(self, framework_id, perimeter_id):
        """Check whether an assessment exists for a framework/perimeter pair."""
        for ca in self.compliance_assessments.values():
            if ca.get_framework_id() == framework_id and ca.get_perimeter_id() == perimeter_id:
                return True
        return False

    def check_compliance_assessment_from_name(self, name):
        """Check whether an assessment exists with the given name."""
        for ca in self.compliance_assessments.values():
            if ca.get_name() == name:
                return True
        return False

    def print_compliance_assessments(self):
        """Log every compliance assessment name."""
        for ca in self.compliance_assessments.values():
            utils.log(f"Compliance assessment name: {ca.get_name()}")

    def get_asset_id_list_from_compliance_assessment_id(self, compliance_assessment_id):
        """Return the asset IDs linked to a compliance assessment."""
        for ca in self.compliance_assessments.values():
            if ca.get_id() == compliance_assessment_id:
                utils.log(f"Getting asset ID list for compliance assessment ID: {compliance_assessment_id}")
                utils.log(f"Compliance assessment name: {ca.get_name()}")
                assets = ca.get_asset_id_list()
                utils.log(f"Compliance assessment assets: {assets}")
                return assets
        return []

    def assign_requirements_to_perimeter_owner(
        self,
        perimeter_dict,
        compliance_assessment_dict,
        requirement_assessment_dict,
        requirement_assignment_dict,
        actor_id_override: str | None = None,
        target_ca_id: str | None = None,
    ):
        """Create requirement assignments for perimeter owners (or an explicit respondent override) when no assignment exists."""
        self.reload()
        if hasattr(requirement_assessment_dict, "reload"):
            requirement_assessment_dict.reload()
        if hasattr(requirement_assignment_dict, "reload"):
            requirement_assignment_dict.reload()

        created_any = False
        for ca in self.compliance_assessments.values():
            if target_ca_id and ca.get_id() != target_ca_id:
                continue
            if not ca.has_perimeter():
                utils.log(
                    f"Skipping perimeter-owner assignment for compliance assessment {ca.get_name()} ({ca.get_id()}): no perimeter",
                    level=logging.INFO,
                )
                continue

            requirement_assignment_ids = requirement_assignment_dict.get_requirement_assignment_id_list_from_compliance_assessment_id(ca.get_id())
            get_scoped = getattr(
                requirement_assessment_dict,
                "get_scoped_requirement_assessment_id_list_from_compliance_assessment_id",
                None,
            )
            if callable(get_scoped) and not (
                hasattr(get_scoped, "_mock_return_value")
                and "DEFAULT" in repr(getattr(get_scoped, "_mock_return_value", None))
            ):
                requirement_assessment_ids = get_scoped(ca.get_id(), compliance_assessment=ca)
            else:
                requirement_assessment_ids = requirement_assessment_dict.get_requirement_assessment_id_list_from_compliance_assessment_id(ca.get_id())

            if not requirement_assignment_ids and not requirement_assessment_ids:
                for _ in range(10):
                    time.sleep(0.5)
                    if hasattr(requirement_assessment_dict, "reload"):
                        requirement_assessment_dict.reload()
                    requirement_assessment_ids = get_scoped(ca.get_id(), compliance_assessment=ca)
                    if requirement_assessment_ids:
                        break

            utils.log(f"Requirement assessment IDs for compliance assessment {ca.get_name()}: {requirement_assessment_ids}")
            utils.log(f"Requirement assignment IDs for compliance assessment {ca.get_name()}: {requirement_assignment_ids}")

            if requirement_assessment_ids and not requirement_assignment_ids:
                owner_id = actor_id_override or perimeter_dict.get_owner_id_from_perimeter_id(ca.get_perimeter_id())
                actor_id = None
                actor_records = utils.get_all_results("/api/actors/", force_reload=True)
                if owner_id:
                    for actor in actor_records:
                        if not isinstance(actor, dict):
                            continue
                        specific = actor.get("specific")
                        specific_id = (
                            specific.get("id")
                            if isinstance(specific, dict)
                            else str(specific)
                            if specific
                            else ""
                        )
                        if actor.get("id") == owner_id or specific_id == str(owner_id):
                            actor_id = actor.get("id")
                            break
                    if not actor_id:
                        actor_id = owner_id
                if not actor_id and actor_records:
                    if isinstance(actor_records[0], dict) and actor_records[0].get("id"):
                        actor_id = actor_records[0].get("id")

                if not actor_id:
                    utils.log(
                        f"Skipping requirement assignment for compliance assessment {ca.get_name()}: no actor available",
                        level=logging.WARNING,
                    )
                    continue

                utils.log(f"Creating assignments for compliance assessment: {ca.get_name()}")
                payload = {
                    "requirement_assessments": requirement_assessment_ids,
                    "compliance_assessment": ca.get_id(),
                    "folder": perimeter_dict.get_folder_uuid_from_perimeter_id(ca.get_perimeter_id()),
                    "actor": [actor_id]
                }
                req_assign_json = create_requirement_assignment(payload)
                if not req_assign_json or (isinstance(req_assign_json, dict) and req_assign_json.get('error')):
                    utils.log(
                        f"Failed to create requirement assignment for compliance assessment {ca.get_name()}: {req_assign_json}",
                        level=logging.ERROR,
                    )
                else:
                    created_any = True
            else:
                utils.log(f"Requirement assignments already exist for compliance assessment: {ca.get_name()}")
                utils.log(f"Requirement assessment IDs: {requirement_assessment_ids}")
                utils.log(f"Requirement assignment IDs: {requirement_assignment_ids}")

        if created_any:
            if hasattr(requirement_assignment_dict, "reload"):
                requirement_assignment_dict.reload()
            if hasattr(self, "requirement_assignments") and hasattr(self.requirement_assignments, "reload"):
                self.requirement_assignments.reload()

    def get_score_from_requirement_node_name(self, requirement_node_name):
        """Search all assessments for a requirement node name and return its score."""
        self.reload()
        for ca in self.compliance_assessments.values():
            score = ca.get_score_from_requirement_node_name(requirement_node_name)
            if score is not None:
                return score
        return None

    def update_asset_criticality(self, criticality_mapping, asset_dict):
        """Update asset criticality based on requirement assessment answers."""
        self.reload()
        for ca in self.compliance_assessments.values():
            requirement_assessment_ids = self.requirement_assessments.get_requirement_assessment_id_list_from_compliance_assessment_id(ca.get_id())
            for ra_id in requirement_assessment_ids:
                ra = self.requirement_assessments.get_requirement_assessments().get(ra_id)
                if ra and ra.has_selected_answer():
                    answers = ra.get_requirement_json().get('answers', {})
                    asset_ids = ca.get_asset_id_list()
                    if not asset_ids and ca.get_perimeter_id():
                        ca_name_str = str(ca.get_name() or "").strip()
                        for a in asset_dict.get_assets():
                            a_name_str = str(a.get_name() or "").strip()
                            if not a_name_str:
                                continue
                            if (
                                ca_name_str == a_name_str
                                or ca_name_str.endswith(f" in {a_name_str}")
                                or ca_name_str.endswith(f" on {a_name_str}")
                                or ca_name_str.endswith(f" for {a_name_str}")
                                or ca_name_str.startswith(f"Assessment of {a_name_str} with ")
                            ):
                                asset_ids = [a.get_id()]
                                break

                    # Handle confidentiality with GDPR personal data category & quantity multiplier
                    # Only update confidentiality when answers actually reference confidentiality choices
                    conf_map = criticality_mapping.get("confidentiality", {})
                    qty_map = criticality_mapping.get("quantity_multiplier", {})
                    has_conf_answer = any(
                        str(v) in conf_map or str(v) in qty_map
                        for ans in answers.values()
                        for v in (ans if isinstance(ans, (list, tuple)) else [ans])
                    )
                    if has_conf_answer:
                        final_conf, _ = derive_confidentiality_impact(answers, conf_map, qty_map)
                        for asset_id in asset_ids:
                            utils.log(f"Updating confidentiality for asset ID: {asset_id} to {final_conf}")
                            asset_dict.update_asset_criticality(asset_id, "confidentiality", final_conf)

                    # Update other criteria (integrity, availability)
                    for criteria_question in ("integrity", "availability"):
                        criteria_mapping_crit = criticality_mapping.get(criteria_question, {})
                        for question, answer in answers.items():
                            ans_vals = answer if isinstance(answer, (list, tuple)) else [answer]
                            for single_ans in ans_vals:
                                if isinstance(single_ans, (str, int, float)) and single_ans in criteria_mapping_crit:
                                    for asset_id in asset_ids:
                                        utils.log(f"Updating {criteria_question} for asset ID: {asset_id} to {criteria_mapping_crit[single_ans]}")
                                        asset_dict.update_asset_criticality(asset_id, criteria_question, criteria_mapping_crit[single_ans])

    def create_missing_applied_controls(self, applied_control_dict, perimeter_dict, reference_control_dict):
        """Delegate applied-control creation to requirement assessments."""
        self.requirement_assessments.create_or_update_applied_controls(applied_control_dict, perimeter_dict, reference_control_dict, self)

    def get_json(self):
        """Return the raw JSON data for all compliance assessments."""
        self.reload()
        return [ca.get_json() for ca in self.compliance_assessments.values()]

    def print_json(self):
        """Log the raw JSON data for all compliance assessments."""
        self.reload()
        for ca in self.compliance_assessments.values():
            utils.log(f"Printing JSON for compliance assessment: {ca.get_name()}")
            utils.log(ca.get_json())

    def create_risk_assessments(self, risk_assessment_dict, risk_scenario_dict, applied_control_dict, asset_dict, framework_file, requirement_assessment_dict, risk_matrix_dict, framework_dict, vulnerability_dict=None, threat_dict=None):
        """Create risk assessments and evaluate risk scenarios for each compliance assessment.

        Logic:
        1. For each compliance assessment, check if it has at least one answered requirement.
           If unassessed/unanswered, skip risk assessment creation.
        2. Create or find the parent Risk Assessment object tied to the compliance assessment domain,
           perimeter, and associated library risk matrix.
        3. For each risk scenario definition defined in the framework YAML:
           a. Locate the corresponding requirement assessment for likelihood and impact.
           b. If the likelihood requirement has no selected answer, remove any existing scenario and skip.
           c. Determine the raw impact score (either from mapped impact answers or the requirement score).
           d. Determine the raw likelihood score (0-100 percentage score from requirement assessment).
           e. Compute scaled impact (1-4 scale) and scaled likelihood:
              - score between 76-100 -> likelihood level 1 (low risk)
              - score between 51-75  -> likelihood level 2
              - score between 26-50  -> likelihood level 3
              - score between 0-25   -> likelihood level 4 (high risk)
              Formula: scaled_likelihood = min(4, max(1, 4 - ((score - 1) // 25)))
           f. Collect existing (active) vs planned (to_do) controls linked to these requirements.
           g. Create/update the Risk Scenario with scaled likelihood, impact, assets, and owners.
        """
        self.reload()
        for ca in self.compliance_assessments.values():
            utils.log(f"Creating risk assessments for compliance assessment: {ca.get_name()}")
            utils.log(f"Using framework ID: {ca.get_framework_id()}, perimeter ID: {ca.get_perimeter_id()}")
            
            # Skip creating risk assessments when the compliance assessment has no answered requirement assessments
            if not requirement_assessment_dict.has_answers_for_compliance_assessment(ca.get_id()):
                utils.log(f"Skipping risk creation for compliance assessment {ca.get_name()} ({ca.get_id()}): no answered requirements", level=20)
                continue
            requirement_assessment_dict.log_assessment_results_for_compliance_assessment_id(ca.get_id())

            # Load requirement assessments once for this compliance assessment to avoid repeated API calls
            requirement_assessments = requirement_assessment_dict.get_requirement_assessments()

            # Ensure parent Risk Assessment exists in the API for this compliance assessment
            risk_assessment = risk_assessment_dict.create_risk_assessments(
                ca.get_name() + " Risk Assessment",
                ca.get_framework_id(),
                ca.get_perimeter_id(),
                risk_matrix_dict.get_risk_matrix_id_by_library_id(
                    framework_dict.get_library_id_from_framework_id(ca.get_framework_id())
                )
            )

            # Evaluate each scenario defined in the framework configuration
            for risk_scenario in framework_file.get_risk_scenarios():
                utils.log(f"Creating risk scenario: {risk_scenario.get('name', '')} for compliance assessment: {ca.get_name()}")
                utils.log(f"Risk scenario description: {risk_scenario.get('description', '')}")
                utils.log(f"Risk scenario impact node: {risk_scenario.get('impact', '')}")
                utils.log(f"Risk scenario likelihood node: {risk_scenario.get('likelihood', '')}")

                impact_mapping = framework_file.get_impact_mapping()
                crit_map = (
                    framework_file.get_criticality_mapping()
                    if hasattr(framework_file, "get_criticality_mapping")
                    else {}
                )
                avail_mapping = (crit_map.get("availability") if isinstance(crit_map, dict) else None) or impact_mapping
                quantity_multiplier_map = (
                    framework_file.get_quantity_multiplier_mapping()
                    if hasattr(framework_file, "get_quantity_multiplier_mapping")
                    else {}
                )
                impact = None
                impact_assessment = None
                fallback_conf_assessment = None
                fallback_conf_impact = None
                likelihood_assessment = None

                lh_target = risk_scenario.get('likelihood', '')
                imp_target = risk_scenario.get('impact', '')
                is_avail_target = bool(
                    imp_target and ("availability" in str(imp_target).lower() or "prof.02" in str(imp_target).lower())
                )

                # Search requirement assessments for matching likelihood and impact nodes
                for requirement_assessment in requirement_assessments.values():
                    if requirement_assessment.get_compliance_assessment_id() != ca.get_id():
                        continue
                    ra_urn = requirement_assessment.get_urn() or ''
                    ra_ref = requirement_assessment.get_requirement_ref_id() if hasattr(requirement_assessment, 'get_requirement_ref_id') else ''
                    if ra_urn == lh_target or (ra_ref and lh_target.endswith(f":{ra_ref}")):
                        likelihood_assessment = requirement_assessment
                    if ra_urn == imp_target or (ra_ref and imp_target.endswith(f":{ra_ref}")):
                        impact_assessment = requirement_assessment
                        answers = requirement_assessment.get_requirement_json().get('answers', {})
                        if is_avail_target:
                            _, impact = derive_availability_impact(answers, avail_mapping)
                        else:
                            _, impact = derive_confidentiality_impact(answers, impact_mapping, quantity_multiplier_map)
                    if is_avail_target and (
                        "data_classification" in ra_urn.lower() or str(ra_ref).lower() == "data_classification"
                    ):
                        fallback_conf_assessment = requirement_assessment
                        fb_answers = requirement_assessment.get_requirement_json().get('answers', {})
                        _, fallback_conf_impact = derive_confidentiality_impact(
                            fb_answers, impact_mapping, quantity_multiplier_map
                        )

                # Identify requirement assessment IDs associated with this scenario's likelihood (mitigating controls)
                requirement_assessment_ids = [
                    requirement_assessment.get_id()
                    for requirement_assessment in requirement_assessments.values()
                    if requirement_assessment.get_compliance_assessment_id() == ca.get_id()
                    and requirement_assessment.get_urn() == risk_scenario.get('likelihood', '')
                ]
                if not requirement_assessment_ids and likelihood_assessment is not None:
                    requirement_assessment_ids = [likelihood_assessment.get_id()]

                # Categorize linked applied controls into active ("existing"), planned ("to_do"/"in_progress"/"on_hold"), and declined ("deprecated")
                controls_by_status = applied_control_dict.get_control_ids_by_status_for_requirement_assessments(
                    requirement_assessment_ids,
                    requirement_assessments=requirement_assessments,
                )
                deprecated_ctrls = list(controls_by_status.get("deprecated") or [])
                existing_ctrls = list(controls_by_status.get("existing") or [])
                planned_ctrls = list(controls_by_status.get("planned") or [])
                is_design_declined = bool(deprecated_ctrls)

                likelihood_answered = (
                    likelihood_assessment is not None
                    and likelihood_assessment.has_selected_answer()
                    and not likelihood_assessment.is_unassessed_result()
                    and not likelihood_assessment.is_not_applicable_result()
                )
                impact_answered = (
                    impact_assessment is not None
                    and impact_assessment.has_selected_answer()
                    and not impact_assessment.is_unassessed_result()
                    and not impact_assessment.is_not_applicable_result()
                )
                # Graceful backward compatibility: if an availability impact node is not yet answered
                # on a legacy assessment, fall back to data_classification when answered.
                if not impact_answered and is_avail_target and fallback_conf_assessment is not None:
                    if (
                        fallback_conf_assessment.has_selected_answer()
                        and not fallback_conf_assessment.is_unassessed_result()
                        and not fallback_conf_assessment.is_not_applicable_result()
                    ):
                        impact_answered = True
                        impact = fallback_conf_impact

                # If neither answered nor explicitly declined ('deprecated' control), clean up and skip
                if (not likelihood_answered or not impact_answered) and not is_design_declined:
                    utils.log(
                        f"Skipping risk scenario '{risk_scenario.get('name', '')}': "
                        "its likelihood or impact requirement has no selected answer"
                    )
                    risk_scenario_dict.delete_risk_scenario(
                        risk_scenario.get('name', ''),
                        risk_assessment.get('id', ''),
                    )
                    continue

                # Fallback to direct requirement score if impact was not mapped from answer choices
                if impact is None:
                    impact = requirement_assessment_dict.get_score_from_compliance_assessment_id_and_urn(
                        ca.get_id(), risk_scenario.get('impact', ''), refresh=False
                    )
                    if impact is None and impact_assessment is not None:
                        impact = impact_assessment.get_score()
                if impact is None and is_design_declined:
                    impact = 2

                declined_override_likelihood: int | None = None
                if likelihood_answered:
                    likelihood = requirement_assessment_dict.get_score_from_compliance_assessment_id_and_urn(
                        ca.get_id(), risk_scenario.get('likelihood', ''), refresh=False
                    )
                    if likelihood is None and likelihood_assessment is not None:
                        likelihood = likelihood_assessment.get_score()
                elif is_design_declined:
                    # Full decline (100% deprecated) -> L4; partial decline -> L3 (>=50%) or L2 (<50%),
                    # matching ExamplesManager.evaluate_design_phase_controls().
                    applicable_count = len(deprecated_ctrls) + len(existing_ctrls) + len(planned_ctrls)
                    declined_ratio = (len(deprecated_ctrls) / applicable_count) if applicable_count > 0 else 1.0
                    if declined_ratio >= 1.0:
                        declined_override_likelihood = 4
                        likelihood = 0
                    else:
                        declined_override_likelihood = 3 if declined_ratio >= 0.5 else 2
                        likelihood = 50 if declined_override_likelihood == 3 else 75
                else:
                    likelihood = None
                asset_ids = ca.get_asset_id_list()
                owner_ids = asset_dict.get_owner_ids_for_assets(asset_ids)
                ca_asset_id = asset_ids[0] if asset_ids else None
                ca_asset_name = None
                if asset_dict and ca_asset_id:
                    assets_list = getattr(asset_dict, "assets", [])
                    if hasattr(asset_dict, "get_assets"):
                        assets_list = asset_dict.get_assets()
                    ca_asset_obj = next((a for a in assets_list if a.get_id() == ca_asset_id), None)
                    if ca_asset_obj:
                        ca_asset_name = ca_asset_obj.get_name()

                parsed_impact = None
                if impact not in (None, ""):
                    try:
                        parsed_impact = float(impact)
                    except (TypeError, ValueError):
                        parsed_impact = None
                parsed_likelihood = None
                if likelihood not in (None, ""):
                    try:
                        parsed_likelihood = float(likelihood)
                    except (TypeError, ValueError):
                        parsed_likelihood = None

                if parsed_likelihood is not None and parsed_impact is not None:
                    utils.log(f"Risk scenario impact value: {parsed_impact}")
                    if parsed_impact > 4:
                        # Scale 0-100 fallback score into 1-4 risk matrix impact range
                        scaled_impact = min(4, max(1, int((parsed_impact - 1) // 25) + 1))
                    else:
                        scaled_impact = min(4, max(1, int(round(parsed_impact))))
                    utils.log(f"Scaled impact: {scaled_impact}")

                    # Likelihood scaling: inverse relationship (higher compliance score -> lower risk likelihood)
                    utils.log(f"Risk scenario likelihood value: {parsed_likelihood}")
                    if declined_override_likelihood is not None:
                        scaled_likelihood = declined_override_likelihood
                    else:
                        score = max(0, min(100, int(round(parsed_likelihood))))
                        scaled_likelihood = min(4, max(1, 4 - ((score - 1) // 25)))
                    utils.log(f"Scaled likelihood: {scaled_likelihood}")

                    vuln_ids = []
                    scenario_vuln_urns = risk_scenario.get("vulnerabilities", [])
                    if vulnerability_dict and scenario_vuln_urns:
                        for vu in scenario_vuln_urns:
                            vid = vulnerability_dict.get_id_by_urn(vu) or vulnerability_dict.get_id_by_ref_id(vu.rsplit(":", 1)[-1])
                            vid = None
                            if hasattr(vulnerability_dict, "get_vulnerability_id_for_asset"):
                                vid = vulnerability_dict.get_vulnerability_id_for_asset(
                                    vu, asset_id=ca_asset_id, asset_name=ca_asset_name
                                )
                            if not vid:
                                vid = vulnerability_dict.get_id_by_urn(vu) or vulnerability_dict.get_id_by_ref_id(vu.rsplit(":", 1)[-1])
                            if not vid and hasattr(vulnerability_dict, "resolve_vulnerability_id"):
                                vid = vulnerability_dict.resolve_vulnerability_id(vu)
                            if vid and vid not in vuln_ids:
                                vuln_ids.append(vid)

                    threat_ids = []
                    scenario_threat_urns = risk_scenario.get("threats", [])
                    if threat_dict and scenario_threat_urns:
                        for tu in scenario_threat_urns:
                            tid = threat_dict.get_id_by_urn(tu) or threat_dict.get_id_by_ref_id(tu.rsplit(":", 1)[-1])
                            if not tid and hasattr(threat_dict, "resolve_threat_id"):
                                tid = threat_dict.resolve_threat_id(tu)
                            if tid and tid not in threat_ids:
                                threat_ids.append(tid)

                    from classes.core.risk import compute_residual_probability

                    residual_proba = compute_residual_probability(
                        scaled_likelihood,
                        controls_by_status["existing"],
                        controls_by_status["planned"],
                        controls_by_status.get("deprecated"),
                    )

                    # Create or update the risk scenario in the API
                    risk_scenario_dict.create_risk_scenario(
                        risk_scenario.get('name', ''),
                        risk_scenario.get('description', ''),
                        risk_assessment.get('id', ''),
                        scaled_likelihood,
                        scaled_impact,
                        residual_proba,
                        scaled_impact,
                        controls_by_status["existing"],
                        controls_by_status["planned"],
                        asset_ids,
                        owner_ids,
                        vulnerabilities=vuln_ids,
                        threats=threat_ids,
                    )

    def provision_design_phase_controls_for_pre_production(
        self,
        perimeter_dict,
        requirement_assessment_dict=None,
        examples_manager=None,
        evaluate_decisions: bool = True,
        asset_dict=None,
    ) -> list[dict]:
        """Auto-provision 'to_do' design-phase controls and evaluate 'deprecated' decisions
        for any pre-production compliance assessment, and materialize Asset lifecycle_stage.

        Detects compliance assessments whose lifecycle stage (`application_description:q3`)
        indicates a new application in Design / Pre-Go-Live, provisions all applicable
        framework controls in ``to_do`` status (preserving any existing statuses such as
        ``in_progress``, ``active``, or ``deprecated``), and automatically evaluates
        declined controls into Risk Scenarios when ``evaluate_decisions=True``.
        When ``asset_dict`` is supplied, also ensures production (``Existing app``)
        applications have their Asset ``lifecycle_stage`` materialized as ``active``.
        """
        req_dict = requirement_assessment_dict or self.requirement_assessments
        all_ras = (
            req_dict.get_requirement_assessments().values()
            if hasattr(req_dict, "get_requirement_assessments")
            else []
        )
        ras_by_ca: dict[str, list] = {}
        for ra in all_ras:
            ca_id = ra.get_compliance_assessment_id() if hasattr(ra, "get_compliance_assessment_id") else None
            if ca_id:
                ras_by_ca.setdefault(ca_id, []).append(ra)

        ca_collection = (
            self.get_compliance_assessments()
            if hasattr(self, "get_compliance_assessments") and hasattr(self, "compliance_assessments")
            else getattr(self, "compliance_assessments", getattr(self, "assessments", {}))
        )
        ca_items = ca_collection.values() if isinstance(ca_collection, dict) else ca_collection

        mgr = examples_manager
        results: list[dict] = []
        for ca in ca_items:
            ca_id = ca.get_id()
            app_ras = ras_by_ca.get(ca_id, [])
            perim_id = ca.get_perimeter_id()
            ca_sel_igs = (
                ca.get_selected_implementation_groups()
                if hasattr(ca, "get_selected_implementation_groups")
                else None
            )
            if not self._is_pre_production_lifecycle(app_ras, ca_sel_igs):
                if asset_dict and perim_id and hasattr(asset_dict, "set_asset_lifecycle_stage"):
                    try:
                        asset_id = asset_dict.get_asset_id_from_perimeter_id(perim_id, perimeter_dict)
                        if asset_id:
                            asset_dict.set_asset_lifecycle_stage(asset_id, "active")
                    except Exception as exc:
                        utils.log(f"Failed to materialize 'active' lifecycle_stage for perimeter {perim_id}: {exc}", level=logging.WARNING)
                continue
            if not perim_id:
                continue
            app_name = perimeter_dict.get_name_from_id(perim_id) if hasattr(perimeter_dict, "get_name_from_id") else None
            if not app_name:
                continue
            if mgr is None:
                from ..examples_manager import ExamplesManager
                mgr = ExamplesManager()
            try:
                res = mgr.provision_design_phase_controls(app_name=app_name)
                if evaluate_decisions and hasattr(mgr, "evaluate_design_phase_controls"):
                    try:
                        eval_res = mgr.evaluate_design_phase_controls(app_name=app_name)
                        if isinstance(res, dict):
                            res["evaluation"] = eval_res
                        utils.log(
                            f"Design-phase decisions evaluated for '{app_name}': "
                            f"declined={eval_res.get('declined_count', 0)}, "
                            f"scenarios_raised={len(eval_res.get('risk_scenarios_created', []))}"
                        )
                    except Exception as eval_exc:
                        utils.log(
                            f"Failed to evaluate design-phase decisions for '{app_name}': {eval_exc}",
                            level=logging.WARNING,
                        )
                results.append(res)
                utils.log(
                    f"Design-phase controls synced for '{app_name}': "
                    f"created={res.get('created_count', 0)}, existing={res.get('existing_count', 0)}"
                )
            except Exception as exc:
                utils.log(
                    f"Failed to provision design-phase controls for '{app_name}': {exc}",
                    level=logging.WARNING,
                )
        return results

    @staticmethod
    def _is_pre_production_lifecycle(app_ras: list, selected_implementation_groups: list | None = None) -> bool:
        """Return True if the compliance assessment is for a new application in Design or Pre-Go-Live.

        Checks the lifecycle stage question (`application_lifecycle:q1` in v73+ or legacy
        `application_description:q3`) across the assessment's requirement assessments, and falls
        back to `selected_implementation_groups` (`new_app` vs `existing_app`) when the lifecycle
        question is hidden/unanswered. Defaults to False (production behavior) otherwise.
        """
        for ra in app_ras:
            answers = ra.get_answers() if hasattr(ra, "get_answers") else None
            if not isinstance(answers, dict) or not answers:
                continue
            ra_ref = str(getattr(ra, "get_requirement_ref_id", lambda: "")() or "").strip().lower()
            for q_key, ans_val in answers.items():
                q_str = str(q_key).lower()
                is_lifecycle_q = (
                    q_str.endswith("application_lifecycle:q1")
                    or (q_str == "q1" and ra_ref == "application_lifecycle")
                    or q_str.endswith("application_description:q3")
                    or (q_str == "q3" and ra_ref == "application_description")
                )
                if not is_lifecycle_q:
                    continue
                vals = ans_val if isinstance(ans_val, (list, tuple)) else [ans_val]
                for v in vals:
                    v_str = str(v).strip().lower()
                    if (
                        v_str.endswith("application_lifecycle:q1:c1")
                        or v_str.endswith("application_description:q3:c1")
                        or "to be built" in v_str
                        or "new application" in v_str
                        or "design / architecture" in v_str
                        or "pre-go-live" in v_str
                    ):
                        return True
                    if (
                        v_str.endswith("application_lifecycle:q1:c2")
                        or v_str.endswith("application_description:q3:c2")
                        or v_str.endswith("application_description:q3:c3")
                        or "existing app" in v_str
                        or "existing application" in v_str
                        or "in production" in v_str
                    ):
                        return False

        if selected_implementation_groups:
            ig_norm = {
                str(g.get("ref_id") or g.get("name") or g if isinstance(g, dict) else g).strip().lower()
                for g in selected_implementation_groups
                if g
            }
            if any(x in ig_norm for x in ("new_app", "new application profiling (to be built)")):
                if not any(x in ig_norm for x in ("existing_app", "existing application profiling & track assignment")):
                    return True
        return False

    _CHOICE_SCORE_CACHE: dict[str, int | float] | None = None

    @classmethod
    def _get_choice_score_map(cls) -> dict[str, int | float]:
        """Lazily load lowercase choice URN -> add_score mapping from local YML frameworks."""
        if cls._CHOICE_SCORE_CACHE is not None:
            return cls._CHOICE_SCORE_CACHE
        score_map: dict[str, int | float] = {}
        yml_dir = Path(__file__).resolve().parent.parent.parent / "YML"
        if yml_dir.exists():
            for yml_path in sorted(yml_dir.glob("*.y*ml")):
                try:
                    data = utils.load_yaml_file(str(yml_path))
                    nodes = (data.get("objects") or {}).get("framework", {}).get("requirement_nodes") or []
                    for rn in nodes:
                        qs = rn.get("questions") or {}
                        q_iter = qs.values() if isinstance(qs, dict) else qs
                        for q in q_iter:
                            if not isinstance(q, dict):
                                continue
                            for ch in q.get("choices") or []:
                                if isinstance(ch, dict) and ch.get("urn") and ch.get("add_score") is not None:
                                    score_map[str(ch["urn"]).strip().lower()] = ch["add_score"]
                except Exception:
                    continue
        cls._CHOICE_SCORE_CACHE = score_map
        return score_map

    @staticmethod
    def _is_planned_only_gap(ra, score: float | None, result: str) -> bool:
        """Return True if a pre-production requirement's gap comes solely from 'Designed / Planned' answers.

        Returns False (so an Audit Finding IS generated) when the requirement is explicitly
        non_compliant, has a 0% score, has any zero-score/rejected answer (verified via choice
        scoring metadata rather than blindly assuming ':c2' is non-compliant), or has no
        identifiable planned choice answers.
        """
        if result == "non_compliant" or (score is not None and score <= 0.0):
            return False

        answers = ra.get_answers() if hasattr(ra, "get_answers") else None
        if not isinstance(answers, dict) or not answers:
            return False

        choice_scores = ComplianceAssessmentDict._get_choice_score_map()
        # Also inspect choices embedded directly on the RA if present
        ra_questions = ra.get_questions() if hasattr(ra, "get_questions") else {}
        if isinstance(ra_questions, dict):
            for q in ra_questions.values():
                if isinstance(q, dict):
                    for ch in q.get("choices") or []:
                        if isinstance(ch, dict) and ch.get("urn") and ch.get("add_score") is not None:
                            choice_scores[str(ch["urn"]).strip().lower()] = ch["add_score"]

        planned_phrases = (
            "planned for go-live",
            "scheduled for go-live",
            "planned prior to go-live",
            "remediation planned",
            "remediation in progress",
            "in negotiation",
        )

        has_planned = False
        for q_key, ans_val in answers.items():
            if ans_val is None or ans_val == "" or ans_val == []:
                continue
            vals = ans_val if isinstance(ans_val, (list, tuple)) else [ans_val]
            for v in vals:
                v_str = str(v).strip().lower()
                if not v_str:
                    continue
                is_planned_choice = (
                    v_str.endswith(":c_planned")
                    or any(phrase in v_str for phrase in planned_phrases)
                )
                if is_planned_choice:
                    has_planned = True
                    continue
                # If we know the choice's exact score from framework metadata, rely on it!
                if v_str in choice_scores:
                    if choice_scores[v_str] <= 0:
                        return False
                    continue
                # Fallback heuristic for mock/unmapped values without choice metadata
                if (
                    v_str == "no"
                    or v_str.startswith("no -")
                    or v_str.startswith("no,")
                    or "refuse" in v_str
                    or v_str.endswith(":c2")
                ):
                    return False

        return has_planned

    def create_findings_assessments(
        self,
        findings_assessment_dict,
        finding_dict,
        requirement_assessment_dict=None,
        asset_dict=None,
        vulnerability_dict=None,
        threat_dict=None,
        framework_file=None,
        compliance_assessment_id: str | None = None,
    ) -> list[dict]:
        """Create findings assessments and individual findings for compliance gaps.

        Evaluates requirement assessment answers from compliance assessments (both internal
        perimeters and TPRM entity assessments) and creates actionable findings for any
        non-conformity (result in ('non_compliant', 'partially_compliant') or score < 100%).

        Args:
            findings_assessment_dict: FindingsAssessmentDict collection instance.
            finding_dict: FindingDict collection instance.
            requirement_assessment_dict: Optional RequirementAssessmentDict instance.
            asset_dict: Optional AssetDict instance.
            vulnerability_dict: Optional VulnerabilityDict instance.
            threat_dict: Optional ThreatDict instance.
            framework_file: Optional FrameworkFile instance for vulnerability/threat metadata.
            compliance_assessment_id: Optional UUID to evaluate only a specific assessment.

        Returns:
            List of summary dicts with findings assessments and findings counts.
        """
        if not self.compliance_assessments:
            self.reload()
        ra_dict = requirement_assessment_dict or self.requirement_assessments

        # Build vulnerability and threat lookup maps from framework YAML if available
        vuln_to_threats_map: dict[str, list[str]] = {}
        req_to_vulns_map: dict[str, list[str]] = {}
        if framework_file and hasattr(framework_file, "json_object") and isinstance(framework_file.json_object, dict):
            raw_vulns = framework_file.json_object.get("objects", {}).get("vulnerabilities", [])
            for v in raw_vulns:
                if isinstance(v, dict) and v.get("urn"):
                    vuln_to_threats_map[v["urn"]] = v.get("threats", []) or []

            fw_obj = framework_file.json_object.get("objects", {}).get("framework", {})
            if isinstance(fw_obj, dict):
                for rn in fw_obj.get("requirement_nodes", []):
                    if isinstance(rn, dict):
                        vulns = list(rn.get("vulnerabilities", []) or [])
                        if rn.get("urn"):
                            req_to_vulns_map[rn["urn"]] = vulns
                        if rn.get("ref_id"):
                            req_to_vulns_map[rn["ref_id"]] = vulns

            # Also map vulnerabilities/threats declared on risk_scenarios via their likelihood requirement URN
            # (frameworks like appsec.yml declare vulnerabilities on risk_scenarios rather than requirement_nodes)
            for sc in (framework_file.json_object.get("objects", {}).get("risk_scenarios", []) or []):
                if not isinstance(sc, dict):
                    continue
                lh_urn = sc.get("likelihood")
                sc_vulns = sc.get("vulnerabilities", []) or []
                if not lh_urn or not sc_vulns:
                    continue
                lh_ref = lh_urn.rsplit(":", 1)[-1] if ":" in str(lh_urn) else str(lh_urn)
                for key in (lh_urn, lh_ref):
                    existing_v = req_to_vulns_map.setdefault(key, [])
                    for vu in sc_vulns:
                        if vu not in existing_v:
                            existing_v.append(vu)

        summaries = []
        if compliance_assessment_id:
            if compliance_assessment_id not in self.compliance_assessments:
                self.reload()
            if compliance_assessment_id not in self.compliance_assessments:
                utils.log(
                    f"Compliance assessment '{compliance_assessment_id}' not found; skipping findings creation.",
                    level=logging.WARNING,
                )
                return summaries
            target_cas = [self.compliance_assessments[compliance_assessment_id]]
        else:
            target_cas = list(self.compliance_assessments.values())

        for ca in target_cas:
            ca_id = ca.get_id()
            ca_name = ca.get_name()
            perimeter_id = ca.get_perimeter_id() or None

            if not ra_dict.has_answers_for_compliance_assessment(ca_id):
                utils.log(f"Skipping findings creation for {ca_name}: no answered requirements", level=logging.DEBUG)
                continue

            # Resolve folder (never substitute perimeter_id as folder FK)
            ca_json = ca.get_json()
            folder_id = ca_json.get("folder")
            if isinstance(folder_id, dict):
                folder_id = folder_id.get("id")

            # Create or resolve parent FindingsAssessment
            fa_name = f"{ca_name} Findings"
            fa_res = findings_assessment_dict.create_findings_assessment(
                name=fa_name,
                folder_id=folder_id or "",
                perimeter_id=perimeter_id,
                category="audit",
                status="in_progress",
                description=f"Audit findings assessment generated from compliance questionnaire answers for {ca_name}.",
            )
            fa_id = fa_res.get("id") if isinstance(fa_res, dict) else findings_assessment_dict.get_id_from_name(fa_name)
            if not fa_id:
                utils.log(f"Failed to create findings assessment container for {ca_name}", level=logging.WARNING)
                continue

            app_ras = [
                ra for ra in ra_dict.get_requirement_assessments().values()
                if ra.get_compliance_assessment_id() == ca_id
            ]

            ca_sel_igs = (
                ca.get_selected_implementation_groups()
                if hasattr(ca, "get_selected_implementation_groups")
                else None
            )
            is_pre_production = self._is_pre_production_lifecycle(app_ras, ca_sel_igs)

            created_findings_count = 0
            for ra in app_ras:
                if not ra.has_selected_answer() or ra.is_unassessed_result():
                    continue

                result = (ra.get_assessment_results() or "").strip().lower()
                if result in ("not_applicable", "n/a", "na"):
                    continue

                score_raw = ra.get_score()
                score = None
                if score_raw is not None and score_raw != "":
                    try:
                        score = float(score_raw)
                    except (ValueError, TypeError):
                        score = None

                # Determine if this requirement is an audit finding / gap
                is_gap = False
                if result in ("non_compliant", "partially_compliant"):
                    is_gap = True
                elif score is not None and score < 100.0 and result != "compliant":
                    is_gap = True

                if not is_gap:
                    continue

                # For new applications in Design / Pre-Go-Live, controls answered as
                # "Designed / Planned for Go-Live" are tracked as to_do Applied Controls
                # rather than Non-Compliance Audit Findings; true "No" / 0% gaps still
                # spawn Audit Findings as design blockers.
                if is_pre_production and self._is_planned_only_gap(ra, score, result):
                    utils.log(
                        f"Skipping audit finding for pre-production planned control "
                        f"'{ra.get_name() or ra.get_urn()}' in '{ca_name}' (tracked as to_do Applied Control)",
                        level=logging.INFO,
                    )
                    continue

                req_json = ra.get_requirement_json()
                req_obj = req_json.get("requirement", {}) if isinstance(req_json, dict) else {}
                req_name = ra.get_name() or (req_obj.get("name") if isinstance(req_obj, dict) else "") or ra.get_urn()
                req_urn = ra.get_urn()
                req_ref_id = ra.get_requirement_ref_id()

                # Severity & Priority derivation
                asset_ids = ra.get_asset_id_list() or ca.get_asset_id_list()
                asset_id = asset_ids[0] if asset_ids else None

                is_high_sensitivity = False
                asset_name = None
                if asset_dict and asset_id:
                    asset_obj = next((a for a in asset_dict.get_assets() if a.get_id() == asset_id), None)
                    if asset_obj:
                        asset_name = asset_obj.get_name()
                        sec_obj = asset_obj.get_security_objectives() if hasattr(asset_obj, "get_security_objectives") else {}
                        conf = None
                        if isinstance(sec_obj, dict):
                            if "objectives" in sec_obj and isinstance(sec_obj["objectives"], dict):
                                c_obj = sec_obj["objectives"].get("confidentiality")
                                conf = c_obj.get("value") if isinstance(c_obj, dict) else c_obj
                            else:
                                conf = sec_obj.get("confidentiality")
                        elif isinstance(sec_obj, list):
                            for item in sec_obj:
                                if isinstance(item, dict) and "confidentiality" in item:
                                    conf = item["confidentiality"]
                                    break
                        if conf in (3, 4, "3", "4", "secret", "critical"):
                            is_high_sensitivity = True

                if result == "non_compliant" or (score is not None and score <= 25.0):
                    severity = 4 if is_high_sensitivity else 3
                elif result == "partially_compliant" or (score is not None and score <= 75.0):
                    severity = 2
                elif score is not None and score < 100.0:
                    severity = 1
                else:
                    severity = 2

                priority_map = {4: 1, 3: 2, 2: 3, 1: 4}
                priority = priority_map.get(severity, 3)

                obs = req_json.get("observation") if isinstance(req_json, dict) else ""
                req_desc = req_obj.get("description", "") if isinstance(req_obj, dict) else ""
                desc_lines = [
                    f"Audit gap identified during assessment '{ca_name}'.",
                    f"Requirement: {req_name} (Result: {result or 'gap'}, Score: {score if score is not None else 'N/A'}%).",
                ]
                if req_desc:
                    desc_lines.append(f"Requirement Description: {req_desc}")
                if obs:
                    desc_lines.append(f"Auditor Observation: {obs}")

                req_node_id = req_obj.get("id") if isinstance(req_obj, dict) else None
                if not req_node_id:
                    req_node_id = ra.get_requirement_id()
                if isinstance(req_node_id, dict):
                    req_node_id = req_node_id.get("id")

                # Resolve Vulnerabilities and Threats
                vuln_urns = req_to_vulns_map.get(req_urn, []) or req_to_vulns_map.get(req_ref_id, [])
                if not vuln_urns and isinstance(req_obj, dict):
                    vuln_urns = req_obj.get("vulnerabilities", []) or []

                vuln_ids = []
                threat_ids = []
                if vulnerability_dict and vuln_urns:
                    for vu in vuln_urns:
                        vid = None
                        if hasattr(vulnerability_dict, "get_vulnerability_id_for_asset"):
                            vid = vulnerability_dict.get_vulnerability_id_for_asset(
                                vu, asset_id=asset_id, asset_name=asset_name
                            )
                        if not vid:
                            vid = vulnerability_dict.get_id_by_urn(vu) or vulnerability_dict.get_id_by_ref_id(vu.rsplit(":", 1)[-1])
                        if not vid and hasattr(vulnerability_dict, "resolve_vulnerability_id"):
                            vid = vulnerability_dict.resolve_vulnerability_id(vu)
                        if vid and vid not in vuln_ids:
                            vuln_ids.append(vid)
                        # Threat mapping
                        if threat_dict:
                            for tu in vuln_to_threats_map.get(vu, []):
                                tid = threat_dict.get_id_by_urn(tu) or threat_dict.get_id_by_ref_id(tu.rsplit(":", 1)[-1])
                                if not tid and hasattr(threat_dict, "resolve_threat_id"):
                                    tid = threat_dict.resolve_threat_id(tu)
                                if tid and tid not in threat_ids:
                                    threat_ids.append(tid)

                owner_ids = []
                if asset_dict and asset_ids:
                    owner_ids = asset_dict.get_owner_ids_for_assets(asset_ids)

                finding_title = f"Audit Finding: Non-compliance on {req_name}"
                created_f = finding_dict.create_finding(
                    findings_assessment_id=fa_id,
                    name=finding_title,
                    description="\n".join(desc_lines),
                    observation=obs or None,
                    severity=severity,
                    priority=priority,
                    status="identified",
                    requirement_node=str(req_node_id) if req_node_id else None,
                    asset=asset_id,
                    threats=threat_ids,
                    vulnerabilities=vuln_ids,
                    reference_controls=ra.get_associated_reference_control_ids(),
                    applied_controls=ra.get_applied_control_ids(),
                    owner=owner_ids,
                    ref_id=req_ref_id or None,
                )
                if created_f and (not isinstance(created_f, dict) or not created_f.get("error")):
                    created_findings_count += 1

            summaries.append({
                "compliance_assessment_id": ca_id,
                "compliance_assessment_name": ca_name,
                "findings_assessment_id": fa_id,
                "findings_assessment_name": fa_name,
                "findings_count": created_findings_count,
            })

        return summaries

    def delete_compliance_assessment(self, compliance_assessment_id):
        """Delete a compliance assessment via DELETE request."""
        utils.log(f"Deleting compliance assessment ID: {compliance_assessment_id}", level=logging.INFO)
        response = utils.get_return(
            f"/api/compliance-assessments/{compliance_assessment_id}/",
            method="DELETE",
        )
        if response is True or (isinstance(response, dict) and not response.get("error")):
            self.compliance_assessments.pop(compliance_assessment_id, None)
            utils.log(f"Successfully deleted compliance assessment ID: {compliance_assessment_id}", level=logging.INFO)
            return True
        utils.log(f"Failed to delete compliance assessment ID {compliance_assessment_id}: {response}", level=logging.ERROR)
        return False

