"""Applied control models, lifecycle management, and risk-priority synchronization.

An Applied Control represents a concrete implementation of a Reference Control mapped
to a specific scope (Perimeter or External Entity).

Status and Priority Rules:
- If requirement assessment score meets threshold (score >= 100): status = 'active', owner = [] (no action required).
- If requirement assessment score is below threshold (score < 100): status = 'to_do', owner = [perimeter_owner / entity_representative].
- Control priority is derived from the associated risk scenario current risk level:
    Risk Level 4 (Critical) -> Priority 1 (Urgent)
    Risk Level 3 (High)     -> Priority 2 (High)
    Risk Level 2 (Medium)   -> Priority 3 (Medium)
    Risk Level 1 (Low)      -> Priority 4 (Low)
"""

from datetime import date
import logging

from .. import utils


DECLINED_CONTROL_STATUSES = {"deprecated"}
COMMITMENT_STATES = ("--", "in_negotiation", "committed", "declined", "fulfilled")
PENDING_COMMITMENT_STATES = {"--", "in_negotiation", ""}
COMMITTED_STATES = {"committed", "fulfilled"}
DECLINED_COMMITMENT_STATES = {"declined"}
NOT_APPLICABLE_LABEL_NAME = "not_applicable"
NOT_APPLICABLE_LABEL_ALIASES = {"not_applicable", "not applicable", "n/a", "na"}
NOT_APPLICABLE_NOTE_PREFIXES = ("[n/a]", "[not applicable]", "[not_applicable]")


def get_or_create_filtering_label(label_name: str = NOT_APPLICABLE_LABEL_NAME) -> str | None:
    """Resolve or create a CISO Assistant FilteringLabel by name and return its UUID."""
    target = str(label_name or "").strip().lower()
    if not target:
        return None
    try:
        labels = utils.get_all_results("/api/filtering-labels/", force_reload=True)
        for lbl in labels or []:
            if not isinstance(lbl, dict):
                continue
            existing = str(lbl.get("label") or lbl.get("name") or lbl.get("str") or "").strip().lower()
            if existing == target or (target == NOT_APPLICABLE_LABEL_NAME and existing in NOT_APPLICABLE_LABEL_ALIASES):
                if lbl.get("id"):
                    return str(lbl["id"])
        created = utils.get_return(
            "/api/filtering-labels/",
            method="POST",
            payload={"label": label_name},
            log_errors=False,
        )
        if isinstance(created, dict) and created.get("id") and not created.get("error"):
            return str(created["id"])
    except Exception as exc:
        utils.log(f"Could not resolve or create filtering label '{label_name}': {exc}", level=logging.WARNING)
    return None


class AppliedControl:
    """Represents an applied control from the API."""

    def __init__(self, json_control):
        """Initialize with control data from API.

        Reuses the existing JSON dictionary when available to prevent redundant GET requests.
        """
        if isinstance(json_control, dict) and "name" in json_control:
            self.json_object = json_control
        else:
            control_id = json_control.get('id') if isinstance(json_control, dict) else str(json_control)
            self.json_object = utils.get_return(f"/api/applied-controls/{control_id}/")

    def get_json(self):
        """Return the full JSON object."""
        return self.json_object

    def get_name(self):
        """Return the control name."""
        return self.json_object.get('name', '')

    def get_id(self):
        """Return the control ID."""
        return self.json_object.get('id', '')

    def get_requirement_assessment_ids(self):
        """Return IDs of requirement assessments linked to this control."""
        assessments = self.json_object.get('requirement_assessments', [])
        if not isinstance(assessments, list):
            return []
        return [
            assessment.get('id', '') if isinstance(assessment, dict) else assessment
            for assessment in assessments
        ]

    def get_status(self):
        """Return the implementation status of this control."""
        return self.json_object.get('status', '')

    def get_commitment_state(self):
        """Return the native CISO Assistant commitment state ('--', 'in_negotiation', 'committed', 'declined', 'fulfilled')."""
        raw = self.json_object.get('commitment_state')
        if isinstance(raw, dict):
            raw = raw.get('value') or raw.get('id') or raw.get('name')
        val = str(raw or '').strip().lower()
        return val if val in COMMITMENT_STATES else '--'

    def has_commitment_field(self):
        """Return True when the underlying API payload explicitly exposes commitment_state."""
        return 'commitment_state' in self.json_object and self.json_object.get('commitment_state') is not None

    def is_commitment_in_negotiation(self):
        """Return True if commitment negotiation is actively underway."""
        return self.get_commitment_state() == "in_negotiation"

    def is_commitment_pending(self):
        """Return True if the control has not yet been committed, fulfilled, or declined."""
        return self.get_commitment_state() in PENDING_COMMITMENT_STATES

    def is_committed(self):
        """Return True if the team has formally committed to this control."""
        return self.get_commitment_state() == "committed"

    def is_commitment_fulfilled(self):
        """Return True if the commitment is marked fulfilled."""
        return self.get_commitment_state() == "fulfilled"

    def is_commitment_declined(self):
        """Return True if the control commitment was formally declined."""
        return self.get_commitment_state() in DECLINED_COMMITMENT_STATES

    def get_eta(self):
        """Return normalized YYYY-MM-DD ETA string or None."""
        raw = self.json_object.get('eta')
        return str(raw).strip()[:10] if raw else None

    def get_committed_eta(self):
        """Return normalized YYYY-MM-DD committed baseline ETA string or None."""
        raw = self.json_object.get('committed_eta')
        return str(raw).strip()[:10] if raw else None

    def get_commitment_date(self):
        """Return normalized YYYY-MM-DD commitment date string or None."""
        raw = self.json_object.get('commitment_date')
        return str(raw).strip()[:10] if raw else None

    def get_commitment_notes(self):
        """Return trimmed commitment notes string."""
        return str(self.json_object.get('commitment_notes') or '').strip()

    def get_committed_by(self):
        """Return readable string identifying who committed this control, or None."""
        raw = self.json_object.get('committed_by')
        if isinstance(raw, dict):
            return raw.get('str') or raw.get('email') or raw.get('name') or raw.get('id')
        return str(raw).strip() if raw else None

    def get_commitment_reopen_count(self):
        """Return integer count of how many times the commitment was reopened."""
        try:
            return int(self.json_object.get('commitment_reopen_count') or 0)
        except (TypeError, ValueError):
            return 0

    def get_commitment_history(self):
        """Return the list of native commitment history events."""
        hist = self.json_object.get('commitment_history')
        return list(hist) if isinstance(hist, list) else []

    def has_eta_slippage(self):
        """Return True when the current ETA has slipped past the locked committed_eta."""
        eta_str = self.get_eta()
        committed_str = self.get_committed_eta()
        if not eta_str or not committed_str:
            return False
        try:
            return date.fromisoformat(eta_str) > date.fromisoformat(committed_str)
        except ValueError:
            return False

    def get_decline_justification(self):
        """Return written justification for declining (prefers commitment_notes, falls back to observation)."""
        notes = self.get_commitment_notes()
        if notes:
            return notes
        return str(self.json_object.get('observation') or '').strip()

    def get_filtering_labels(self):
        """Return raw filtering_labels list from the control payload."""
        raw = self.json_object.get('filtering_labels')
        return raw if isinstance(raw, list) else []

    def get_filtering_label_names(self):
        """Return normalized lowercase filtering label names on this control."""
        names = []
        for item in self.get_filtering_labels():
            if isinstance(item, dict):
                val = item.get('str') or item.get('label') or item.get('name') or ''
            else:
                val = str(item or '')
            cleaned = str(val).strip().lower()
            if cleaned:
                names.append(cleaned)
        return names

    def get_filtering_label_ids(self):
        """Return filtering label UUIDs currently attached to this control."""
        ids = []
        for item in self.get_filtering_labels():
            if isinstance(item, dict):
                lid = item.get('id')
                if lid:
                    ids.append(str(lid))
            elif item:
                ids.append(str(item))
        return ids

    def is_not_applicable(self):
        """Return True if this control is explicitly marked Not Applicable (irrelevant — no risk).

        Detected via CISO Assistant's ``filtering_labels`` (``not_applicable`` / ``N/A``)
        or an explicit ``[N/A]`` / ``[Not Applicable]`` prefix in ``commitment_notes`` or
        ``observation``.
        """
        for label_name in self.get_filtering_label_names():
            if label_name in NOT_APPLICABLE_LABEL_ALIASES:
                return True
        for text in (self.get_commitment_notes(), str(self.json_object.get('observation') or '').strip()):
            low = text.lower()
            if any(low.startswith(prefix) for prefix in NOT_APPLICABLE_NOTE_PREFIXES):
                return True
        return False

    def get_not_applicable_justification(self):
        """Return written justification for marking a control Not Applicable."""
        return self.get_decline_justification()

    def is_declined(self):
        """Return True if this control was explicitly declined ('deprecated' status or 'declined' commitment_state),
        excluding controls marked Not Applicable."""
        if self.is_not_applicable():
            return False
        status_declined = str(self.get_status() or '').strip().lower() in DECLINED_CONTROL_STATUSES
        return status_declined or self.is_commitment_declined()

    def is_active(self):
        """Return True if this control is implemented and active (neither declined nor N/A)."""
        if self.is_not_applicable():
            return False
        return str(self.get_status() or '').strip().lower() == "active" and not self.is_declined()

    def is_planned(self):
        """Return True if this control is planned/in-progress (neither active, declined, nor N/A)."""
        return not self.is_active() and not self.is_declined() and not self.is_not_applicable()

    def get_reference_control_id(self):
        """Return the reference control UUID."""
        c = self.json_object.get('reference_control') or self.json_object.get('control')
        if isinstance(c, dict):
            return c.get('id', '')
        return c or ''

    def print_name(self):
        """Print the control name."""
        utils.log(f"Name: {self.get_name()}")

    def print_id(self):
        """Print the control ID."""
        utils.log(f"ID: {self.get_id()}")

    @classmethod
    def create_applied_control(cls, name, control, requirement_assessment, status):
        """Create an applied control based on requirement assessment and reference control.

        Args:
            name: Control name
            control: Control reference
            requirement_assessment: Associated requirement assessment
            status: Control status

        Returns:
            API response with created control data
        """
        payload = {
            "name": name,
            "control": control,
            "requirement_assessment": requirement_assessment,
            "status": status
        }
        utils.log(f"Payload for creating applied control: {payload}")
        return utils.get_return("/api/applied-controls/", method="POST", payload=payload)


class AppliedControlDict:
    """Dictionary of applied controls with management and priority synchronization functionality."""

    def __init__(self):
        """Initialize and load all applied controls."""
        self.reload()

    def reload(self):
        """Reload all applied controls from the API."""
        self.controls = {}
        for c in utils.get_all_results("/api/applied-controls/", force_reload=True):
            self.controls[c.get('id')] = AppliedControl(c)

    def get_controls(self):
        """Return all controls."""
        return self.controls

    def print_controls(self):
        """Print all control names and IDs."""
        for c in self.controls.values():
            c.print_name()
            c.print_id()

    def print_json(self):
        """Print JSON representation of all controls."""
        for c in self.controls.values():
            utils.log(c.get_json())

    def get_control_ids_by_status_for_requirement_assessments(self, requirement_assessment_ids, requirement_assessments=None):
        """Group controls by implementation status for the supplied assessments.

        Returns a dictionary with:
        - "existing": active/implemented controls
        - "planned": to_do/in_progress/on_hold planned controls
        - "deprecated": explicitly declined ('will not be done') controls (excluded from planned mitigations)
        """
        assessment_ids = set(requirement_assessment_ids)
        controls_by_status = {"existing": [], "planned": [], "deprecated": []}

        def _classify(ctrl) -> str | None:
            if hasattr(ctrl, "is_not_applicable") and ctrl.is_not_applicable():
                return None
            if ctrl.is_active():
                return "existing"
            if ctrl.is_declined():
                return "deprecated"
            return "planned"

        # First approach: if requirement_assessments dict or list is provided,
        # extract applied_controls directly from the requirement assessment JSON
        if requirement_assessments:
            ra_dict = (
                requirement_assessments.get_requirement_assessments()
                if hasattr(requirement_assessments, "get_requirement_assessments")
                else requirement_assessments
            )
            if isinstance(ra_dict, dict):
                ra_objs = [ra for ra_id, ra in ra_dict.items() if ra_id in assessment_ids]
            else:
                ra_objs = [ra for ra in ra_dict if getattr(ra, "get_id", lambda: "")() in assessment_ids]

            for ra in ra_objs:
                ctrl_ids = ra.get_applied_control_ids() if hasattr(ra, "get_applied_control_ids") else []
                for cid in ctrl_ids:
                    control = self.controls.get(cid)
                    if control:
                        status_group = _classify(control)
                        if status_group and cid not in controls_by_status[status_group]:
                            controls_by_status[status_group].append(cid)
            if controls_by_status["existing"] or controls_by_status["planned"] or controls_by_status["deprecated"]:
                return controls_by_status

        # Second approach: check control.get_requirement_assessment_ids()
        for control in self.controls.values():
            if assessment_ids.intersection(control.get_requirement_assessment_ids()):
                status_group = _classify(control)
                if status_group and control.get_id() not in controls_by_status[status_group]:
                    controls_by_status[status_group].append(control.get_id())

        return controls_by_status

    def get_priority_from_risk_level(self, risk_level):
        """Translate a risk level integer into the API priority integer (1=Highest, 4=Lowest).

        Mapping logic:
        - Risk level 4 (Critical) -> Priority 1 (Urgent)
        - Risk level 3 (High)     -> Priority 2 (High)
        - Risk level 2 (Medium)   -> Priority 3 (Medium)
        - Risk level 1 (Low)      -> Priority 4 (Low)
        """
        if isinstance(risk_level, dict):
            raw_id = risk_level.get("id")
            risk_level = raw_id if raw_id is not None else risk_level.get("value")
        try:
            risk_level = int(risk_level)
        except (TypeError, ValueError):
            raise ValueError(f"Invalid risk level value: {risk_level!r}")

        if risk_level >= 4:
            return 1
        if risk_level == 3:
            return 2
        if risk_level == 2:
            return 3
        return 4

    def get_priority_for_compliance_assessment_id(
        self,
        compliance_assessment_id,
        requirement_urn,
        compliance_assessment_dict=None,
        risk_assessments=None,
        risk_scenarios=None,
        framework_file=None,
    ):
        """Return priority from the current level of the scenario associated with a requirement."""
        from ..core.framework import FrameworkFile, LibraryFile

        compliance_assessment = None
        if compliance_assessment_dict:
            ca_obj = compliance_assessment_dict.get_compliance_assessments().get(compliance_assessment_id)
            if ca_obj:
                compliance_assessment = ca_obj.get_json()

        if compliance_assessment is None:
            compliance_assessment = utils.get_return(f"/api/compliance-assessments/{compliance_assessment_id}/")

        if not compliance_assessment or (isinstance(compliance_assessment, dict) and compliance_assessment.get("error")):
            raise LookupError(
                f"Compliance assessment with id {compliance_assessment_id!r} not found"
            )

        compliance_name = compliance_assessment.get("name", "")
        if risk_assessments is None:
            risk_assessments = utils.get_all_results("/api/risk-assessments/")

        ca_perimeter = compliance_assessment.get("perimeter")
        if isinstance(ca_perimeter, dict):
            ca_perimeter = ca_perimeter.get("id")

        risk_assessment_id = None
        for risk_assessment in risk_assessments:
            ra_perimeter = risk_assessment.get("perimeter")
            if isinstance(ra_perimeter, dict):
                ra_perimeter = ra_perimeter.get("id")
            if (
                risk_assessment.get("name", "") == f"{compliance_name} Risk Assessment"
                or (ca_perimeter and ra_perimeter == ca_perimeter)
            ):
                risk_assessment_id = risk_assessment.get("id")
                break

        if risk_assessment_id is None:
            raise LookupError(
                f"Risk assessment for compliance '{compliance_name}' not found"
            )

        if framework_file is None:
            framework_file = FrameworkFile(utils.get_default_framework_yaml_path())

        scenario_names = {
            scenario.get("name", "")
            for scenario in framework_file.get_risk_scenarios()
            if scenario.get("likelihood") == requirement_urn
            or scenario.get("likelihood", "").rsplit(":", 1)[-1] == requirement_urn
            or scenario.get("likelihood", "").endswith(f":{requirement_urn}")
        }
        if not scenario_names:
            raise LookupError(
                f"No risk scenarios reference requirement urn {requirement_urn!r}"
            )

        if risk_scenarios is None:
            risk_scenarios = utils.get_all_results("/api/risk-scenarios/", force_reload=True)

        for scenario in risk_scenarios:
            risk_assessment = scenario.get("risk_assessment", {})
            if isinstance(risk_assessment, dict):
                scenario_risk_assessment_id = risk_assessment.get("id")
            else:
                scenario_risk_assessment_id = risk_assessment

            if (
                scenario_risk_assessment_id != risk_assessment_id
                or scenario.get("name", "") not in scenario_names
            ):
                continue

            # Prefer explicit current_level if present
            current_level = scenario.get("current_level")
            if isinstance(current_level, dict):
                return self.get_priority_from_risk_level(
                    current_level.get("id", current_level.get("value"))
                )
            if isinstance(current_level, (int, str)) and str(current_level).strip() != "":
                return self.get_priority_from_risk_level(current_level)
            # Fallback: some API representations use numeric current_proba (0-based)
            current_proba = scenario.get("current_proba")
            if isinstance(current_proba, int):
                # convert 0-based proba to 1-based risk level
                risk_level = current_proba + 1
                utils.log(f"Using fallback current_proba={current_proba} -> risk_level={risk_level} for scenario {scenario.get('name','')}")
                return self.get_priority_from_risk_level(risk_level)
        raise LookupError(
            f"No matching risk scenario with a current level for compliance assessment {compliance_assessment_id!r} and requirement {requirement_urn!r}"
        )

    def check_applied_control_from_name(self, name):
        """Check if a control with the given name exists.

        Args:
            name: Control name to search for

        Returns:
            True if control exists, False otherwise
        """
        for c in self.controls.values():
            if c.get_name() == name:
                return True
        return False

    def update_priority_for_requirement_assessment(
        self,
        name,
        compliance_assessment_id,
        requirement_urn,
        compliance_assessment_dict=None,
        risk_assessments=None,
        risk_scenarios=None,
        framework_file=None,
    ):
        """Synchronize an existing to-do control with its associated scenario risk level."""
        try:
            priority = self.get_priority_for_compliance_assessment_id(
                compliance_assessment_id,
                requirement_urn,
                compliance_assessment_dict=compliance_assessment_dict,
                risk_assessments=risk_assessments,
                risk_scenarios=risk_scenarios,
                framework_file=framework_file,
            )
        except (LookupError, ValueError) as e:
            utils.log(f"Could not determine priority for {compliance_assessment_id!r} / {requirement_urn!r}: {e}", level=logging.DEBUG)
            return None
        for control in self.controls.values():
            if control.get_name() != name or control.get_status() != "to_do":
                continue
            if control.json_object.get("priority") == priority:
                return control.json_object
            response = utils.get_return(
                f"/api/applied-controls/{control.get_id()}/",
                method="PATCH",
                payload={"priority": priority},
            )
            if isinstance(response, dict) and not response.get("error"):
                control.json_object = response
            return response
        return None

    def update_folder_for_control(self, name, folder_id):
        """Synchronize an existing control with its perimeter folder."""
        if not folder_id:
            return None
        for control in self.controls.values():
            if control.get_name() != name:
                continue
            current_folder = control.json_object.get("folder")
            if isinstance(current_folder, dict):
                current_folder = current_folder.get("id")
            if current_folder == folder_id:
                return control.json_object
            response = utils.get_return(
                f"/api/applied-controls/{control.get_id()}/",
                method="PATCH",
                payload={"folder": folder_id},
            )
            if isinstance(response, dict) and not response.get("error"):
                control.json_object = response
            return response
        return None

    def ensure_assets_for_control(self, name, asset_ids):
        """Ensure an applied control has its perimeter asset(s) linked."""
        if not asset_ids:
            return None
        for control in self.controls.values():
            if control.get_name() != name:
                continue
            current_assets = [
                a.get("id", "") if isinstance(a, dict) else str(a)
                for a in control.json_object.get("assets", [])
            ]
            merged_assets = list(dict.fromkeys(current_assets + [a for a in asset_ids if a]))
            if merged_assets != current_assets:
                response = utils.get_return(
                    f"/api/applied-controls/{control.get_id()}/",
                    method="PATCH",
                    payload={"assets": merged_assets},
                )
                if isinstance(response, dict) and not response.get("error"):
                    control.json_object = response
                return response
            return control.json_object
        return None

    def ensure_requirement_assessment_for_control(
        self, name, requirement_assessment_id, compliance_assessment_id=None
    ):
        """Ensure an applied control has the requirement assessment (and compliance assessment) linked."""
        if not requirement_assessment_id:
            return None
        for control in self.controls.values():
            if control.get_name() != name:
                continue
            current_ras = [
                r.get("id", "") if isinstance(r, dict) else str(r)
                for r in control.json_object.get("requirement_assessments", [])
            ]
            current_cas = [
                c.get("id", "") if isinstance(c, dict) else str(c)
                for c in control.json_object.get("compliance_assessments", [])
            ]
            merged_ras = list(dict.fromkeys(current_ras + [requirement_assessment_id]))
            merged_cas = list(
                dict.fromkeys(current_cas + ([compliance_assessment_id] if compliance_assessment_id else []))
            )
            patch_payload = {}
            if merged_ras != current_ras:
                patch_payload["requirement_assessments"] = merged_ras
            if merged_cas != current_cas:
                patch_payload["compliance_assessments"] = merged_cas
            if patch_payload:
                response = utils.get_return(
                    f"/api/applied-controls/{control.get_id()}/",
                    method="PATCH",
                    payload=patch_payload,
                )
                if isinstance(response, dict) and not response.get("error"):
                    control.json_object = response
                return response
            return control.json_object
        return None

    def create_missing_applied_controls(self, perimeter_dict, requirement_assessment,
                                     reference_control_dict, compliance_assessment_dict):
        """Create missing applied controls based on requirement assessments.

        Scoping and Ownership Resolution:
        1. Identify which compliance assessments have answered requirements (skip untouched assessments).
        2. Prefetch external entity context (EntityAssessment) mapping compliance assessments to third parties,
           their folder IDs, and resolved user actor IDs.
        3. For each answered requirement assessment:
           - If tied to an internal perimeter: scope_name is perimeter name, owner is perimeter owner.
           - If tied to an external entity: scope_name is entity name, owner is representative actor ID.
           - Name format: "<Reference Control Name> on <Scope Name>"
        4. If control already exists:
           - Update its folder if changed.
           - If non-compliant (score < 100), synchronize priority with the calculated risk level.
        5. If control does not exist:
           - Set status = 'active' if compliant by score >= 100 (owner = []), else 'to_do' with assigned owner and priority.
           - POST to /api/applied-controls/.
        """
        from ..core.framework import FrameworkFile

        requirement_assessment.reload()
        created = 0

        # Prefetch once to avoid repetitive API calls inside the loop
        risk_assessments = utils.get_all_results("/api/risk-assessments/", force_reload=True)
        risk_scenarios = utils.get_all_results("/api/risk-scenarios/", force_reload=True)
        framework_file = FrameworkFile(utils.get_default_framework_yaml_path())

        # Determine which compliance assessments have at least one answered requirement assessment
        answered_ca_ids = set()
        for _ra in requirement_assessment.get_requirement_assessments().values():
            if _ra.has_selected_answer():
                answered_ca_ids.add(_ra.get_compliance_assessment_id())

        external_context_by_compliance_id = {}
        for entity_assessment in utils.get_all_results('/api/entity-assessments/', force_reload=True):
            from ..audits.entity_assessment import EntityAssessment

            compliance_assessment = entity_assessment.get('compliance_assessment', {})
            compliance_assessment_id = (
                compliance_assessment.get('id')
                if isinstance(compliance_assessment, dict)
                else compliance_assessment
            )
            if not compliance_assessment_id:
                continue

            entity = entity_assessment.get('entity', {})
            entity_name = entity.get('name') or entity.get('str') if isinstance(entity, dict) else ''
            folder = entity_assessment.get('folder', {})
            folder_id = folder.get('id') if isinstance(folder, dict) else folder
            assessment = EntityAssessment(entity_assessment)
            external_context_by_compliance_id[compliance_assessment_id] = {
                'entity_name': entity_name,
                'folder_id': folder_id,
                'owner_ids': assessment.resolve_actor_ids(assessment.get_representative_ids()),
            }

        for ra in requirement_assessment.get_requirement_assessments().values():
            # Skip entire compliance assessments that have no answered requirement assessments
            if ra.get_compliance_assessment_id() not in answered_ca_ids:
                utils.log(f"Skipping applied-control creation for compliance assessment {ra.get_compliance_assessment_id()} because it has no answered requirements", level=20)
                continue
            # Skip non-assessed or empty results
            if ra.is_unassessed_result() or not ra.has_selected_answer():
                continue

            perimeter_id = ra.get_perimeter_id()
            if not perimeter_id:
                external_context = external_context_by_compliance_id.get(ra.get_compliance_assessment_id())
                if not external_context:
                    utils.log(
                        f"Skipping applied-control creation for requirement assessment {ra.get_id()}: no perimeter or entity assessment",
                        level=logging.INFO,
                    )
                    continue

            for control_id in ra.get_associated_reference_control_ids():
                control_name = reference_control_dict.get_name_from_id(control_id)
                if perimeter_id:
                    scope_name = perimeter_dict.get_name_from_id(perimeter_id)
                    folder_id = perimeter_dict.get_folder_uuid_from_perimeter_id(perimeter_id)
                    owner_ids = [perimeter_dict.get_owner_id_from_perimeter_id(perimeter_id)]
                else:
                    scope_name = external_context['entity_name']
                    folder_id = external_context['folder_id']
                    owner_ids = external_context['owner_ids']
                name = f"{control_name} on {scope_name}"

                # Resolve assets for this control
                control_assets = compliance_assessment_dict.get_asset_id_list_from_compliance_assessment_id(ra.get_compliance_assessment_id())
                if not control_assets and perimeter_id:
                    from ..organization.asset import AssetDict
                    _ad = AssetDict()
                    found_asset_id = _ad.get_asset_id_from_perimeter_id(perimeter_id, perimeter_dict)
                    if found_asset_id:
                        control_assets = [found_asset_id]

                # Skip if control already exists
                if self.check_applied_control_from_name(name):
                    self.update_folder_for_control(name, folder_id)
                    if control_assets:
                        self.ensure_assets_for_control(name, control_assets)
                    self.ensure_requirement_assessment_for_control(
                        name,
                        ra.get_id(),
                        compliance_assessment_id=ra.get_compliance_assessment_id(),
                    )
                    if not ra.is_score_compliant():
                        for control in self.controls.values():
                            if control.get_name() == name and control.get_status() == "active":
                                patch_data = {"status": "to_do", "owner": owner_ids}
                                patch_res = utils.get_return(
                                    f"/api/applied-controls/{control.get_id()}/",
                                    method="PATCH",
                                    payload=patch_data,
                                )
                                if isinstance(patch_res, dict) and not patch_res.get("error"):
                                    control.json_object = patch_res
                                break
                        self.update_priority_for_requirement_assessment(
                            name,
                            ra.get_compliance_assessment_id(),
                            ra.get_urn(),
                            compliance_assessment_dict=compliance_assessment_dict,
                            risk_assessments=risk_assessments,
                            risk_scenarios=risk_scenarios,
                            framework_file=framework_file,
                        )
                    continue

                # Determine owner and status based on assessment score (score >= 100 -> active, else to_do)
                is_compliant = ra.is_score_compliant()
                priority = None
                if not is_compliant:
                    try:
                        priority = self.get_priority_for_compliance_assessment_id(
                            ra.get_compliance_assessment_id(),
                            ra.get_urn(),
                            compliance_assessment_dict=compliance_assessment_dict,
                            risk_assessments=risk_assessments,
                            risk_scenarios=risk_scenarios,
                            framework_file=framework_file,
                        )
                    except (LookupError, ValueError) as e:
                        utils.log(
                            f"Could not determine priority for compliance {ra.get_compliance_assessment_id()!r} / {ra.get_urn()!r}: {e}",
                            level=logging.DEBUG,
                        )
                payload = {
                    "name": name,
                    "reference_control": control_id,
                    "owner": owner_ids if not is_compliant else [],
                    "folder": folder_id,
                    "assets": control_assets,
                    "compliance_assessments": [ra.get_compliance_assessment_id()],
                    "requirement_assessments": [ra.get_id()],
                    "status": "active" if is_compliant else "to_do",
                    **({"priority": priority} if priority is not None else {})
                }
                utils.log(f"Payload for creating applied control: {payload}")
                res = utils.get_return("/api/applied-controls/", method="POST", payload=payload)
                if isinstance(res, dict) and not res.get("error") and res.get("id"):
                    new_ctrl = AppliedControl(res)
                    self.controls[new_ctrl.get_id()] = new_ctrl
                    created += 1
                elif isinstance(res, dict) and res.get("error"):
                    err_msg = str(res.get("details", "")) + " " + str(res.get("error", ""))
                    if "already used in this scope" in err_msg or "already exists" in err_msg:
                        found_ctrls = utils.get_all_results("/api/applied-controls/", force_reload=True)
                        for c in found_ctrls:
                            if c.get("name") == name:
                                new_ctrl = AppliedControl(c)
                                self.controls[new_ctrl.get_id()] = new_ctrl
                                self.update_folder_for_control(name, folder_id)
                                if control_assets:
                                    self.ensure_assets_for_control(name, control_assets)
                                self.ensure_requirement_assessment_for_control(
                                    name,
                                    ra.get_id(),
                                    compliance_assessment_id=ra.get_compliance_assessment_id(),
                                )
                                if not is_compliant:
                                    self.update_priority_for_requirement_assessment(
                                        name,
                                        ra.get_compliance_assessment_id(),
                                        ra.get_urn(),
                                        compliance_assessment_dict=compliance_assessment_dict,
                                        risk_assessments=risk_assessments,
                                        risk_scenarios=risk_scenarios,
                                        framework_file=framework_file,
                                    )
                                break

        # Log completion status
        if created > 0:
            utils.log(f"Created {created} applied control(s).")
            self.reload()
        else:
            utils.log("No new applied controls created.")

    def create_tasks_for_applied_controls(
        self,
        reference_control_dict,
        task_template_dict=None,
        perimeter_dict=None,
        user_id=None,
    ):
        """Create recurring task templates for recurrent applied controls."""
        created = []
        if not reference_control_dict:
            return created

        existing_names = set()
        if task_template_dict:
            try:
                task_template_dict.reload()
                for tt in task_template_dict.get_task_templates():
                    existing_names.add(tt.get_name())
            except Exception as e:
                utils.log(f"Could not load existing task templates: {e}", level=logging.DEBUG)

        for ctrl in self.controls.values():
            if (hasattr(ctrl, "is_declined") and ctrl.is_declined()) or (
                hasattr(ctrl, "is_not_applicable") and ctrl.is_not_applicable()
            ):
                continue
            ref_id = ctrl.get_reference_control_id()
            ctrl_name = ctrl.get_name()
            ctrl_prefix = ctrl_name.split(" on ", 1)[0] if " on " in ctrl_name else ctrl_name

            ref_ctrl = reference_control_dict.get_control_from_id(ref_id) if ref_id else None
            if not ref_ctrl and ctrl_prefix:
                ref_ctrl = reference_control_dict.get_control_from_id(ctrl_prefix)
            if not ref_ctrl:
                continue
            ref_json = ref_ctrl.get_json() if hasattr(ref_ctrl, "get_json") else ref_ctrl
            if not isinstance(ref_json, dict) or not ref_json.get("is_recurrent"):
                continue

            task_cfg = ref_json.get("task")
            if not isinstance(task_cfg, dict) or not task_cfg.get("name"):
                continue

            ctrl_name = ctrl.get_name()
            scope_suffix = ctrl_name.split(" on ", 1)[-1] if " on " in ctrl_name else ""
            template_name = f"{task_cfg['name']} on {scope_suffix}" if scope_suffix else task_cfg["name"]

            if template_name in existing_names:
                continue

            folder_id = ctrl.json_object.get("folder")
            if isinstance(folder_id, dict):
                folder_id = folder_id.get("id")
            if not folder_id and perimeter_dict and scope_suffix:
                folder_id = perimeter_dict.get_folder_uuid_from_perimeter_id(scope_suffix)

            payload = {
                "name": template_name,
                "description": task_cfg.get("description", ""),
                "is_recurrent": True,
                "folder": folder_id,
                "applied_controls": [ctrl.get_id()],
                "assigned_to": [user_id] if user_id else [],
            }
            res = utils.get_return("/api/task-templates/", method="POST", payload=payload)
            if isinstance(res, dict) and not res.get("error") and res.get("id"):
                created.append(res)
                existing_names.add(template_name)

        if created and task_template_dict:
            try:
                task_template_dict.reload()
            except Exception:
                pass
        return created

    def update_commitment(
        self,
        control_id,
        commitment_state=None,
        eta=None,
        commitment_notes=None,
        commitment_date=None,
        owner_ids=None,
        sync_status=True,
        status=None,
        observation=None,
        filtering_labels=None,
    ):
        """Update commitment and/or status fields on an applied control.

        Supports all 3 SbD governance models:
        - ``two_user``: updates native ``commitment_state`` and syncs ``status`` when ``sync_status=True``.
        - ``solo_hybrid``: updates ``commitment_state`` for commits/reopens, and updates ``status`` /
          ``observation`` directly for completion (``active``) or declines (``deprecated``) without
          tripping Four-Eyes SoD closure blocks.
        - ``solo_status``: updates ``status``, ``eta``, and ``observation`` directly without touching
          ``commitment_state``.
        """
        norm_state = None
        if commitment_state is not None:
            norm_state = str(commitment_state or '').strip().lower()
            if norm_state not in COMMITMENT_STATES:
                raise ValueError(
                    f"Invalid commitment_state {commitment_state!r}. Expected one of: {', '.join(COMMITMENT_STATES)}"
                )

        norm_status = None
        if status is not None:
            norm_status = str(status or '').strip().lower()
            valid_statuses = ("--", "to_do", "in_progress", "active", "deprecated", "on_hold")
            if norm_status not in valid_statuses:
                raise ValueError(
                    f"Invalid status {status!r}. Expected one of: {', '.join(valid_statuses)}"
                )

        ctrl = self.controls.get(control_id)
        cur_json = ctrl.get_json() if ctrl else {}
        cur_status = str(cur_json.get("status") or "").strip().lower()

        payload = {}
        if norm_state is not None:
            payload["commitment_state"] = norm_state
        if norm_status is not None:
            payload["status"] = norm_status
        if eta is not None:
            payload["eta"] = eta or None
        if commitment_notes is not None:
            payload["commitment_notes"] = commitment_notes
        if observation is not None:
            payload["observation"] = observation
        if commitment_date is not None:
            payload["commitment_date"] = commitment_date or None
        if owner_ids is not None:
            payload["owner"] = list(owner_ids)
        if filtering_labels is not None:
            payload["filtering_labels"] = list(filtering_labels)

        if not payload:
            return cur_json

        if sync_status and norm_state is not None and norm_status is None:
            if norm_state == "declined":
                payload["status"] = "deprecated"
                cur_obs = str(cur_json.get("observation") or "").strip()
                if commitment_notes and not cur_obs and observation is None:
                    payload["observation"] = str(commitment_notes).strip()
            elif norm_state == "fulfilled":
                payload["status"] = "active"
            elif norm_state in ("--", "in_negotiation", "committed") and cur_status in ("deprecated", "--", ""):
                payload["status"] = "to_do"

        response = utils.get_return(
            f"/api/applied-controls/{control_id}/",
            method="PATCH",
            payload=payload,
        )
        if isinstance(response, dict) and not response.get("error"):
            if ctrl is not None:
                ctrl.json_object = response
            elif response.get("id"):
                self.controls[response["id"]] = AppliedControl(response)
        return response

    def delete_applied_control(self, control_id):
        """Delete an applied control by UUID."""
        utils.log(f"Deleting applied control ID: {control_id}", level=logging.INFO)
        response = utils.get_return(f"/api/applied-controls/{control_id}/", method="DELETE")
        if response is True or (isinstance(response, dict) and not response.get("error")):
            self.controls.pop(control_id, None)
            utils.log(f"Successfully deleted applied control ID: {control_id}", level=logging.INFO)
            return True
        utils.log(f"Failed to delete applied control ID {control_id}: {response}", level=logging.ERROR)
        return False
