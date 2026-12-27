"""Requirement assignment models and collection helpers."""

import logging

from .. import utils


def start_requirement_assignment(assignment_id: str) -> bool:
    """Transition a newly created requirement assignment to ``in_progress``."""
    if not assignment_id:
        return False

    response = utils.get_return(
        f'/api/requirement-assignments/{assignment_id}/set_status/',
        method='POST',
        payload={'status': 'in_progress'},
    )
    if not isinstance(response, dict) or response.get('status') != 'in_progress':
        utils.log(
            f"Failed to start requirement assignment {assignment_id}: {response}",
            level=logging.ERROR,
        )
        return False

    assignment = utils.get_return(f'/api/requirement-assignments/{assignment_id}/')
    if isinstance(assignment, dict) and assignment.get('status') == 'in_progress':
        return True

    utils.log(
        f"Requirement assignment {assignment_id} did not persist in_progress status: {assignment}",
        level=logging.ERROR,
    )
    return False


def sync_requirement_assignment_scope(assignment_id: str, target_requirement_assessment_ids: list[str]) -> bool:
    """Synchronize a requirement assignment to contain precisely target_requirement_assessment_ids.

    Handles assignments in draft or in_progress status by safely transitioning if needed,
    applying the PATCH with the scoped requirement assessment IDs, and restoring in_progress status.
    """
    if not assignment_id or not target_requirement_assessment_ids:
        return False

    assignment = utils.get_return(f"/api/requirement-assignments/{assignment_id}/")
    if not isinstance(assignment, dict) or not assignment.get("id"):
        return False

    current_ids = set()
    for ra in (assignment.get("requirement_assessments") or []):
        if isinstance(ra, dict):
            ra_id = ra.get("id")
            if ra_id:
                current_ids.add(str(ra_id))
        elif ra:
            current_ids.add(str(ra))
    target_ids = {str(r) for r in target_requirement_assessment_ids if r}

    if current_ids == target_ids:
        return True

    status_val = assignment.get("status", "draft")
    was_in_progress = (status_val == "in_progress")
    was_submitted = (status_val == "submitted")

    if was_in_progress:
        # Valid CISO Assistant workflow transitions: in_progress -> submitted -> draft
        sub_res = utils.get_return(
            f"/api/requirement-assignments/{assignment_id}/set_status/",
            method="POST",
            payload={"status": "submitted"},
        )
        if not isinstance(sub_res, dict) or sub_res.get("error"):
            return False
        draft_res = utils.get_return(
            f"/api/requirement-assignments/{assignment_id}/set_status/",
            method="POST",
            payload={"status": "draft"},
        )
        if not isinstance(draft_res, dict) or draft_res.get("error"):
            return False
    elif was_submitted:
        draft_res = utils.get_return(
            f"/api/requirement-assignments/{assignment_id}/set_status/",
            method="POST",
            payload={"status": "draft"},
        )
        if not isinstance(draft_res, dict) or draft_res.get("error"):
            return False

    payload = {"requirement_assessments": sorted(list(target_ids))}
    patch_res = utils.get_return(
        f"/api/requirement-assignments/{assignment_id}/",
        method="PATCH",
        payload=payload,
    )
    patch_ok = isinstance(patch_res, dict) and not patch_res.get("error")
    if not patch_ok:
        return False

    if was_in_progress:
        return bool(start_requirement_assignment(assignment_id))

    return True


class RequirementAssignment:
    """Represent a task assigning requirement assessments to an actor."""

    def __init__(self, json_ra):
        """Initialize from the API payload."""
        self.json_object = json_ra

    def get_name(self):
        """Return the assignment name."""
        return self.json_object.get('name', '')

    def get_id(self):
        """Return the assignment UUID."""
        return self.json_object.get('id', '')

    def get_compliance_assessment_id(self):
        """Return the parent compliance assessment ID."""
        compliance_assessment = self.json_object.get('compliance_assessment', {})
        if isinstance(compliance_assessment, dict):
            return compliance_assessment.get('id', '') or ''
        if compliance_assessment in (None, '', {}):
            return ''
        return str(compliance_assessment)

    def get_requirement_assessment_id_list(self):
        """Return the list of requirement assessment IDs included in this assignment."""
        requirement_assessments = self.json_object.get('requirement_assessments') or []
        if not isinstance(requirement_assessments, list):
            return []
        ids = []
        for ra in requirement_assessments:
            if isinstance(ra, dict):
                ra_id = ra.get('id')
                if ra_id:
                    ids.append(str(ra_id))
            elif ra:
                ids.append(str(ra))
        return ids

    def print_id(self):
        """Log the assignment ID."""
        utils.log(f"Requirement assignment ID: {self.get_id()}")

    def print_name(self):
        """Log the assignment name."""
        utils.log(f"Requirement assignment name: {self.get_name()}")

    def print_json(self):
        """Log the raw JSON data."""
        utils.log(self.json_object)


class RequirementAssignmentDict:
    """Manage a collection of requirement assignments."""

    def __init__(self):
        self.reload()

    def reload(self):
        """Refresh the internal assignment list from the API."""
        self.requirement_assignments = [
            RequirementAssignment(ra) for ra in utils.get_all_results("/api/requirement-assignments/", force_reload=True)
        ]

    def get_requirement_assignments(self):
        """Return the assignment objects."""
        return self.requirement_assignments

    def print_requirement_assignments(self):
        """Log details for all assignments."""
        for ra in self.requirement_assignments:
            ra.print_id()
            ra.print_name()
            print(ra.get_requirement_assessment_id_list())

    def print_requirement_assignment_id_list(self):
        """Log the list of requirement IDs for every assignment."""
        for ra in self.requirement_assignments:
            utils.log("Requirement assignment ID list:")
            utils.log(ra.get_requirement_assessment_id_list())

    def print_requirement_assignment_json(self):
        """Log the raw JSON for all assignments."""
        for ra in self.requirement_assignments:
            ra.print_json()

    def get_requirement_assignment_id_list(self):
        """Return the IDs of all requirement assessments assigned across all assignments."""
        requirement_assignment_ids = []
        for ra in self.requirement_assignments:
            requirement_assignment_ids.extend(ra.get_requirement_assessment_id_list())
        return requirement_assignment_ids

    def get_requirement_assignment_id_list_from_compliance_assessment_id(self, compliance_assessment_id):
        """Return the assignment IDs for a specific compliance assessment."""
        self.reload()
        requirement_assignment_ids = []
        for ra in self.requirement_assignments:
            if ra.get_compliance_assessment_id() == compliance_assessment_id:
                requirement_assignment_ids.append(ra.get_id())
        return requirement_assignment_ids
