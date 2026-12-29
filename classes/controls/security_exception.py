"""Security Exception models and collection helpers for CISO Assistant.

Wraps the ``/api/security-exceptions/`` endpoint so Security by Design (SbD)
Go-Live gates and phased-rollout workflows (such as an ESB migration where
authentication is supported on Day 1 while legacy consumers migrate over time)
can honor approved, time-bound Security Exceptions without disabling ETA or
overdue control tracking.
"""

from datetime import date, datetime, timezone
import logging
from typing import Any

from .. import utils


SECURITY_EXCEPTION_STATUSES = (
    "draft",
    "in_review",
    "approved",
    "rejected",
    "resolved",
    "expired",
    "deprecated",
)
ACTIVE_EXCEPTION_WAIVER_STATUSES = {"approved"}
PENDING_EXCEPTION_STATUSES = {"draft", "in_review"}
NON_CLOSED_EXCEPTION_STATUSES = {"draft", "in_review", "approved"}
CLOSED_EXCEPTION_STATUSES = {"rejected", "resolved", "expired", "deprecated"}

# Tiered Risk Acceptance threshold for Security-Exception-waived interim Risk Scenarios (1..4 scale):
# - Level 1 (Low) & Level 2 (Medium): within CISO delegated risk appetite when covered by an
#   approved, time-bound, justified, non-expired Security Exception (no declined controls).
# - Level 3 (High) & Level 4 (Critical): exceed CISO delegated appetite and require a formal
#   time-bound Risk Acceptance signed by a business/executive risk owner.
HIGH_RISK_ACCEPTANCE_THRESHOLD = 3

_RISK_LEVEL_LABEL_MAP = {
    "low": 1,
    "very low": 1,
    "negligible": 1,
    "minor": 1,
    "medium": 2,
    "moderate": 2,
    "high": 3,
    "major": 3,
    "critical": 4,
    "very high": 4,
    "extreme": 4,
    "severe": 4,
}


def parse_risk_level(raw_level: Any) -> int | None:
    """Normalize a CISO Assistant RiskScenario ``current_level`` into a 1..4 integer (or None).

    Handles:
    - Dicts from CISO Assistant API (e.g. ``{"id": 2, "name": "High"}`` or ``{"value": 3}``),
      preferring semantic ``name``/``label``/``str`` labels over 0-based matrix indices.
    - Semantic string labels (``"Low"``, ``"Medium"``, ``"High"``, ``"Critical"``).
    - Integers or numeric strings on the 1..4 scale (1=Low, 2=Medium, 3=High, 4=Critical).
    """
    if raw_level is None or isinstance(raw_level, bool):
        return None
    if isinstance(raw_level, dict):
        for key in ("name", "label", "str", "abbreviation"):
            label = str(raw_level.get(key) or "").strip().lower()
            if label in _RISK_LEVEL_LABEL_MAP:
                return _RISK_LEVEL_LABEL_MAP[label]
        raw_val = raw_level.get("value")
        if raw_val is None:
            raw_val = raw_level.get("id")
        return parse_risk_level(raw_val)
    if isinstance(raw_level, str):
        cleaned = raw_level.strip().lower()
        if not cleaned:
            return None
        if cleaned in _RISK_LEVEL_LABEL_MAP:
            return _RISK_LEVEL_LABEL_MAP[cleaned]
        try:
            num = int(cleaned)
        except ValueError:
            return None
        return num if num >= 1 else None
    if isinstance(raw_level, (int, float)):
        num = int(raw_level)
        return num if num >= 1 else None
    return None


def is_high_or_critical_risk_level(
    raw_level: Any,
    threshold: int = HIGH_RISK_ACCEPTANCE_THRESHOLD,
) -> bool:
    """Return True if ``raw_level`` is >= ``threshold`` (default 3 = High) or unknown (fail-safe)."""
    parsed = parse_risk_level(raw_level)
    if parsed is None:
        return True
    return parsed >= threshold


def _extract_id_list(raw: Any) -> list[str]:
    """Normalize a list of UUID strings or {'id': ...} dicts into unique UUID strings."""
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    for item in raw:
        val = item.get("id") if isinstance(item, dict) else item
        s = str(val or "").strip()
        if s and s not in out:
            out.append(s)
    return out


def _parse_iso_date(raw: Any) -> date | None:
    """Parse an ISO date or datetime string into a UTC ``datetime.date``, or None."""
    if not raw:
        return None
    if isinstance(raw, date) and not isinstance(raw, datetime):
        return raw
    if isinstance(raw, datetime):
        if raw.tzinfo is not None:
            return raw.astimezone(timezone.utc).date()
        return raw.date()
    raw_str = str(raw).strip()
    if "T" in raw_str or " " in raw_str:
        try:
            dt = datetime.fromisoformat(raw_str.replace("Z", "+00:00"))
            if dt.tzinfo is not None:
                return dt.astimezone(timezone.utc).date()
            return dt.date()
        except ValueError:
            pass
    try:
        return date.fromisoformat(raw_str[:10])
    except ValueError:
        return None


def _resolve_ref_date(as_of_date: str | date | None = None) -> date:
    """Resolve reference date for expiration checks (defaults to today UTC)."""
    parsed = _parse_iso_date(as_of_date)
    if parsed is not None:
        return parsed
    return datetime.now(timezone.utc).date()


class SecurityException:
    """Represents a CISO Assistant SecurityException object."""

    def __init__(self, json_exception: dict[str, Any] | str):
        if isinstance(json_exception, dict) and ("id" in json_exception or "name" in json_exception):
            self.json_object = json_exception
        else:
            exc_id = json_exception.get("id") if isinstance(json_exception, dict) else str(json_exception)
            self.json_object = utils.get_return(f"/api/security-exceptions/{exc_id}/") or {}

    def get_json(self) -> dict[str, Any]:
        return self.json_object

    def get_id(self) -> str:
        return str(self.json_object.get("id") or "")

    def get_name(self) -> str:
        return str(self.json_object.get("name") or "")

    def get_ref_id(self) -> str:
        return str(self.json_object.get("ref_id") or "")

    def get_description(self) -> str:
        return str(self.json_object.get("description") or "").strip()

    def get_observation(self) -> str:
        return str(self.json_object.get("observation") or "").strip()

    def get_status(self) -> str:
        raw = self.json_object.get("status")
        if isinstance(raw, dict):
            raw = raw.get("value") or raw.get("id") or raw.get("name")
        return str(raw or "draft").strip().lower()

    def get_severity(self) -> Any:
        return self.json_object.get("severity")

    def get_expiration_date(self) -> str | None:
        parsed = _parse_iso_date(self.json_object.get("expiration_date"))
        return parsed.isoformat() if parsed else None

    def get_expiration_date_obj(self) -> date | None:
        return _parse_iso_date(self.json_object.get("expiration_date"))

    def get_link(self) -> str | None:
        val = str(self.json_object.get("link") or "").strip()
        return val or None

    def get_folder_id(self) -> str:
        folder = self.json_object.get("folder")
        if isinstance(folder, dict):
            return str(folder.get("id") or "")
        return str(folder or "")

    def get_approver(self) -> str | None:
        approver = self.json_object.get("approver")
        if isinstance(approver, dict):
            return approver.get("str") or approver.get("email") or approver.get("name") or approver.get("id")
        val = str(approver or "").strip()
        return val or None

    def get_applied_control_ids(self) -> list[str]:
        return _extract_id_list(self.json_object.get("applied_controls"))

    def get_requirement_assessment_ids(self) -> list[str]:
        return _extract_id_list(self.json_object.get("requirement_assessments"))

    def get_asset_ids(self) -> list[str]:
        return _extract_id_list(self.json_object.get("assets"))

    def get_owner_ids(self) -> list[str]:
        return _extract_id_list(self.json_object.get("owners"))

    def get_justification(self) -> str:
        return self.get_description() or self.get_observation()

    def has_justification(self) -> bool:
        return bool(self.get_justification())

    def is_approved(self) -> bool:
        return self.get_status() in ACTIVE_EXCEPTION_WAIVER_STATUSES

    def is_pending(self) -> bool:
        return self.get_status() in PENDING_EXCEPTION_STATUSES

    def is_closed(self) -> bool:
        return self.get_status() in CLOSED_EXCEPTION_STATUSES

    def is_expired(self, as_of_date: str | date | None = None) -> bool:
        status = self.get_status()
        if status == "expired":
            return True
        if status in {"resolved", "rejected", "deprecated"}:
            return False
        exp = self.get_expiration_date_obj()
        if exp is None:
            return False
        return exp < _resolve_ref_date(as_of_date)

    def is_active_waiver(self, as_of_date: str | date | None = None) -> bool:
        """Return True iff the exception is approved, time-bound, non-expired, and justified."""
        if not self.is_approved():
            return False
        exp = self.get_expiration_date_obj()
        if exp is None:
            return False
        if exp < _resolve_ref_date(as_of_date):
            return False
        return self.has_justification()

    def covers_control(
        self,
        control_id: str,
        requirement_assessment_ids: list[str] | set[str] | None = None,
    ) -> bool:
        """Return True if this SecurityException directly targets the control, or (when no
        specific applied_controls are listed) targets one of its RequirementAssessments."""
        cid = str(control_id or "").strip()
        explicit_controls = self.get_applied_control_ids()
        if explicit_controls:
            return bool(cid and cid in explicit_controls)
        if requirement_assessment_ids:
            exc_ra_ids = set(self.get_requirement_assessment_ids())
            if exc_ra_ids and any(str(rid) in exc_ra_ids for rid in requirement_assessment_ids if rid):
                return True
        return False

    def to_summary(self, as_of_date: str | date | None = None) -> dict[str, Any]:
        return {
            "id": self.get_id(),
            "name": self.get_name(),
            "ref_id": self.get_ref_id() or None,
            "status": self.get_status(),
            "severity": self.get_severity(),
            "expiration_date": self.get_expiration_date(),
            "description": self.get_description(),
            "observation": self.get_observation(),
            "justification": self.get_justification(),
            "approver": self.get_approver(),
            "link": self.get_link(),
            "applied_controls": self.get_applied_control_ids(),
            "requirement_assessments": self.get_requirement_assessment_ids(),
            "assets": self.get_asset_ids(),
            "owners": self.get_owner_ids(),
            "is_approved": self.is_approved(),
            "is_pending": self.is_pending(),
            "is_expired": self.is_expired(as_of_date=as_of_date),
            "is_active_waiver": self.is_active_waiver(as_of_date=as_of_date),
        }


class SecurityExceptionDict:
    """Collection wrapper for CISO Assistant ``/api/security-exceptions/``."""

    def __init__(self, exceptions_list: list[dict[str, Any]] | None = None):
        self.exceptions: dict[str, SecurityException] = {}
        if exceptions_list is not None:
            raw_items = exceptions_list
        else:
            try:
                raw_items = utils.get_all_results("/api/security-exceptions/", force_reload=True) or []
            except Exception as exc:
                utils.log(
                    f"Could not load security exceptions from /api/security-exceptions/: {exc}",
                    level=logging.WARNING,
                )
                raw_items = []
        if isinstance(raw_items, list):
            for item in raw_items:
                if isinstance(item, dict) and item.get("id"):
                    exc_id = str(item.get("id")).strip()
                    # In CISO Assistant v4.4+, SecurityExceptionReadSerializer omits the reverse
                    # M2M fields applied_controls & requirement_assessments, and AppliedControlListSerializer
                    # omits security_exceptions. Resolve them via filtered list endpoints when absent.
                    if exceptions_list is None and exc_id:
                        if "applied_controls" not in item:
                            try:
                                linked_ctrls = (
                                    utils.get_all_results(
                                        f"/api/applied-controls/?security_exceptions={exc_id}",
                                        force_reload=True,
                                    )
                                    or []
                                )
                                item["applied_controls"] = [
                                    str(c["id"]).strip()
                                    for c in linked_ctrls
                                    if isinstance(c, dict) and c.get("id")
                                ]
                            except Exception as exc:
                                utils.log(
                                    f"Could not resolve applied_controls for security exception {exc_id}: {exc}",
                                    level=logging.WARNING,
                                )
                        if "requirement_assessments" not in item:
                            try:
                                linked_ras = (
                                    utils.get_all_results(
                                        f"/api/requirement-assessments/?security_exceptions={exc_id}",
                                        force_reload=True,
                                    )
                                    or []
                                )
                                item["requirement_assessments"] = [
                                    str(r["id"]).strip()
                                    for r in linked_ras
                                    if isinstance(r, dict) and r.get("id")
                                ]
                            except Exception as exc:
                                utils.log(
                                    f"Could not resolve requirement_assessments for security exception {exc_id}: {exc}",
                                    level=logging.WARNING,
                                )
                    exc_obj = SecurityException(item)
                    self.exceptions[exc_obj.get_id()] = exc_obj

    def get_security_exceptions(self) -> dict[str, SecurityException]:
        return self.exceptions

    def hydrate_reverse_links(
        self,
        applied_control_dict: Any = None,
        compliance_assessment_dict: Any = None,
    ) -> None:
        """Backfill ``applied_controls`` and ``requirement_assessments`` from forward M2M payloads.

        In CISO Assistant (e.g. v4.4+), ``SecurityExceptionReadSerializer`` omits the reverse
        M2M fields ``applied_controls`` and ``requirement_assessments`` on ``GET /api/security-exceptions/``,
        while ``AppliedControl`` and ``RequirementAssessment`` list endpoints include
        ``security_exceptions: [{"id": "...", "str": "..."}]``. Hydrating from those already-loaded
        collections restores control/RA linkage with zero extra API calls.
        """
        if not self.exceptions:
            return

        if applied_control_dict is not None and hasattr(applied_control_dict, "get_controls"):
            controls_map = applied_control_dict.get_controls() or {}
            controls_iter = controls_map.values() if isinstance(controls_map, dict) else controls_map
            for ctrl in controls_iter:
                ctrl_json = (
                    ctrl.get_json()
                    if hasattr(ctrl, "get_json")
                    else (getattr(ctrl, "json_object", None) or (ctrl if isinstance(ctrl, dict) else {}))
                )
                if not isinstance(ctrl_json, dict):
                    continue
                ctrl_id = str(
                    (ctrl.get_id() if hasattr(ctrl, "get_id") else ctrl_json.get("id")) or ""
                ).strip()
                if not ctrl_id:
                    continue
                for exc_id in _extract_id_list(ctrl_json.get("security_exceptions")):
                    exc_obj = self.exceptions.get(exc_id)
                    if exc_obj is None:
                        continue
                    existing = exc_obj.get_applied_control_ids()
                    if ctrl_id not in existing:
                        exc_obj.json_object["applied_controls"] = [*existing, ctrl_id]

        ra_container = getattr(compliance_assessment_dict, "requirement_assessments", None)
        if ra_container is not None and hasattr(ra_container, "get_requirement_assessments"):
            ra_map = ra_container.get_requirement_assessments() or {}
            ra_iter = ra_map.values() if isinstance(ra_map, dict) else ra_map
            for ra in ra_iter:
                ra_json = (
                    ra.get_requirement_json()
                    if hasattr(ra, "get_requirement_json")
                    else (getattr(ra, "json_object", None) or (ra if isinstance(ra, dict) else {}))
                )
                if not isinstance(ra_json, dict):
                    continue
                ra_id = str(
                    (ra.get_id() if hasattr(ra, "get_id") else ra_json.get("id")) or ""
                ).strip()
                if not ra_id:
                    continue
                for exc_id in _extract_id_list(ra_json.get("security_exceptions")):
                    exc_obj = self.exceptions.get(exc_id)
                    if exc_obj is None:
                        continue
                    existing = exc_obj.get_requirement_assessment_ids()
                    if ra_id not in existing:
                        exc_obj.json_object["requirement_assessments"] = [*existing, ra_id]

    def get_by_id(self, exception_id: str) -> SecurityException | None:
        return self.exceptions.get(str(exception_id or ""))

    def get_exceptions_for_control(
        self,
        control_id: str,
        requirement_assessment_ids: list[str] | set[str] | None = None,
    ) -> list[SecurityException]:
        """Return all SecurityExceptions linked to a given AppliedControl (or its RequirementAssessments)."""
        return [
            exc
            for exc in self.exceptions.values()
            if exc.covers_control(control_id, requirement_assessment_ids=requirement_assessment_ids)
        ]

    def get_exceptions_for_app(
        self,
        app_control_ids: set[str] | list[str],
        app_ra_ids: set[str] | list[str] | None = None,
        asset_id: str | None = None,
    ) -> list[SecurityException]:
        """Return all SecurityExceptions associated with an application via controls, RAs, or primary asset."""
        ctrl_set = {str(c) for c in (app_control_ids or []) if c}
        ra_set = {str(r) for r in (app_ra_ids or []) if r}
        asset_str = str(asset_id or "").strip()
        matched: list[SecurityException] = []
        for exc in self.exceptions.values():
            if ctrl_set and (set(exc.get_applied_control_ids()) & ctrl_set):
                matched.append(exc)
                continue
            if ra_set and (set(exc.get_requirement_assessment_ids()) & ra_set):
                matched.append(exc)
                continue
            if asset_str and asset_str in exc.get_asset_ids():
                matched.append(exc)
        return matched

    def create_security_exception(
        self,
        name: str,
        folder: str,
        description: str = "",
        status: str = "in_review",
        severity: int = 2,
        expiration_date: str | None = None,
        applied_controls: list[str] | None = None,
        requirement_assessments: list[str] | None = None,
        assets: list[str] | None = None,
        owners: list[str] | None = None,
        observation: str = "",
        ref_id: str | None = None,
        link: str | None = None,
    ) -> dict[str, Any]:
        """Create a SecurityException via ``POST /api/security-exceptions/``."""
        norm_status = str(status or "in_review").strip().lower()
        if norm_status not in SECURITY_EXCEPTION_STATUSES:
            raise ValueError(
                f"Invalid security exception status {status!r}. "
                f"Expected one of: {', '.join(SECURITY_EXCEPTION_STATUSES)}"
            )
        payload: dict[str, Any] = {
            "name": str(name).strip(),
            "folder": folder,
            "description": str(description or "").strip(),
            "status": norm_status,
            "severity": int(severity),
            "applied_controls": list(applied_controls or []),
            "requirement_assessments": list(requirement_assessments or []),
            "assets": list(assets or []),
            "owners": list(owners or []),
        }
        if expiration_date:
            payload["expiration_date"] = str(expiration_date).strip()[:10]
        if observation:
            payload["observation"] = str(observation).strip()
        if ref_id:
            payload["ref_id"] = str(ref_id).strip()
        if link:
            payload["link"] = str(link).strip()

        res = utils.get_return("/api/security-exceptions/", method="POST", payload=payload)
        if isinstance(res, dict) and res.get("id") and not res.get("error"):
            exc_obj = SecurityException(res)
            self.exceptions[exc_obj.get_id()] = exc_obj
        return res

    def update_security_exception(
        self,
        exception_id: str,
        status: str | None = None,
        expiration_date: str | None = None,
        description: str | None = None,
        observation: str | None = None,
        severity: int | None = None,
        applied_controls: list[str] | None = None,
        requirement_assessments: list[str] | None = None,
        assets: list[str] | None = None,
        owners: list[str] | None = None,
        name: str | None = None,
        link: str | None = None,
    ) -> dict[str, Any]:
        """Partially update an existing SecurityException via ``PATCH /api/security-exceptions/{id}/``."""
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = str(name).strip()
        if status is not None:
            norm_status = str(status).strip().lower()
            if norm_status not in SECURITY_EXCEPTION_STATUSES:
                raise ValueError(
                    f"Invalid security exception status {status!r}. "
                    f"Expected one of: {', '.join(SECURITY_EXCEPTION_STATUSES)}"
                )
            payload["status"] = norm_status
        if expiration_date is not None:
            payload["expiration_date"] = str(expiration_date).strip()[:10] if str(expiration_date).strip() else None
        if description is not None:
            payload["description"] = str(description).strip()
        if observation is not None:
            payload["observation"] = str(observation).strip()
        if severity is not None:
            payload["severity"] = int(severity)
        if applied_controls is not None:
            payload["applied_controls"] = list(applied_controls)
        if requirement_assessments is not None:
            payload["requirement_assessments"] = list(requirement_assessments)
        if assets is not None:
            payload["assets"] = list(assets)
        if owners is not None:
            payload["owners"] = list(owners)
        if link is not None:
            payload["link"] = str(link).strip() or None

        res = utils.get_return(f"/api/security-exceptions/{exception_id}/", method="PATCH", payload=payload)
        if isinstance(res, dict) and res.get("id") and not res.get("error"):
            exc_obj = SecurityException(res)
            self.exceptions[exc_obj.get_id()] = exc_obj
        return res

    def delete_security_exception(self, exception_id: str) -> bool:
        """Delete a SecurityException via ``DELETE /api/security-exceptions/{id}/``."""
        exc_id = str(exception_id or "").strip()
        if not exc_id:
            return False
        res = utils.get_return(f"/api/security-exceptions/{exc_id}/", method="DELETE")
        if res is True or (isinstance(res, dict) and not res.get("error")):
            self.exceptions.pop(exc_id, None)
            return True
        return False
