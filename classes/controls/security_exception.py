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
                    exc_obj = SecurityException(item)
                    self.exceptions[exc_obj.get_id()] = exc_obj

    def get_security_exceptions(self) -> dict[str, SecurityException]:
        return self.exceptions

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
