"""Risk Acceptance models and collection helpers for CISO Assistant.

Wraps the ``/api/risk-acceptances/`` endpoint and its native workflow state
transitions (``submit``, ``accept``, ``reject``, ``revoke``, ``draft``) so
formal risk acceptance decisions can be created, reviewed, approved, revoked,
and verified by Security by Design (SbD) Go-Live gates and CLI/Web workflows.
"""

from datetime import date, datetime, timezone
import logging
from typing import Any

from .. import utils


RISK_ACCEPTANCE_STATES = (
    "created",
    "submitted",
    "accepted",
    "rejected",
    "revoked",
)
ACTIVE_RISK_ACCEPTANCE_STATES = {"accepted"}
PENDING_RISK_ACCEPTANCE_STATES = {"created", "submitted"}
CLOSED_RISK_ACCEPTANCE_STATES = {"rejected", "revoked"}

RISK_ACCEPTANCE_ACTIONS = (
    "submit",
    "accept",
    "reject",
    "revoke",
    "draft",
)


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


class RiskAcceptance:
    """Represents a CISO Assistant RiskAcceptance object."""

    def __init__(self, json_acceptance: dict[str, Any] | str):
        if isinstance(json_acceptance, dict) and ("id" in json_acceptance or "name" in json_acceptance):
            self.json_object = json_acceptance
        else:
            acc_id = json_acceptance.get("id") if isinstance(json_acceptance, dict) else str(json_acceptance)
            self.json_object = utils.get_return(f"/api/risk-acceptances/{acc_id}/") or {}

    def get_json(self) -> dict[str, Any]:
        return self.json_object

    def get_id(self) -> str:
        return str(self.json_object.get("id") or "")

    def get_name(self) -> str:
        return str(self.json_object.get("name") or "")

    def get_description(self) -> str:
        return str(self.json_object.get("description") or "").strip()

    def get_justification(self) -> str:
        return str(self.json_object.get("justification") or "").strip()

    def get_state(self) -> str:
        raw = self.json_object.get("state")
        if isinstance(raw, dict):
            raw = raw.get("value") or raw.get("id") or raw.get("name")
        return str(raw or "created").strip().lower()

    def get_expiry_date(self) -> str | None:
        parsed = _parse_iso_date(self.json_object.get("expiry_date"))
        return parsed.isoformat() if parsed else None

    def get_expiry_date_obj(self) -> date | None:
        return _parse_iso_date(self.json_object.get("expiry_date"))

    def get_folder_id(self) -> str:
        folder = self.json_object.get("folder")
        if isinstance(folder, dict):
            return str(folder.get("id") or "")
        return str(folder or "")

    def get_folder_label(self) -> str:
        folder = self.json_object.get("folder")
        if isinstance(folder, dict):
            return str(folder.get("str") or folder.get("name") or folder.get("id") or "")
        return str(folder or "")

    def get_approver_id(self) -> str | None:
        approver = self.json_object.get("approver")
        if isinstance(approver, dict):
            val = str(approver.get("id") or "").strip()
            return val or None
        val = str(approver or "").strip()
        return val or None

    def get_approver_label(self) -> str | None:
        approver = self.json_object.get("approver")
        if isinstance(approver, dict):
            return approver.get("str") or approver.get("email") or approver.get("name") or approver.get("id")
        val = str(approver or "").strip()
        return val or None

    def get_risk_scenario_ids(self) -> list[str]:
        return _extract_id_list(self.json_object.get("risk_scenarios"))

    def get_accepted_at(self) -> str | None:
        val = self.json_object.get("accepted_at")
        return str(val) if val else None

    def get_rejected_at(self) -> str | None:
        val = self.json_object.get("rejected_at")
        return str(val) if val else None

    def get_revoked_at(self) -> str | None:
        val = self.json_object.get("revoked_at")
        return str(val) if val else None

    def is_accepted(self) -> bool:
        return self.get_state() in ACTIVE_RISK_ACCEPTANCE_STATES

    def is_pending(self) -> bool:
        return self.get_state() in PENDING_RISK_ACCEPTANCE_STATES

    def is_closed(self) -> bool:
        return self.get_state() in CLOSED_RISK_ACCEPTANCE_STATES

    def is_expired(self, as_of_date: str | date | None = None) -> bool:
        exp = self.get_expiry_date_obj()
        if exp is None:
            return False
        return exp < _resolve_ref_date(as_of_date)

    def is_active_acceptance(self, as_of_date: str | date | None = None) -> bool:
        """Return True iff state is ``accepted`` and the acceptance has not expired."""
        if not self.is_accepted():
            return False
        return not self.is_expired(as_of_date=as_of_date)

    def covers_scenario(self, scenario_id: str) -> bool:
        """Return True if this RiskAcceptance includes the given RiskScenario UUID."""
        sid = str(scenario_id or "").strip()
        return bool(sid and sid in self.get_risk_scenario_ids())

    def to_summary(self, as_of_date: str | date | None = None) -> dict[str, Any]:
        return {
            "id": self.get_id(),
            "name": self.get_name(),
            "state": self.get_state(),
            "folder": self.get_folder_id(),
            "folder_label": self.get_folder_label(),
            "approver_id": self.get_approver_id(),
            "approver": self.get_approver_label(),
            "expiry_date": self.get_expiry_date(),
            "description": self.get_description(),
            "justification": self.get_justification(),
            "risk_scenarios": self.get_risk_scenario_ids(),
            "accepted_at": self.get_accepted_at(),
            "rejected_at": self.get_rejected_at(),
            "revoked_at": self.get_revoked_at(),
            "is_accepted": self.is_accepted(),
            "is_pending": self.is_pending(),
            "is_expired": self.is_expired(as_of_date=as_of_date),
            "is_active_acceptance": self.is_active_acceptance(as_of_date=as_of_date),
        }


class RiskAcceptanceDict:
    """Collection wrapper for CISO Assistant ``/api/risk-acceptances/``."""

    def __init__(self, acceptances_list: list[dict[str, Any]] | None = None):
        self.risk_acceptances: dict[str, RiskAcceptance] = {}
        if acceptances_list is not None:
            raw_items = acceptances_list
        else:
            try:
                raw_items = utils.get_all_results("/api/risk-acceptances/", force_reload=True) or []
            except Exception as exc:
                utils.log(
                    f"Could not load risk acceptances from /api/risk-acceptances/: {exc}",
                    level=logging.WARNING,
                )
                raw_items = []
        if isinstance(raw_items, list):
            for item in raw_items:
                if isinstance(item, dict) and item.get("id"):
                    acc_obj = RiskAcceptance(item)
                    self.risk_acceptances[acc_obj.get_id()] = acc_obj

    def reload(self) -> None:
        """Reload all risk acceptances from the API."""
        self.risk_acceptances = {}
        raw_items = utils.get_all_results("/api/risk-acceptances/", force_reload=True) or []
        if isinstance(raw_items, list):
            for item in raw_items:
                if isinstance(item, dict) and item.get("id"):
                    acc_obj = RiskAcceptance(item)
                    self.risk_acceptances[acc_obj.get_id()] = acc_obj

    def get_risk_acceptances(self) -> dict[str, RiskAcceptance]:
        return self.risk_acceptances

    def get_by_id(self, acceptance_id: str) -> RiskAcceptance | None:
        return self.risk_acceptances.get(str(acceptance_id or ""))

    def get_acceptances_for_scenario(self, scenario_id: str) -> list[RiskAcceptance]:
        """Return all RiskAcceptances linked to a given RiskScenario UUID."""
        return [
            acc
            for acc in self.risk_acceptances.values()
            if acc.covers_scenario(scenario_id)
        ]

    def get_acceptances_for_scenarios(self, scenario_ids: set[str] | list[str]) -> list[RiskAcceptance]:
        """Return all RiskAcceptances linked to at least one RiskScenario in ``scenario_ids``."""
        sid_set = {str(s).strip() for s in (scenario_ids or []) if s}
        if not sid_set:
            return []
        return [
            acc
            for acc in self.risk_acceptances.values()
            if set(acc.get_risk_scenario_ids()) & sid_set
        ]

    def get_to_review(self) -> list[dict[str, Any]]:
        """Return risk acceptances pending review for the current user via ``/api/risk-acceptances/to_review/``."""
        res = utils.get_return("/api/risk-acceptances/to_review/")
        if isinstance(res, dict) and isinstance(res.get("results"), list):
            return res["results"]
        if isinstance(res, list):
            return res
        return []

    def get_waiting(self) -> int:
        """Return count of waiting risk acceptances via ``/api/risk-acceptances/waiting/``."""
        res = utils.get_return("/api/risk-acceptances/waiting/")
        if isinstance(res, dict):
            return int(res.get("count") or 0)
        return 0

    def create_risk_acceptance(
        self,
        name: str,
        folder: str,
        risk_scenarios: list[str],
        approver: str | None = None,
        expiry_date: str | None = None,
        description: str = "",
        justification: str = "",
        submit: bool = False,
    ) -> dict[str, Any]:
        """Create a RiskAcceptance via ``POST /api/risk-acceptances/``."""
        clean_name = str(name or "").strip()
        if not clean_name:
            raise ValueError("Risk Acceptance 'name' is required.")
        clean_scenarios = [str(s).strip() for s in (risk_scenarios or []) if str(s or "").strip()]
        if not clean_scenarios:
            raise ValueError("At least one Risk Scenario UUID is required to create a Risk Acceptance.")

        clean_justification = str(justification or "").strip()
        if len(clean_justification) > 500:
            raise ValueError("Risk Acceptance 'justification' cannot exceed 500 characters.")

        payload: dict[str, Any] = {
            "name": clean_name[:200],
            "folder": folder,
            "risk_scenarios": list(dict.fromkeys(clean_scenarios)),
            "submit": bool(submit),
        }
        if approver:
            payload["approver"] = str(approver).strip()
        if expiry_date:
            payload["expiry_date"] = str(expiry_date).strip()[:10]
        if description:
            payload["description"] = str(description).strip()
        if clean_justification:
            payload["justification"] = clean_justification

        res = utils.get_return("/api/risk-acceptances/", method="POST", payload=payload)
        if isinstance(res, dict) and res.get("id") and not res.get("error"):
            # Refresh full Read payload (including state, approver label, timestamps) when available
            fetched = utils.get_return(f"/api/risk-acceptances/{res['id']}/")
            final_obj = fetched if isinstance(fetched, dict) and fetched.get("id") and not fetched.get("error") else res
            acc_obj = RiskAcceptance(final_obj)
            self.risk_acceptances[acc_obj.get_id()] = acc_obj
            return final_obj
        return res

    def update_risk_acceptance(
        self,
        acceptance_id: str,
        name: str | None = None,
        risk_scenarios: list[str] | None = None,
        approver: str | None = None,
        expiry_date: str | None = None,
        description: str | None = None,
        justification: str | None = None,
        submit: bool | None = None,
    ) -> dict[str, Any]:
        """Partially update an existing RiskAcceptance via ``PATCH /api/risk-acceptances/{id}/``."""
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = str(name).strip()[:200]
        if risk_scenarios is not None:
            clean_scenarios = [str(s).strip() for s in risk_scenarios if str(s or "").strip()]
            payload["risk_scenarios"] = list(dict.fromkeys(clean_scenarios))
        if approver is not None:
            payload["approver"] = str(approver).strip() or None
        if expiry_date is not None:
            payload["expiry_date"] = str(expiry_date).strip()[:10] or None
        if description is not None:
            payload["description"] = str(description).strip()
        if justification is not None:
            clean_j = str(justification).strip()
            if len(clean_j) > 500:
                raise ValueError("Risk Acceptance 'justification' cannot exceed 500 characters.")
            payload["justification"] = clean_j
        if submit is not None:
            payload["submit"] = bool(submit)

        if not payload:
            existing = self.risk_acceptances.get(acceptance_id)
            return existing.get_json() if existing else {}

        res = utils.get_return(
            f"/api/risk-acceptances/{acceptance_id}/",
            method="PATCH",
            payload=payload,
        )
        if isinstance(res, dict) and not res.get("error"):
            fetched = utils.get_return(f"/api/risk-acceptances/{acceptance_id}/")
            final_obj = fetched if isinstance(fetched, dict) and fetched.get("id") and not fetched.get("error") else res
            if final_obj.get("id"):
                acc_obj = RiskAcceptance(final_obj)
                self.risk_acceptances[acc_obj.get_id()] = acc_obj
            return final_obj
        return res

    def transition_risk_acceptance(self, acceptance_id: str, action: str) -> dict[str, Any]:
        """Execute a workflow transition (``submit``, ``accept``, ``reject``, ``revoke``, ``draft``)."""
        norm_action = str(action or "").strip().lower()
        if norm_action not in RISK_ACCEPTANCE_ACTIONS:
            raise ValueError(
                f"Invalid risk acceptance action {action!r}. "
                f"Expected one of: {', '.join(RISK_ACCEPTANCE_ACTIONS)}"
            )
        res = utils.get_return(
            f"/api/risk-acceptances/{acceptance_id}/{norm_action}/",
            method="POST",
            payload={},
        )
        if res is None:
            return {"error": 500, "details": f"No response from /api/risk-acceptances/{acceptance_id}/{norm_action}/"}
        if isinstance(res, dict) and res.get("error"):
            return res

        # Action endpoints typically return 200 with no body; fetch the updated RiskAcceptance.
        fetched = utils.get_return(f"/api/risk-acceptances/{acceptance_id}/")
        if isinstance(fetched, dict) and fetched.get("id") and not fetched.get("error"):
            acc_obj = RiskAcceptance(fetched)
            self.risk_acceptances[acc_obj.get_id()] = acc_obj
            return fetched
        if isinstance(res, dict) and res.get("id"):
            acc_obj = RiskAcceptance(res)
            self.risk_acceptances[acc_obj.get_id()] = acc_obj
            return res
        existing = self.risk_acceptances.get(acceptance_id)
        return existing.get_json() if existing else {"id": acceptance_id, "action": norm_action}

    def submit_risk_acceptance(self, acceptance_id: str) -> dict[str, Any]:
        return self.transition_risk_acceptance(acceptance_id, "submit")

    def accept_risk_acceptance(self, acceptance_id: str) -> dict[str, Any]:
        return self.transition_risk_acceptance(acceptance_id, "accept")

    def reject_risk_acceptance(self, acceptance_id: str) -> dict[str, Any]:
        return self.transition_risk_acceptance(acceptance_id, "reject")

    def revoke_risk_acceptance(self, acceptance_id: str) -> dict[str, Any]:
        return self.transition_risk_acceptance(acceptance_id, "revoke")

    def draft_risk_acceptance(self, acceptance_id: str) -> dict[str, Any]:
        return self.transition_risk_acceptance(acceptance_id, "draft")

    def delete_risk_acceptance(self, acceptance_id: str) -> bool:
        """Delete a RiskAcceptance via ``DELETE /api/risk-acceptances/{id}/``."""
        res = utils.get_return(f"/api/risk-acceptances/{acceptance_id}/", method="DELETE")
        if res is True or (isinstance(res, dict) and not res.get("error")):
            self.risk_acceptances.pop(acceptance_id, None)
            return True
        return False
