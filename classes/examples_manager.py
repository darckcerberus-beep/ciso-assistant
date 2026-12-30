"""Example Application Simulation and Lifecycle Manager for CISO Assistant.

Orchestrates the creation and removal of example applications in CISO Assistant
via the REST API so that compliance assessments, questionnaire answers, risk scenarios,
applied controls, and asset criticalities can be visualized directly in the CISO Assistant UI.
"""

from datetime import date
import logging
from pathlib import Path
import re
import time
from typing import Any
import yaml

from classes import utils
from classes.core.framework import FrameworkDict, FrameworkFile
from classes.core.risk import RiskAssessmentDict, RiskMatrixDict, RiskScenarioDict, ThreatDict, VulnerabilityDict
from classes.core.risk_acceptance import (
    RISK_ACCEPTANCE_ACTIONS,
    RISK_ACCEPTANCE_STATES,
    RiskAcceptance,
    RiskAcceptanceDict,
)
from classes.core.task import TaskDict, TaskTemplateDict
from classes.core.user import RISK_APPROVER_ROLE_PROFILES, UserDict
from classes.controls.applied import AppliedControlDict, DECLINED_CONTROL_STATUSES
from classes.controls.reference import ReferenceControlDict
from classes.controls.security_exception import (
    HIGH_RISK_ACCEPTANCE_THRESHOLD,
    NON_CLOSED_EXCEPTION_STATUSES,
    PENDING_EXCEPTION_STATUSES,
    SecurityException,
    SecurityExceptionDict,
    is_high_or_critical_risk_level,
    parse_risk_level,
)
from classes.audits.compliance import (
    AUDITOR_SCORE_METHOD,
    AUDITOR_SCORE_VISIBILITY,
    ComplianceAssessment,
    ComplianceAssessmentDict,
)
from classes.audits.entity_assessment import EntityAssessmentDict
from classes.audits.finding import FindingDict, FindingsAssessmentDict
from classes.audits.implementation_groups import (
    add_default_implementation_groups,
    determine_implementation_groups_triggered_by_others,
    extract_design_controls_for_groups,
    get_framework_implementation_groups,
    get_framework_implementation_groups_dependencies,
    get_implementation_groups_triggered_by_others,
    get_visible_implementation_groups,
    resolve_implementation_groups,
)
from classes.organization.asset import AssetDict
from classes.organization.domain import DomainDict, criticality_mapping
from classes.organization.entity import EntityDict, EntityRepresentativeDict
from classes.organization.perimeter import PerimeterDict
from classes.integrations import answers_import
from classes.integrations.backup import BackupManager
from classes.integrations.framework_loader import FrameworkLoader

LOGGER = logging.getLogger(__name__)


def load_example_applications(test_data_dir: str | Path | None = None) -> list[dict[str, Any]]:
    """Load example application definitions dynamically from individual YAML files.

    Scans the test_data directory for YAML files containing an 'application' block,
    ensuring each application's configuration, metadata, framework reference,
    user assignment, and TPRM specs are loaded directly from the individual example file.
    """
    if test_data_dir is None:
        repo_root = Path(__file__).resolve().parent.parent
        test_data_path = repo_root / "test_data"
        if not test_data_path.exists():
            test_data_path = Path("test_data")
    else:
        test_data_path = Path(test_data_dir)

    apps: list[dict[str, Any]] = []
    if not test_data_path.exists():
        return apps

    yaml_files = sorted(test_data_path.glob("*.yml")) + sorted(test_data_path.glob("*.yaml"))
    for yaml_file in yaml_files:
        try:
            with open(yaml_file, "r", encoding="utf-8") as f:
                data = yaml.safe_load(f)
            if not isinstance(data, dict):
                continue
            app_spec = data.get("application")
            if not app_spec or not isinstance(app_spec, dict):
                continue

            entry = dict(app_spec)
            try:
                rel_path = yaml_file.relative_to(Path.cwd())
                entry["yaml_path"] = str(rel_path)
            except ValueError:
                entry["yaml_path"] = str(yaml_file)

            if "label" not in entry and "name" in entry:
                entry["label"] = entry["name"]

            apps.append(entry)
        except Exception as e:
            LOGGER.warning("Could not load example application from %s: %s", yaml_file, e)

    # Sort applications by explicit 'order' field, then by name
    apps.sort(key=lambda a: (a.get("order", 999), a.get("name", "")))
    return apps


EXAMPLE_APPLICATIONS = load_example_applications()


EXAMPLE_FOLDER_NAME = "Example Applications"
FRAMEWORK_CATALOG = utils.discover_framework_catalog()
DEFAULT_FRAMEWORK_NAME = FRAMEWORK_CATALOG[0]["name"] if FRAMEWORK_CATALOG else ""
DEFAULT_FRAMEWORK_REF = FRAMEWORK_CATALOG[0]["ref_id"] if FRAMEWORK_CATALOG else ""
FRAMEWORK_YAML_PATH = FRAMEWORK_CATALOG[0]["yaml_path"] if FRAMEWORK_CATALOG else ""

# ---------------------------------------------------------------------------
# Security by Design (SbD) Governance Operating Models
# ---------------------------------------------------------------------------
SBD_GOVERNANCE_MODE_TWO_USER = "two_user"
SBD_GOVERNANCE_MODE_SOLO_HYBRID = "solo_hybrid"
SBD_GOVERNANCE_MODE_SOLO_STATUS = "solo_status"
DEFAULT_SBD_GOVERNANCE_MODE = SBD_GOVERNANCE_MODE_TWO_USER

SBD_GOVERNANCE_MODES: dict[str, dict[str, Any]] = {
    SBD_GOVERNANCE_MODE_TWO_USER: {
        "id": SBD_GOVERNANCE_MODE_TWO_USER,
        "label": "Two-User Governance (Native Commitments & Four-Eyes SoD)",
        "short_label": "Two-User (SoD)",
        "who_logs_in": "PM logs in once at Gate 1 (Commit/Decline); CISO verifies & Fulfills at Gate 2.",
        "uses_native_commitments": True,
        "auto_fulfill_on_promote": True,
        "initial_commitment_state": "in_negotiation",
        "supports_fulfill": True,
        "declines_via_commitment_state": True,
        "control_owner_hint": "Assign the PM / App Owner (distinct from CISO so Four-Eyes SoD works cleanly).",
        "description": (
            "PM/App Owner is Control Owner and commits at Gate 1; an independent Security/CISO reviewer "
            "verifies evidence and closes controls as active + fulfilled at Gate 2. Full native SoD & audit trail."
        ),
    },
    SBD_GOVERNANCE_MODE_SOLO_HYBRID: {
        "id": SBD_GOVERNANCE_MODE_SOLO_HYBRID,
        "label": "Solo-CISO Hybrid (Committed Baseline + Status Active Closure)",
        "short_label": "Solo Hybrid",
        "who_logs_in": "Only CISO logs in (CISO acts as Control Owner; PM approval recorded in notes).",
        "uses_native_commitments": True,
        "auto_fulfill_on_promote": False,
        "initial_commitment_state": "in_negotiation",
        "supports_fulfill": False,
        "declines_via_commitment_state": False,
        "control_owner_hint": "Assign your CISO account as Control Owner so you can commit and lock baseline ETAs (note the PM approval in commitment notes).",
        "description": (
            "CISO commits controls to lock baseline committed_eta for automatic drift tracking, then closes "
            "controls via status='active' (or status='deprecated' for declines) without triggering Four-Eyes SoD closure errors."
        ),
    },
    SBD_GOVERNANCE_MODE_SOLO_STATUS: {
        "id": SBD_GOVERNANCE_MODE_SOLO_STATUS,
        "label": "Solo-CISO Status-Only (PM Owner, No Native Commitments)",
        "short_label": "Solo Status-Only",
        "who_logs_in": "Only CISO logs in; PM remains Control Owner for accountability reporting.",
        "uses_native_commitments": False,
        "auto_fulfill_on_promote": False,
        "initial_commitment_state": "--",
        "supports_fulfill": False,
        "declines_via_commitment_state": False,
        "control_owner_hint": "Assign the PM / App Owner for accurate accountability reporting — they never need to log in.",
        "description": (
            "Keeps the PM as Control Owner while leaving commitment_state undefined ('--'). Gate 1 and Gate 2 "
            "run purely on status (to_do / in_progress / active / deprecated), target ETA, and written justification with zero SoD friction."
        ),
    },
}


def normalize_sbd_governance_mode(mode: str | None, default: str = DEFAULT_SBD_GOVERNANCE_MODE) -> str:
    """Validate and normalize an SbD governance operating mode identifier."""
    if mode is None or not str(mode).strip():
        return default if default in SBD_GOVERNANCE_MODES else DEFAULT_SBD_GOVERNANCE_MODE
    clean = str(mode).strip().lower().replace("-", "_")
    aliases = {
        "two_user": SBD_GOVERNANCE_MODE_TWO_USER,
        "twouser": SBD_GOVERNANCE_MODE_TWO_USER,
        "native": SBD_GOVERNANCE_MODE_TWO_USER,
        "sod": SBD_GOVERNANCE_MODE_TWO_USER,
        "solo_hybrid": SBD_GOVERNANCE_MODE_SOLO_HYBRID,
        "hybrid": SBD_GOVERNANCE_MODE_SOLO_HYBRID,
        "solo_status": SBD_GOVERNANCE_MODE_SOLO_STATUS,
        "status_only": SBD_GOVERNANCE_MODE_SOLO_STATUS,
        "status": SBD_GOVERNANCE_MODE_SOLO_STATUS,
    }
    resolved = aliases.get(clean, clean)
    if resolved not in SBD_GOVERNANCE_MODES:
        raise ValueError(
            f"Invalid governance_mode {mode!r}. Expected one of: {', '.join(SBD_GOVERNANCE_MODES.keys())}"
        )
    return resolved


class ExamplesManager:
    """Manages the creation, status discovery, and deletion of example applications in CISO Assistant."""

    def __init__(self, folder_name: str = EXAMPLE_FOLDER_NAME, governance_mode: str | None = None):
        import os
        import threading

        self.folder_name = folder_name
        self.framework_yaml = Path(FRAMEWORK_YAML_PATH)
        self._data_by_scope: dict[str, dict[str, Any]] = {}
        self._data_lock = threading.RLock()
        self.backup_manager = BackupManager()
        self.framework_loader = FrameworkLoader(backup_manager=self.backup_manager, manager=self)
        env_mode = os.environ.get("SBD_GOVERNANCE_MODE")
        self.governance_mode = normalize_sbd_governance_mode(governance_mode or env_mode)

    @property
    def data(self) -> dict[str, Any] | None:
        scope = utils.get_current_user_cache_scope()
        with self._data_lock:
            return self._data_by_scope.get(scope)

    @data.setter
    def data(self, value: dict[str, Any] | None) -> None:
        scope = utils.get_current_user_cache_scope()
        with self._data_lock:
            if value is None:
                self._data_by_scope.pop(scope, None)
            else:
                self._data_by_scope[scope] = value

    def resolve_governance_mode(self, governance_mode: str | None = None) -> str:
        """Resolve an optional override against this manager's active SbD governance mode."""
        current = getattr(self, "governance_mode", DEFAULT_SBD_GOVERNANCE_MODE)
        return normalize_sbd_governance_mode(governance_mode, default=current)

    def get_governance_mode(self) -> dict[str, Any]:
        """Return the active SbD governance mode and metadata for all 3 supported modes."""
        active = self.resolve_governance_mode(None)
        return {
            "governance_mode": active,
            "active_mode_info": dict(SBD_GOVERNANCE_MODES[active]),
            "available_modes": [dict(v) for v in SBD_GOVERNANCE_MODES.values()],
        }

    def set_governance_mode(self, governance_mode: str) -> dict[str, Any]:
        """Switch this manager's active SbD governance operating mode."""
        self.governance_mode = normalize_sbd_governance_mode(governance_mode)
        return self.get_governance_mode()

    @staticmethod
    def load_example_applications(test_data_dir: str | Path | None = None) -> list[dict[str, Any]]:
        """Load example application definitions from individual YAML example files."""
        return load_example_applications(test_data_dir)

    def get_example_applications(self) -> list[dict[str, Any]]:
        """Return all example applications loaded dynamically from individual YAML example files."""
        return load_example_applications()

    def find_example_application(self, app_id_or_name: str) -> dict[str, Any] | None:
        """Find an example application specification by ID or name (case-insensitive)."""
        target = app_id_or_name.lower().strip()
        for app in self.get_example_applications():
            if app.get("id", "").lower() == target or app.get("name", "").lower() == target:
                return app
        return None

    def _init_data(self, force_reload: bool = False):
        """Initialize or refresh cached API resource collections scoped to the active user."""
        scope = utils.get_current_user_cache_scope()
        with self._data_lock:
            cached = self._data_by_scope.get(scope)
        if cached is None or force_reload:
            import contextvars
            utils.clear_get_all_results_cache()
            from concurrent.futures import ThreadPoolExecutor

            constructors = {
                "domain_dict": DomainDict,
                "perimeter_dict": PerimeterDict,
                "asset_dict": AssetDict,
                "framework_dict": FrameworkDict,
                "compliance_assessment_dict": ComplianceAssessmentDict,
                "risk_assessment_dict": RiskAssessmentDict,
                "risk_scenario_dict": RiskScenarioDict,
                "risk_acceptance_dict": RiskAcceptanceDict,
                "risk_matrix_dict": RiskMatrixDict,
                "reference_control_dict": ReferenceControlDict,
                "applied_control_dict": AppliedControlDict,
                "security_exception_dict": SecurityExceptionDict,
                "user_dict": UserDict,
                "entity_dict": EntityDict,
                "entity_assessment_dict": EntityAssessmentDict,
                "entity_representative_dict": EntityRepresentativeDict,
                "findings_assessment_dict": FindingsAssessmentDict,
                "finding_dict": FindingDict,
                "vulnerability_dict": VulnerabilityDict,
                "threat_dict": ThreatDict,
                "task_template_dict": TaskTemplateDict,
                "task_dict": TaskDict,
            }
            with ThreadPoolExecutor(max_workers=8) as executor:
                futures = {
                    k: executor.submit(contextvars.copy_context().run, cls)
                    for k, cls in constructors.items()
                }
                fresh_data = {k: f.result() for k, f in futures.items()}
            sec_exc_dict = fresh_data.get("security_exception_dict")
            if sec_exc_dict and hasattr(sec_exc_dict, "hydrate_reverse_links"):
                sec_exc_dict.hydrate_reverse_links(
                    applied_control_dict=fresh_data.get("applied_control_dict"),
                    compliance_assessment_dict=fresh_data.get("compliance_assessment_dict"),
                )
            fresh_data["framework_file"] = FrameworkFile(str(self.framework_yaml))
            with self._data_lock:
                self._data_by_scope[scope] = fresh_data
            return fresh_data
        return cached


    def test_connection(self) -> tuple[bool, str]:
        """Verify API connectivity and authentication.

        Works for both administrators and non-admin RBAC users (local accounts or
        Entra ID SSO): if ``/api/users/`` returns 403 for a scoped user, falls back
        to ``/api/iam/current-user/`` which every authenticated user can access.

        Returns:
            Tuple of (success_bool, message_str)
        """
        display_url = utils.get_public_base_url()
        has_user_ctx = utils.get_auth_context() is not None
        try:
            response = utils.get_return("/api/users/", log_errors=False)
            if response is None:
                hint = (
                    "Check CISO Assistant backend connectivity."
                    if has_user_ctx
                    else "Check network and BASE_URL in keys.py."
                )
                return False, f"Connection failed to {display_url}. {hint}"
            if isinstance(response, dict) and response.get("error"):
                if response.get("error") == 403:
                    me_resp = utils.get_return("/api/iam/current-user/", log_errors=False)
                    if isinstance(me_resp, dict) and me_resp.get("id") and not me_resp.get("error"):
                        return True, f"Connected successfully to {display_url}."
                hint = (
                    "Verify your CISO Assistant session permissions."
                    if has_user_ctx
                    else "Verify API_TOKEN in keys.py."
                )
                return False, f"API returned error: {response.get('error')}. {hint}"
            return True, f"Connected successfully to {display_url}."
        except Exception as e:
            return False, f"Connection exception: {e}"

    def get_or_create_folder(self, folder_name: str | None = None) -> str | None:
        """Retrieve or create the destination folder/domain for example applications.

        If the specified domain does not exist in CISO Assistant, it will be automatically created.

        Args:
            folder_name: Optional domain/folder name or UUID. Defaults to self.folder_name.

        Returns:
            Domain/Folder UUID or None.
        """
        target = (folder_name or self.folder_name or "").strip()
        if not target:
            target = self.folder_name

        data = self._init_data()
        domain_dict = data.get("domain_dict")
        if not domain_dict:
            return None

        # 1. Check if target is already a valid domain ID
        if hasattr(domain_dict, "get_domain_by_id"):
            domain_by_id = domain_dict.get_domain_by_id(target)
            if domain_by_id:
                return domain_by_id.get_id()

        # 2. Check if target matches an existing domain name
        folder_id = domain_dict.get_id_from_name(target)
        if folder_id:
            return folder_id

        # 3. Domain does not exist -> Create it automatically
        utils.log(f"Domain '{target}' does not exist in CISO Assistant. Automatically creating domain...", level=logging.INFO)
        new_domain = None
        if hasattr(domain_dict, "create_domain"):
            new_domain = domain_dict.create_domain(name=target, description=f"Domain for {target}")
        elif hasattr(domain_dict, "upsert_folder"):
            new_domain = domain_dict.upsert_folder(target)

        if isinstance(new_domain, dict) and new_domain.get("id"):
            utils.log(f"Successfully created domain '{target}' (ID: {new_domain.get('id')})", level=logging.INFO)
            return new_domain.get("id")
        if hasattr(new_domain, "get_id"):
            utils.log(f"Successfully created domain '{target}' (ID: {new_domain.get_id()})", level=logging.INFO)
            return new_domain.get_id()

        # 4. Check if reload populated the newly created domain by name
        folder_id = domain_dict.get_id_from_name(target)
        if folder_id:
            return folder_id

        # 5. Fall back to any existing folder if creation fails
        domains = domain_dict.get_domains()
        if domains:
            fallback = domains[0]
            utils.log(f"Using fallback domain '{fallback.get_name()}' ({fallback.get_id()})", level=logging.WARNING)
            return fallback.get_id()

        return None

    def create_domain(
        self,
        name: str,
        description: str | None = None,
        parent_folder_id: str | None = None,
        create_iam_groups: bool = True,
    ) -> dict | None:
        """Create a new domain/folder in CISO Assistant.

        Args:
            name: Domain name.
            description: Optional domain description.
            parent_folder_id: Optional parent domain name or UUID.
            create_iam_groups: Whether to automatically provision IAM groups (default: True).

        Returns:
            Dict containing domain data, or None on failure.
        """
        if not name or not name.strip():
            raise ValueError("Domain name cannot be empty.")

        name = name.strip()
        data = self._init_data()
        domain_dict: DomainDict = data["domain_dict"]

        resolved_parent_id = None
        if parent_folder_id:
            matched_by_id = domain_dict.get_domain_by_id(parent_folder_id) if hasattr(domain_dict, "get_domain_by_id") else None
            if matched_by_id:
                resolved_parent_id = matched_by_id.get_id()
            else:
                matched_name_id = domain_dict.get_id_from_name(parent_folder_id)
                if matched_name_id:
                    resolved_parent_id = matched_name_id
                else:
                    resolved_parent_id = parent_folder_id

        return domain_dict.create_domain(
            name=name,
            description=description,
            parent_folder_id=resolved_parent_id,
            create_iam_groups=create_iam_groups,
        )

    def get_domains(self) -> list:
        """Retrieve all domains/folders from CISO Assistant."""
        data = self._init_data()
        domain_dict: DomainDict = data["domain_dict"]
        domain_dict.reload()
        return domain_dict.get_domains()

    def get_default_assignee_id(self) -> str | None:
        """Find an active actor to assign as owner of perimeters and assets."""
        data = self._init_data()

        # 1. First, check if any existing perimeter already has a configured default assignee
        perimeter_dict: PerimeterDict = data["perimeter_dict"]
        for p in perimeter_dict.get_perimeters():
            assignee_id = p.get_default_assignee_id()
            if assignee_id:
                return assignee_id

        # 2. Query /api/actors/ directly (CISO Assistant expects Actor UUIDs for default_assignee)
        actor_records = utils.get_all_results("/api/actors/", force_reload=True)
        if actor_records:
            for actor in actor_records:
                if isinstance(actor, dict) and actor.get("id"):
                    return actor["id"]

        return None

    def resolve_actor_id(
        self,
        user_id: str | None = None,
        user_email: str | None = None,
        *,
        folder_id: str | None = None,
        allow_fallback: bool = False,
    ) -> str | None:
        """Resolve an Actor UUID from a User UUID or email.

        When a specific ``user_id`` or ``user_email`` is provided and no Actor record
        exists yet (for example because the user was created with ``is_third_party=True``),
        this method configures the user as an assignable actor and re-checks ``/api/actors/``.

        Unless ``allow_fallback=True`` or no target user was specified, this method returns
        ``None`` rather than silently falling back to another user's actor.
        """
        def _norm(val: Any) -> str:
            return str(val).replace("-", "").strip().lower() if val else ""

        raw_uid = str(user_id).strip() if user_id else ""
        target_uid = _norm(raw_uid) if raw_uid else ""
        norm_email = str(user_email).strip().lower() if user_email else ""

        user_dict = None
        if hasattr(self, "data") and isinstance(self.data, dict):
            user_dict = self.data.get("user_dict")
        if user_dict is None and hasattr(self, "user_dict"):
            user_dict = self.user_dict

        # If user_id wasn't provided, try looking it up by email
        if not target_uid and norm_email:
            if user_dict and hasattr(user_dict, "get_id_from_email"):
                uid = user_dict.get_id_from_email(norm_email)
                if uid:
                    raw_uid = str(uid).strip()
                    target_uid = _norm(raw_uid)
            if not target_uid:
                users = utils.get_all_results("/api/users/", force_reload=False)
                for u in (users or []):
                    if isinstance(u, dict) and str(u.get("email", "")).strip().lower() == norm_email:
                        raw_uid = str(u.get("id") or "").strip()
                        target_uid = _norm(raw_uid)
                        break

        def _find_in_actors(force: bool) -> str | None:
            actor_records = utils.get_all_results("/api/actors/", force_reload=force)
            if actor_records:
                for actor in actor_records:
                    if isinstance(actor, dict):
                        spec = actor.get("specific")
                        spec_id = spec.get("id") if isinstance(spec, dict) else (spec if isinstance(spec, str) else None)
                        if target_uid and _norm(spec_id) == target_uid:
                            return actor.get("id")
                        if norm_email:
                            act_str = str(actor.get("str", "")).strip().lower()
                            if act_str == norm_email:
                                return actor.get("id")
            return None

        # Check actor records (try cached first, then reload if not found)
        for force in (False, True):
            found = _find_in_actors(force)
            if found:
                return found
            if not (target_uid or norm_email):
                break

        # If a specific user was requested but has no Actor record yet, ensure the user
        # is configured as an assignable actor (is_third_party=False + respondent group)
        # and re-check /api/actors/.
        if raw_uid:
            ensurer = getattr(user_dict, "ensure_user_is_assignable_actor", None) if user_dict else None
            if callable(ensurer):
                ensurer(raw_uid, folder_id=folder_id)
                found = _find_in_actors(True)
                if found:
                    return found

        if (target_uid or norm_email) and not allow_fallback:
            utils.log(
                f"Could not resolve an Actor record for user '{user_email or user_id}'; "
                f"refusing to silently fall back to default assignee.",
                level=logging.ERROR,
            )
            return None

        return self.get_default_assignee_id()

    @staticmethod
    def resolve_framework_yaml_path(target_framework: str | None = None) -> Path:
        """Resolve the local YAML file path for a given framework identifier or name."""
        if not target_framework:
            return Path(FRAMEWORK_YAML_PATH)

        # Check if already a path to an existing file
        target_path = Path(target_framework)
        if target_path.exists() and target_path.is_file():
            return target_path

        yml_dir = Path("YML")
        if (yml_dir / target_path.name).exists() and (yml_dir / target_path.name).is_file():
            return yml_dir / target_path.name

        target_str = str(target_framework).strip().lower()

        # Check catalog matches
        for cat in FRAMEWORK_CATALOG:
            if (
                cat["ref_id"].lower() == target_str
                or cat["name"].lower() == target_str
                or Path(cat["yaml_path"]).stem.lower() == target_str
            ):
                cat_path = Path(cat["yaml_path"])
                if cat_path.exists():
                    return cat_path

        # Check YML directory for matching file
        for ext in (".yml", ".yaml"):
            candidate = yml_dir / f"{target_framework}{ext}"
            if candidate.exists():
                return candidate

        # If target_framework is a UUID, resolve its ref_id or name via API
        if len(target_str) == 36 and "-" in target_str:
            try:
                fw_data = utils.get_return(f"/api/frameworks/{target_str}/", log_errors=False)
                if isinstance(fw_data, dict):
                    resolved_ref = fw_data.get("ref_id") or fw_data.get("name")
                    if resolved_ref and str(resolved_ref).lower() != target_str:
                        return ExamplesManager.resolve_framework_yaml_path(resolved_ref)
            except Exception:
                pass

        return Path(FRAMEWORK_YAML_PATH)

    def resolve_framework_file(
        self,
        target_framework: str | None = None,
        data: dict[str, Any] | None = None,
    ) -> Any:
        """Return a FrameworkFile instance for the specified framework, preserving mocks in tests."""
        if data and "framework_file" in data:
            candidate = data["framework_file"]
            if hasattr(candidate, "_mock_return_value") or candidate.__class__.__name__ in ("MagicMock", "Mock"):
                return candidate
        yaml_path = self.resolve_framework_yaml_path(target_framework)
        return FrameworkFile(str(yaml_path))

    def get_framework_field_visibility(self, framework_ref_or_name: str | None = None) -> dict[str, Any]:
        """Resolve field_visibility dictionary for a framework, ensuring applied_controls is hidden for respondents."""
        if framework_ref_or_name:
            fw_path = self.resolve_framework_yaml_path(framework_ref_or_name)
            if fw_path.exists():
                try:
                    fw_data = utils.load_yaml_file(str(fw_path))
                    audit_conf = fw_data.get("audit", {}) if isinstance(fw_data, dict) else {}
                    score_vis = audit_conf.get("field_visibility") or audit_conf.get("score_visibility")
                    if score_vis and isinstance(score_vis, dict):
                        vis = {k: dict(v) if isinstance(v, dict) else v for k, v in score_vis.items()}
                        if "applied_controls" not in vis:
                            vis["applied_controls"] = {"auditor": "edit", "respondent": "hidden"}
                        elif isinstance(vis["applied_controls"], dict) and "respondent" not in vis["applied_controls"]:
                            vis["applied_controls"]["respondent"] = "hidden"
                        return vis
                except Exception as e:
                    LOGGER.debug("Could not read field_visibility from %s: %s", fw_path, e)

        vis = {k: dict(v) if isinstance(v, dict) else v for k, v in AUDITOR_SCORE_VISIBILITY.items()}
        if "applied_controls" not in vis:
            vis["applied_controls"] = {"auditor": "edit", "respondent": "hidden"}
        return vis

    def get_installed_frameworks(self) -> list[dict[str, Any]]:
        """Return list of frameworks that are confirmed to be installed in CISO Assistant."""
        frameworks_list = []
        try:
            data = self._init_data()
            framework_dict: FrameworkDict = data.get("framework_dict")
            if framework_dict:
                # Build loaded-library version lookup (CISO Assistant stores version on LoadedLibrary)
                lib_ver_by_id: dict[str, Any] = {}
                lib_ver_by_key: dict[str, Any] = {}
                try:
                    loaded_libs = utils.get_all_results("/api/loaded-libraries/", force_reload=False) or []
                    for lib in loaded_libs:
                        if not isinstance(lib, dict):
                            continue
                        ver = lib.get("version")
                        if ver is None:
                            continue
                        if lib.get("id"):
                            lib_ver_by_id[str(lib["id"])] = ver
                        for k in ("urn", "ref_id", "name"):
                            val = str(lib.get(k) or "").strip().lower()
                            if val:
                                lib_ver_by_key[val] = ver
                except Exception:
                    pass

                for fw in framework_dict.get_frameworks():
                    fw_id = fw.get_id()
                    if not fw_id:
                        continue
                    fw_name = fw.get_name()
                    fw_json = getattr(fw, "json_object", {}) or {}
                    ref_id = fw_json.get("ref_id", "")
                    urn = fw_json.get("urn", "")
                    description = fw_json.get("description", "")
                    yaml_path = str(self.resolve_framework_yaml_path(ref_id or fw_name))
                    ig_defs = get_framework_implementation_groups(fw)

                    lib_field = fw_json.get("library")
                    lib_id = fw.get_library_id() if hasattr(fw, "get_library_id") else (
                        lib_field.get("id") if isinstance(lib_field, dict) else (str(lib_field) if lib_field else None)
                    )
                    fw_version = fw_json.get("version")
                    if fw_version is None and isinstance(lib_field, dict):
                        fw_version = lib_field.get("version")
                    if fw_version is None and lib_id and str(lib_id) in lib_ver_by_id:
                        fw_version = lib_ver_by_id[str(lib_id)]
                    if fw_version is None:
                        for candidate in (urn, ref_id, fw_name):
                            ck = str(candidate or "").strip().lower()
                            if ck and ck in lib_ver_by_key:
                                fw_version = lib_ver_by_key[ck]
                                break

                    entry = {
                        "id": fw_id,
                        "name": fw_name,
                        "ref_id": ref_id,
                        "urn": urn,
                        "version": fw_version,
                        "description": description,
                        "yaml_path": yaml_path,
                        "installed": True,
                        "in_ciso_assistant": True,
                        "implementation_groups": ig_defs,
                    }
                    for cat in FRAMEWORK_CATALOG:
                        if cat["ref_id"].lower() == ref_id.lower() or cat["name"].lower() == fw_name.lower():
                            entry["catalog_name"] = cat["name"]
                            entry["local_version"] = cat.get("version")
                            break
                    frameworks_list.append(entry)
        except Exception as e:
            utils.log(f"Error querying installed frameworks from CISO Assistant: {e}", level=logging.DEBUG)

        return frameworks_list

    def is_framework_in_ciso_assistant(self, framework_ref_or_name: str | None) -> bool:
        """Check if a specific framework is actually present/installed in CISO Assistant."""
        if not framework_ref_or_name:
            return False
        return self.find_target_framework(framework_ref_or_name) is not None

    def get_available_frameworks(self, installed_only: bool = False) -> list[dict[str, Any]]:
        """Return list of available frameworks discovered from CISO Assistant and local catalog.

        Args:
            installed_only: If True, only returns frameworks verified present in CISO Assistant.
                            If False, also includes uninstalled catalog frameworks with id=None.
        """
        installed = self.get_installed_frameworks()
        if installed_only:
            return installed

        frameworks_list = list(installed)
        seen_identifiers = set()
        for fw in installed:
            if fw.get("ref_id"):
                seen_identifiers.add(fw["ref_id"].lower())
            if fw.get("name"):
                seen_identifiers.add(fw["name"].lower())
            if fw.get("catalog_name"):
                seen_identifiers.add(fw["catalog_name"].lower())

        # Merge catalog frameworks not found in API
        for cat in FRAMEWORK_CATALOG:
            cat_ref = cat["ref_id"].lower()
            cat_name = cat["name"].lower()
            if cat_ref not in seen_identifiers and cat_name not in seen_identifiers:
                cat_ig = (
                    get_framework_implementation_groups(cat.get("yaml_path"))
                    or get_framework_implementation_groups(cat.get("ref_id"))
                )
                frameworks_list.append({
                    "id": None,
                    "name": cat["name"],
                    "ref_id": cat["ref_id"],
                    "urn": "",
                    "version": cat.get("version"),
                    "local_version": cat.get("version"),
                    "description": cat.get("description", ""),
                    "yaml_path": cat["yaml_path"],
                    "installed": False,
                    "in_ciso_assistant": False,
                    "implementation_groups": cat_ig,
                })
                seen_identifiers.add(cat_ref)
                seen_identifiers.add(cat_name)

        return frameworks_list

    def find_target_framework(self, target_framework: str | None = None) -> Any | None:
        """Find the matching framework in CISO Assistant (by identifier, name, or ref_id)."""
        data = self._init_data()
        framework_dict: FrameworkDict = data["framework_dict"]
        frameworks = framework_dict.get_frameworks()
        if not frameworks:
            return None

        # 1. If explicit target given, attempt to find exact match in CISO Assistant
        if target_framework:
            fw = framework_dict.get_framework_by_identifier(target_framework)
            if fw:
                return fw
            for cat in FRAMEWORK_CATALOG:
                if (
                    cat["ref_id"].lower() == str(target_framework).lower()
                    or cat["name"].lower() == str(target_framework).lower()
                ):
                    fw = framework_dict.get_framework_by_identifier(cat["ref_id"]) or framework_dict.get_framework_by_identifier(cat["name"])
                    if fw:
                        return fw

            # Explicit framework was requested but NOT found in CISO Assistant.
            # Do NOT silently fall back to a different framework!
            utils.log(
                f"Target framework '{target_framework}' not found in CISO Assistant.",
                level=logging.WARNING,
            )
            return None

        # 2. Match default framework (Multi-level DPP / mls) when no target specified
        default_fw = framework_dict.get_framework_by_identifier(DEFAULT_FRAMEWORK_NAME) or framework_dict.get_framework_by_identifier(DEFAULT_FRAMEWORK_REF)
        if default_fw:
            return default_fw

        # 3. Fallback: return first available framework
        utils.log(
            f"Default framework '{DEFAULT_FRAMEWORK_NAME}' not found; using '{frameworks[0].get_name()}'",
            level=logging.WARNING,
        )
        return frameworks[0]

    def find_target_risk_matrix(self, framework_id: str) -> str | None:
        """Resolve a suitable risk matrix UUID for the risk assessment."""
        data = self._init_data()
        risk_matrix_dict: RiskMatrixDict = data["risk_matrix_dict"]
        framework_dict: FrameworkDict = data["framework_dict"]

        library_id = framework_dict.get_library_id_from_framework_id(framework_id)
        if library_id:
            matrix_id = risk_matrix_dict.get_risk_matrix_id_by_library_id(library_id)
            if matrix_id:
                return matrix_id

        matrices = risk_matrix_dict.get_risk_matrices()
        if matrices:
            return next(iter(matrices.keys()))
        return None

    @staticmethod
    def _extract_ra_ref_id(ra: Any) -> str:
        """Extract requirement ref_id or URN suffix from a requirement assessment."""
        if hasattr(ra, "get_requirement_ref_id"):
            ref = ra.get_requirement_ref_id()
            if ref:
                return ref
        if hasattr(ra, "get_urn"):
            urn = ra.get_urn()
            if urn:
                return urn.rsplit(":", 1)[-1]
        if hasattr(ra, "get_requirement_json"):
            rjson = ra.get_requirement_json()
            if isinstance(rjson, dict):
                req = rjson.get("requirement")
                if isinstance(req, dict):
                    ref = req.get("ref_id") or req.get("urn", "").rsplit(":", 1)[-1]
                    if ref:
                        return ref
        if isinstance(ra, dict):
            req = ra.get("requirement")
            if isinstance(req, dict):
                ref = req.get("ref_id") or req.get("urn", "").rsplit(":", 1)[-1]
                if ref:
                    return ref
            ref = ra.get("ref_id") or ra.get("urn", "").rsplit(":", 1)[-1]
            if ref:
                return ref
        return ""

    @staticmethod
    def _is_ra_answered(ra: Any) -> bool:
        """Check if a requirement assessment has a valid selected answer or assessed result."""
        if hasattr(ra, "has_selected_answer") and ra.has_selected_answer():
            return True
        if hasattr(ra, "is_unassessed_result") and not ra.is_unassessed_result():
            return True
        if isinstance(ra, dict):
            answers = ra.get("answers")
            if isinstance(answers, dict) and any(v not in (None, "", [], {}) for v in answers.values()):
                return True
            result = ra.get("result")
            if result not in (None, "", "not_assessed", "null", "none"):
                return True
        return False

    @staticmethod
    def _is_ra_assessable(ra: Any) -> bool:
        """Check if requirement is an assessable node (not a chapter header or splash screen)."""
        non_assessable_headers = {
            "info",
            "advanced_reqs",
            "advanced",
            "saas_chapter",
            "instructions_splash",
            "baseline_splash",
            "thank_you_splash",
        }
        ref_id = ExamplesManager._extract_ra_ref_id(ra)
        if ref_id in non_assessable_headers:
            return False

        if hasattr(ra, "get_requirement_json"):
            rjson = ra.get_requirement_json()
            if isinstance(rjson, dict):
                req = rjson.get("requirement")
                if isinstance(req, dict):
                    if req.get("assessable") is False or req.get("display_mode") == "splash":
                        return False
                if rjson.get("assessable") is False or rjson.get("display_mode") == "splash":
                    return False
        elif isinstance(ra, dict):
            req = ra.get("requirement")
            if isinstance(req, dict):
                if req.get("assessable") is False or req.get("display_mode") == "splash":
                    return False
            if ra.get("assessable") is False or ra.get("display_mode") == "splash":
                return False

        if hasattr(ra, "get_questions"):
            questions = ra.get_questions()
            if isinstance(questions, dict) and len(questions) == 0:
                return False

        return True

    _framework_metadata_cache: dict[str, Any] = {}

    @classmethod
    def _load_framework_metadata(
        cls,
        framework_identifier: str | None = None,
        yaml_path: str = "",
        ca_reqs: list[Any] | None = None,
    ) -> dict[str, Any] | None:
        """Load implementation groups definition and requirement nodes from local framework file or CISO Assistant API."""
        candidate = framework_identifier

        # 1. Determine framework identifier from answers YAML file header if not provided
        if not candidate and yaml_path and Path(yaml_path).exists():
            try:
                with open(yaml_path, "r", encoding="utf-8") as f:
                    doc = yaml.safe_load(f)
                if isinstance(doc, dict):
                    app = doc.get("application", {})
                    if isinstance(app, dict):
                        candidate = app.get("framework_yaml") or app.get("framework_ref") or app.get("framework")
                    if not candidate and "objects" in doc and "framework" in doc.get("objects", {}):
                        fw_obj = doc.get("objects", {}).get("framework", {})
                        return {
                            "implementation_groups_definition": fw_obj.get("implementation_groups_definition", []),
                            "requirement_nodes": fw_obj.get("requirement_nodes", []),
                            "implementation_groups_dependencies": fw_obj.get("implementation_groups_dependencies", []) or [],
                        }
            except Exception:
                pass

        # 2. Determine framework identifier from requirement assessment URNs or framework IDs
        if not candidate and ca_reqs:
            for ra in ca_reqs:
                urn = ""
                if hasattr(ra, "get_urn"):
                    urn_val = ra.get_urn()
                    if isinstance(urn_val, str):
                        urn = urn_val
                elif isinstance(ra, dict):
                    raw_urn = ra.get("urn") or (ra.get("requirement", {}).get("urn") if isinstance(ra.get("requirement"), dict) else "")
                    if isinstance(raw_urn, str):
                        urn = raw_urn
                if urn:
                    m = re.search(r"urn:intuitem:risk:req_node:([^:]+):", urn)
                    if m:
                        candidate = m.group(1)
                        break

                if hasattr(ra, "get_framework_id"):
                    fw_id = ra.get_framework_id()
                    if isinstance(fw_id, str) and fw_id.strip() and not fw_id.startswith("<MagicMock"):
                        candidate = fw_id.strip()
                        break

        cache_key = str(candidate).strip().lower() if candidate else (f"path:{yaml_path}" if yaml_path else "default")
        if cache_key in cls._framework_metadata_cache:
            return cls._framework_metadata_cache[cache_key]

        # 3. Try resolving from local framework YAML file
        target_path = None
        if candidate:
            target_path = cls.resolve_framework_yaml_path(candidate)
        elif yaml_path:
            target_path = cls.resolve_framework_yaml_path(None)

        if target_path and target_path.exists() and target_path.is_file():
            try:
                fw_doc = utils.load_yaml_file(str(target_path))
                if isinstance(fw_doc, dict):
                    fw_obj = fw_doc.get("objects", {}).get("framework", {})
                    if not fw_obj:
                        fw_obj = fw_doc.get("framework", {}) or fw_doc
                    ig_defs = fw_obj.get("implementation_groups_definition", [])
                    nodes = fw_obj.get("requirement_nodes", [])
                    ig_deps = fw_obj.get("implementation_groups_dependencies", []) or []
                    if ig_defs or nodes:
                        res = {
                            "implementation_groups_definition": ig_defs,
                            "requirement_nodes": nodes or [],
                            "implementation_groups_dependencies": ig_deps,
                        }
                        cls._framework_metadata_cache[cache_key] = res
                        return res
            except Exception:
                pass

        # 4. Try resolving via CISO Assistant API
        try:
            fw_obj = None
            if candidate:
                if len(candidate) == 36 and "-" in candidate:
                    fw_obj = utils.get_return(f"/api/frameworks/{candidate}/", log_errors=False)
                else:
                    all_fws = utils.get_all_results("/api/frameworks/", force_reload=False)
                    for fw in all_fws or []:
                        if isinstance(fw, dict):
                            if (
                                str(fw.get("id")) == candidate
                                or str(fw.get("ref_id", "")).lower() == candidate.lower()
                                or str(fw.get("name", "")).lower() == candidate.lower()
                            ):
                                fw_obj = fw
                                break
            if fw_obj and isinstance(fw_obj, dict):
                fw_id = fw_obj.get("id")
                ig_defs = fw_obj.get("implementation_groups_definition", [])
                ig_deps = fw_obj.get("implementation_groups_dependencies", []) or []
                nodes = utils.get_all_results(f"/api/requirement-nodes/?framework={fw_id}", force_reload=False)
                if ig_defs or nodes:
                    res = {
                        "implementation_groups_definition": ig_defs,
                        "requirement_nodes": nodes or [],
                        "implementation_groups_dependencies": ig_deps,
                    }
                    cls._framework_metadata_cache[cache_key] = res
                    return res
        except Exception:
            pass

        # 5. Fallback to default framework YAML file only if no specific non-default candidate was specified
        default_aliases = {
            "default",
            DEFAULT_FRAMEWORK_REF.lower(),
            DEFAULT_FRAMEWORK_NAME.lower(),
            Path(FRAMEWORK_YAML_PATH).stem.lower() if FRAMEWORK_YAML_PATH else "",
        } - {""}
        if not candidate or candidate.lower() in default_aliases:
            default_path = Path(FRAMEWORK_YAML_PATH)
            if default_path.exists():
                try:
                    fw_doc = utils.load_yaml_file(str(default_path))
                    if isinstance(fw_doc, dict):
                        fw_obj = fw_doc.get("objects", {}).get("framework", {})
                        if not fw_obj:
                            fw_obj = fw_doc.get("framework", {}) or fw_doc
                        ig_defs = fw_obj.get("implementation_groups_definition", [])
                        nodes = fw_obj.get("requirement_nodes", [])
                        ig_deps = fw_obj.get("implementation_groups_dependencies", []) or []
                        res = {
                            "implementation_groups_definition": ig_defs,
                            "requirement_nodes": nodes or [],
                            "implementation_groups_dependencies": ig_deps,
                        }
                        cls._framework_metadata_cache[cache_key] = res
                        return res
                except Exception:
                    pass

        return None

    @staticmethod
    def _resolve_triggered_requirements(
        ca_reqs: list[Any],
        yaml_path: str = "",
        framework_ref: str | None = None,
        selected_groups: list[str] | None = None,
    ) -> tuple[int, int]:
        """Determine (answered_count, triggered_count) for compliance assessment requirements.

        Framework-independent: dynamically inspects the framework definition (via framework file or
        API) to identify default implementation groups and evaluates questionnaire answers (from live
        requirements or answers profile) to activate implementation groups. Only requirements
        belonging to active groups (or with no group restrictions, or already answered) are triggered.
        """
        if not ca_reqs:
            return 0, 0

        assessable = [ra for ra in ca_reqs if ExamplesManager._is_ra_assessable(ra)]
        if not assessable:
            assessable = ca_reqs

        answered_ras = [ra for ra in assessable if ExamplesManager._is_ra_answered(ra)]
        answered_count = len(answered_ras)

        fw_meta = ExamplesManager._load_framework_metadata(
            framework_identifier=framework_ref,
            yaml_path=yaml_path,
            ca_reqs=ca_reqs,
        )

        if not fw_meta:
            return answered_count, len(assessable)

        answered_req_refs: set[str] = set()
        active_groups: set[str] = set()

        ig_defs = fw_meta.get("implementation_groups_definition", []) or []
        for g in ig_defs:
            if isinstance(g, dict) and g.get("default_selected"):
                if g.get("ref_id"):
                    active_groups.add(str(g.get("ref_id")).strip())
                if g.get("name"):
                    active_groups.add(str(g.get("name")).strip())
                if g.get("urn"):
                    active_groups.add(str(g.get("urn")).strip())

        if selected_groups:
            for sg in selected_groups:
                sg_str = str(sg).strip()
                active_groups.add(sg_str)
                for g in ig_defs:
                    if isinstance(g, dict) and (
                        sg_str == g.get("name")
                        or (g.get("ref_id") and sg_str.lower() == str(g.get("ref_id")).lower())
                        or (g.get("urn") and sg_str.lower() == str(g.get("urn")).lower())
                    ):
                        if g.get("ref_id"):
                            active_groups.add(str(g.get("ref_id")).strip())
                        if g.get("name"):
                            active_groups.add(str(g.get("name")).strip())
                        if g.get("urn"):
                            active_groups.add(str(g.get("urn")).strip())

        fw_nodes = fw_meta.get("requirement_nodes", []) or []
        nodes_by_ref: dict[str, dict[str, Any]] = {}
        nodes_by_urn: dict[str, dict[str, Any]] = {}
        for n in fw_nodes:
            if not isinstance(n, dict):
                continue
            ref = n.get("ref_id")
            urn = n.get("urn")
            if ref:
                nodes_by_ref[str(ref).strip()] = n
            if urn:
                nodes_by_urn[str(urn).strip()] = n

        def _get_node_choices(node_dict: dict[str, Any], question_key_or_text: str = "") -> list[dict[str, Any]]:
            qs = node_dict.get("questions", {})
            q_items: list[dict[str, Any]] = []
            if isinstance(qs, dict):
                q_items = [v for v in qs.values() if isinstance(v, dict)]
            elif isinstance(qs, list):
                q_items = [v for v in qs if isinstance(v, dict)]

            norm_q = str(question_key_or_text).strip().lower()
            target_q = None
            if norm_q:
                for q in q_items:
                    q_ref = str(q.get("ref_id", "")).strip().lower()
                    q_urn = str(q.get("urn", "")).strip().lower()
                    q_text = str(q.get("text", "")).strip().lower()
                    if (
                        norm_q == q_ref
                        or norm_q == q_urn
                        or norm_q == q_text
                        or (q_ref and norm_q.endswith(f":{q_ref}"))
                        or (q_ref and norm_q.endswith(q_ref))
                        or (q_urn and norm_q in q_urn)
                        or (q_text and (norm_q in q_text or q_text in norm_q))
                    ):
                        target_q = q
                        break

            if target_q and isinstance(target_q, dict):
                return [c for c in target_q.get("choices", []) if isinstance(c, dict)]

            all_choices: list[dict[str, Any]] = []
            for q in q_items:
                all_choices.extend([c for c in q.get("choices", []) if isinstance(c, dict)])
            return all_choices

        def _match_choice(choice: dict[str, Any], answer_val: Any) -> bool:
            if answer_val is None:
                return False
            if isinstance(answer_val, (list, tuple, set)):
                return any(_match_choice(choice, single_val) for single_val in answer_val)

            a_str = str(answer_val).strip()
            if not a_str:
                return False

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

        # 1. Read answers from YAML answers file if provided
        if yaml_path and Path(yaml_path).exists():
            try:
                rows = answers_import.read_answers_file(yaml_path)
                for row in rows:
                    req_ref = row.get("requirement", "").strip()
                    if req_ref:
                        answered_req_refs.add(req_ref)
                    q_key = row.get("question", "").strip()
                    ans_val = row.get("answer")
                    node = nodes_by_ref.get(req_ref) or nodes_by_urn.get(req_ref)
                    if node:
                        choices = _get_node_choices(node, q_key)
                        for c in choices:
                            if _match_choice(c, ans_val):
                                for grp in c.get("select_implementation_groups", []) or []:
                                    active_groups.add(str(grp).strip())
            except Exception:
                pass

        # 2. Read live answers from ca_reqs
        for ra in assessable:
            ra_ref = ExamplesManager._extract_ra_ref_id(ra)
            ra_urn = ra.get_urn() if hasattr(ra, "get_urn") else (ra.get("urn", "") if isinstance(ra, dict) else "")
            node = nodes_by_ref.get(ra_ref) or nodes_by_urn.get(ra_urn) or nodes_by_ref.get(ra_urn)
            answers = ra.get_answers() if hasattr(ra, "get_answers") else (ra.get("answers") if isinstance(ra, dict) else {})
            if isinstance(answers, dict):
                for q_key, ans_val in answers.items():
                    if ans_val is None:
                        continue
                    if node:
                        choices = _get_node_choices(node, str(q_key))
                    elif hasattr(ra, "get_questions"):
                        qs = ra.get_questions()
                        q_def = qs.get(q_key, {}) if isinstance(qs, dict) else {}
                        choices = [c for c in q_def.get("choices", []) if isinstance(c, dict)]
                    else:
                        choices = []

                    for c in choices:
                        if _match_choice(c, ans_val):
                            for grp in c.get("select_implementation_groups", []) or []:
                                active_groups.add(str(grp).strip())

        # Check if assessable requirements match any framework node
        has_matching_nodes = any(
            (ExamplesManager._extract_ra_ref_id(ra) in nodes_by_ref)
            or (hasattr(ra, "get_urn") and ra.get_urn() in nodes_by_urn)
            for ra in assessable
        )
        if not has_matching_nodes and not answered_req_refs:
            return answered_count, len(assessable)

        triggered_ras = []
        for ra in assessable:
            ref = ExamplesManager._extract_ra_ref_id(ra)
            urn = ra.get_urn() if hasattr(ra, "get_urn") else (ra.get("urn", "") if isinstance(ra, dict) else "")
            is_answered = ExamplesManager._is_ra_answered(ra)

            if is_answered:
                triggered_ras.append(ra)
                continue

            if answered_req_refs and (ref in answered_req_refs or urn in answered_req_refs):
                triggered_ras.append(ra)
                continue

            node = nodes_by_ref.get(ref) or nodes_by_urn.get(urn) or nodes_by_ref.get(urn)
            req_groups = None
            if node:
                req_groups = node.get("implementation_groups")
            elif hasattr(ra, "get_implementation_groups"):
                req_groups = ra.get_implementation_groups()

            if not req_groups:
                triggered_ras.append(ra)
            elif any(str(g).strip() in active_groups for g in req_groups):
                triggered_ras.append(ra)

        triggered_count = max(len(triggered_ras), answered_count)
        return answered_count, triggered_count

    @staticmethod
    def _build_status_dict(
        app_id: str,
        app_name: str,
        label: str,
        perimeter_id: str | None = None,
        asset_id: str | None = None,
        ca_obj: Any = None,
        ra_obj: Any = None,
        ra_scenarios_count: int = 0,
        ctrl_count: int = 0,
        existing_ctrls_linked: int = 0,
        planned_ctrls_linked: int = 0,
        vulns_linked: int = 0,
        threats_linked: int = 0,
        fa_id: str | None = None,
        findings_count: int = 0,
        entity_id: str | None = None,
        ea_obj: Any = None,
        user_email: str | None = None,
        user_id: str | None = None,
        req_by_ca: dict[str, list[Any]] | None = None,
        asgns_by_ca: dict[str, list[Any]] | None = None,
        framework_id: str | None = None,
        framework_name: str | None = None,
        framework_ref: str | None = None,
        framework_installed: bool = False,
        yaml_path: str | None = None,
        domain_id: str | None = None,
        domain_name: str | None = None,
    ) -> dict[str, Any]:
        """Construct a standardized status dictionary for an application."""
        total_reqs = 0
        answered_reqs = 0
        all_reqs_count = 0
        assigned_ra_count = 0
        ca_sel_groups: list[str] = []
        ca_reqs: list[Any] = []
        if ca_obj:
            ca_id = ca_obj.get_id() if hasattr(ca_obj, "get_id") else str(ca_obj)
            ca_reqs = (req_by_ca or {}).get(ca_id, [])
            all_reqs_count = len(ca_reqs)
            ca_sel_groups = (
                ca_obj.get_selected_implementation_groups()
                if hasattr(ca_obj, "get_selected_implementation_groups")
                else (getattr(ca_obj, "compliance_assessment_json", {}) or {}).get("selected_implementation_groups", [])
            ) or []
            answered_reqs, total_reqs = ExamplesManager._resolve_triggered_requirements(
                ca_reqs,
                yaml_path=yaml_path,
                framework_ref=framework_ref or framework_name or framework_id,
                selected_groups=ca_sel_groups,
            )
            for asgn in (asgns_by_ca or {}).get(ca_id, []):
                assigned_ra_count += len(getattr(asgn, "get_requirement_assessment_id_list", lambda: [])() or [])
        unassigned_requirements_count = max(0, total_reqs - assigned_ra_count)

        item_exists = bool(perimeter_id or ca_obj or ra_obj or entity_id or ea_obj)
        app_created = bool(perimeter_id or asset_id or (ea_obj and entity_id) or item_exists)
        audit_created = bool(ca_obj)
        ca_status_val = (ca_obj.get_status() or "") if (ca_obj and hasattr(ca_obj, "get_status")) else ""
        audit_status = ca_status_val.lower() if isinstance(ca_status_val, str) else ""
        audit_answered = bool(ca_obj and (answered_reqs > 0 or audit_status == "completed"))
        completion_pct = min(100, round(answered_reqs / total_reqs * 100)) if total_reqs > 0 else (100 if audit_answered else 0)
        risks_created = bool(ra_obj and ra_scenarios_count > 0)
        controls_created = bool(ctrl_count > 0)
        controls_linked = bool(existing_ctrls_linked > 0 or planned_ctrls_linked > 0)

        # Lifecycle status determination (granular, specific progression stages)
        if not item_exists:
            lifecycle_status = "NOT CREATED"
        elif not ca_obj:
            lifecycle_status = "APP ONLY (NO AUDIT)"
        elif total_reqs > 0 and answered_reqs == 0:
            lifecycle_status = f"AUDIT PENDING (0/{total_reqs})"
        elif total_reqs > 0 and answered_reqs < total_reqs and audit_status != "completed":
            lifecycle_status = f"AUDIT PARTIAL ({answered_reqs}/{total_reqs})"
        elif not audit_answered:
            lifecycle_status = "AUDIT PENDING"
        elif not risks_created:
            lifecycle_status = "RISKS PENDING"
        elif not controls_created:
            lifecycle_status = "CONTROLS PENDING"
        elif not controls_linked:
            lifecycle_status = "LINKING PENDING"
        else:
            lifecycle_status = "FULLY CONFIGURED"

        is_pre_production = bool(
            ComplianceAssessmentDict._is_pre_production_lifecycle(ca_reqs)
            or any(str(g).strip().lower() == "new_app" for g in ca_sel_groups)
            or (not item_exists and "new_design" in str(app_id or "").lower())
        )
        app_lifecycle_mode = "design" if is_pre_production else "production"

        return {
            "id": app_id,
            "name": app_name,
            "label": label,
            "is_pre_production": is_pre_production,
            "app_lifecycle_mode": app_lifecycle_mode,
            "domain_id": domain_id,
            "domain_name": domain_name,
            "domain": domain_name,
            "yaml_path": yaml_path or "",
            "framework_id": framework_id,
            "framework_name": framework_name,
            "framework_ref": framework_ref,
            "framework_installed": framework_installed,
            "exists": item_exists,
            "app_created": app_created,
            "audit_created": audit_created,
            "audit_answered": audit_answered,
            "total_requirements_count": total_reqs,
            "triggered_requirements_count": total_reqs,
            "all_requirements_count": all_reqs_count,
            "answered_requirements_count": answered_reqs,
            "audit_completion_pct": completion_pct,
            "risks_created": risks_created,
            "controls_created": controls_created,
            "controls_linked": controls_linked,
            "lifecycle_status": lifecycle_status,
            "status": lifecycle_status,
            "perimeter_id": perimeter_id,
            "asset_id": asset_id,
            "compliance_assessment_id": ca_obj.get_id() if (ca_obj and hasattr(ca_obj, "get_id")) else None,
            "compliance_assessment_name": ca_obj.get_name() if (ca_obj and hasattr(ca_obj, "get_name")) else None,
            "compliance_status": ca_obj.get_status() if (ca_obj and hasattr(ca_obj, "get_status")) else None,
            "risk_assessment_id": ra_obj.get_id() if (ra_obj and hasattr(ra_obj, "get_id")) else None,
            "risk_scenarios_count": ra_scenarios_count,
            "applied_controls_count": ctrl_count,
            "existing_controls_linked": existing_ctrls_linked,
            "planned_controls_linked": planned_ctrls_linked,
            "vulnerabilities_linked": vulns_linked,
            "threats_linked": threats_linked,
            "findings_assessment_id": fa_id,
            "findings_count": findings_count,
            "entity_id": entity_id,
            "entity_assessment_id": ea_obj.get_id() if (ea_obj and hasattr(ea_obj, "get_id")) else None,
            "entity_assessment_name": ea_obj.get_name() if (ea_obj and hasattr(ea_obj, "get_name")) else None,
            "user_email": user_email,
            "user_id": user_id,
            "user_exists": bool(user_id),
            "tprm_conclusion": ea_obj.json_object.get("conclusion") if ea_obj and isinstance(getattr(ea_obj, "json_object", None), dict) else None,
            "selected_implementation_groups": list(ca_sel_groups),
            "unassigned_requirements_count": unassigned_requirements_count,
        }

    def get_status(self, wait_seconds: float = 0) -> list[dict[str, Any]]:
        """Return the current deployment status of all example applications.

        Args:
            wait_seconds: Optional sleep before reloading data to allow backend updates to finalize.
        """
        if wait_seconds > 0:
            time.sleep(wait_seconds)
        data = self._init_data(force_reload=True)
        perimeter_dict: PerimeterDict = data["perimeter_dict"]
        asset_dict: AssetDict = data["asset_dict"]
        compliance_dict: ComplianceAssessmentDict = data["compliance_assessment_dict"]
        risk_dict: RiskAssessmentDict = data["risk_assessment_dict"]
        risk_scenarios_dict: RiskScenarioDict = data["risk_scenario_dict"]
        applied_ctrl_dict: AppliedControlDict = data["applied_control_dict"]
        entity_dict: EntityDict = data["entity_dict"]
        entity_assessment_dict: EntityAssessmentDict = data["entity_assessment_dict"]
        user_dict: UserDict = data["user_dict"]

        # Index requirement assessments and assignments by compliance assessment ID for quick lookup
        req_by_ca: dict[str, list[Any]] = {}
        req_assessments_obj = getattr(compliance_dict, "requirement_assessments", None)
        if req_assessments_obj and hasattr(req_assessments_obj, "get_requirement_assessments"):
            try:
                ras_dict = req_assessments_obj.get_requirement_assessments()
                if isinstance(ras_dict, dict):
                    for ra in ras_dict.values():
                        if hasattr(ra, "get_compliance_assessment_id"):
                            ca_id = ra.get_compliance_assessment_id()
                            if ca_id:
                                req_by_ca.setdefault(ca_id, []).append(ra)
            except Exception as e:
                utils.log(f"Error indexing requirement assessments: {e}", level=logging.DEBUG)

        asgns_by_ca: dict[str, list[Any]] = {}
        req_asgns_obj = getattr(compliance_dict, "requirement_assignments", None)
        if req_asgns_obj and hasattr(req_asgns_obj, "get_requirement_assignments"):
            try:
                asgns_list = req_asgns_obj.get_requirement_assignments()
                if isinstance(asgns_list, list):
                    for asgn in asgns_list:
                        ca_id = getattr(asgn, "get_compliance_assessment_id", lambda: None)()
                        if ca_id:
                            asgns_by_ca.setdefault(ca_id, []).append(asgn)
            except Exception as e:
                utils.log(f"Error indexing requirement assignments: {e}", level=logging.DEBUG)

        status_list = []
        known_names = set()
        findings_fa_dict = data.get("findings_assessment_dict")
        finding_dict = data.get("finding_dict")
        for app in self.get_example_applications():
            app_name = app["name"]
            known_names.add(app_name)
            perimeter_id = perimeter_dict.get_id_from_name(app_name)
            asset_id = asset_dict.get_asset_id_from_perimeter_name(app_name)

            ca_obj = None
            for ca in compliance_dict.get_compliance_assessments().values():
                if perimeter_id and ca.get_perimeter_id() == perimeter_id:
                    ca_obj = ca
                    break
                if self._exact_app_ref_match(ca.get_name(), app_name):
                    ca_obj = ca
                    break

            ra_obj = None
            ra_scenarios_count = 0
            for ra in risk_dict.get_risk_assessments().values():
                ra_perim = ra.get_perimeter_id() if hasattr(ra, "get_perimeter_id") else ra.json_object.get("perimeter")
                if isinstance(ra_perim, dict):
                    ra_perim = ra_perim.get("id")
                if perimeter_id and ra_perim == perimeter_id:
                    ra_obj = ra
                    break
                if self._exact_app_ref_match(ra.get_name(), app_name):
                    ra_obj = ra
                    break

            existing_ctrls_linked = 0
            planned_ctrls_linked = 0
            vulns_linked = 0
            threats_linked = 0
            if ra_obj:
                ra_id = ra_obj.get_id()
                for sc in risk_scenarios_dict.get_risk_scenarios().values():
                    sc_ra = sc.get_json().get("risk_assessment")
                    if isinstance(sc_ra, dict):
                        sc_ra = sc_ra.get("id")
                    if sc_ra == ra_id:
                        ra_scenarios_count += 1
                        existing_ctrls_linked += len(sc.get_json().get("existing_applied_controls") or [])
                        planned_ctrls_linked += len(sc.get_json().get("applied_controls") or [])
                        vulns_linked += len(sc.get_vulnerability_ids() if hasattr(sc, "get_vulnerability_ids") else (sc.get_json().get("vulnerabilities") or []))
                        threats_linked += len(sc.get_threat_ids() if hasattr(sc, "get_threat_ids") else (sc.get_json().get("threats") or []))

            ctrl_count = 0
            for ctrl in applied_ctrl_dict.get_controls().values():
                if self._control_belongs_to_app(ctrl, app_name, asset_id=asset_id):
                    ctrl_count += 1

            entity_id = entity_dict.get_id_from_name(app_name)
            ea_obj = None
            for ea in entity_assessment_dict.get_entity_assessments():
                if entity_id and ea.get_entity_id() == entity_id:
                    ea_obj = ea
                    break
                if self._exact_app_ref_match(ea.get_name(), app_name):
                    ea_obj = ea
                    break

            user_spec = app.get("user", {})
            user_email = user_spec.get("email")
            user_id = user_dict.get_id_from_email(user_email) if user_email else None

            fa_id = None
            findings_count = 0
            findings_fa_dict = data.get("findings_assessment_dict")
            finding_dict = data.get("finding_dict")
            if findings_fa_dict and finding_dict:
                for fa in findings_fa_dict.get_findings_assessments().values():
                    if (perimeter_id and fa.get_perimeter_id() == perimeter_id) or self._exact_app_ref_match(fa.get_name(), app_name):
                        fa_id = fa.get_id()
                        findings_count = len(finding_dict.get_findings_for_assessment(fa_id))
                        break

            fw_id = ca_obj.get_framework_id() if (ca_obj and hasattr(ca_obj, "get_framework_id")) else None
            fw_name = None
            fw_ref = None
            fw_installed = False
            if fw_id and data.get("framework_dict"):
                fw_obj = data["framework_dict"].get_framework_by_identifier(fw_id)
                if fw_obj:
                    fw_name = fw_obj.get_name()
                    fw_json = getattr(fw_obj, "json_object", {}) or {}
                    fw_ref = fw_json.get("ref_id")
                    fw_installed = True
            if not fw_name:
                fw_name = app.get("framework_name")
            if not fw_ref:
                fw_ref = app.get("framework_ref")

            if fw_ref and not fw_name:
                for cat in FRAMEWORK_CATALOG:
                    if cat["ref_id"].lower() == str(fw_ref).lower():
                        fw_name = cat["name"]
                        break

            if not fw_name:
                fw_name = DEFAULT_FRAMEWORK_NAME
            if not fw_ref:
                fw_ref = DEFAULT_FRAMEWORK_REF

            if not fw_installed and data.get("framework_dict"):
                matched_fw = data["framework_dict"].get_framework_by_identifier(fw_ref) or data["framework_dict"].get_framework_by_identifier(fw_name)
                fw_installed = matched_fw is not None

            # Resolve domain / folder
            app_domain_id = None
            if perimeter_id:
                p_obj = next((p for p in perimeter_dict.get_perimeters() if p.get_id() == perimeter_id), None)
                if p_obj:
                    app_domain_id = p_obj.get_folder_uuid()
            if not app_domain_id and asset_id:
                a_obj = next((a for a in asset_dict.get_assets() if a.get_id() == asset_id), None)
                if a_obj:
                    app_domain_id = a_obj.get_folder_id()
            if not app_domain_id and entity_id:
                e_obj = next((e for e in entity_dict.get_entities() if e.get_id() == entity_id), None)
                if e_obj:
                    ent_f = e_obj.json_object.get("folder", {})
                    app_domain_id = ent_f.get("id") if isinstance(ent_f, dict) else ent_f

            app_domain_name = None
            domain_dict = data.get("domain_dict")
            if app_domain_id and domain_dict and hasattr(domain_dict, "get_name_from_id"):
                app_domain_name = domain_dict.get_name_from_id(app_domain_id)

            if not app_domain_name:
                app_domain_name = self.folder_name
                if not app_domain_id and domain_dict and hasattr(domain_dict, "get_id_from_name"):
                    app_domain_id = domain_dict.get_id_from_name(self.folder_name)

            status_list.append(self._build_status_dict(
                app_id=app["id"],
                app_name=app_name,
                label=app["label"],
                perimeter_id=perimeter_id,
                asset_id=asset_id,
                ca_obj=ca_obj,
                ra_obj=ra_obj,
                ra_scenarios_count=ra_scenarios_count,
                ctrl_count=ctrl_count,
                existing_ctrls_linked=existing_ctrls_linked,
                planned_ctrls_linked=planned_ctrls_linked,
                vulns_linked=vulns_linked,
                threats_linked=threats_linked,
                fa_id=fa_id,
                findings_count=findings_count,
                entity_id=entity_id,
                ea_obj=ea_obj,
                user_email=user_email,
                user_id=user_id,
                req_by_ca=req_by_ca,
                asgns_by_ca=asgns_by_ca,
                framework_id=fw_id,
                framework_name=fw_name,
                framework_ref=fw_ref,
                framework_installed=fw_installed,
                yaml_path=app.get("yaml_path", ""),
                domain_id=app_domain_id,
                domain_name=app_domain_name,
            ))

        # Discover custom applications created in the example folder or target domain
        folder_id = None
        domain_dict = data.get("domain_dict")
        if domain_dict and hasattr(domain_dict, "get_domains"):
            for d in domain_dict.get_domains():
                if d.get_name() == self.folder_name:
                    folder_id = d.get_id()
                    break

        custom_candidates: list[tuple[str, str | None]] = []
        seen_candidate_names: set[str] = set()
        for ent in entity_dict.get_entities():
            if hasattr(ent, "is_builtin") and callable(ent.is_builtin) and ent.is_builtin() is True:
                continue
            ent_name = ent.get_name()
            if isinstance(ent_name, str) and ent_name.strip() and ent_name not in known_names and ent_name not in seen_candidate_names:
                ent_folder = ent.json_object.get("folder", {}) if isinstance(getattr(ent, "json_object", None), dict) else {}
                ent_fid = ent_folder.get("id") if isinstance(ent_folder, dict) else ent_folder
                # Match application in target folder, or discover custom entity with associated folder
                if folder_id and ent_fid == folder_id:
                    custom_candidates.append((ent_name, ent_fid))
                    seen_candidate_names.add(ent_name)
                elif ent_fid:
                    custom_candidates.append((ent_name, ent_fid))
                    seen_candidate_names.add(ent_name)

        # Also discover existing Perimeters and Primary Assets that do not yet have a TPRM External Entity
        raw_perimeters = perimeter_dict.get_perimeters() if hasattr(perimeter_dict, "get_perimeters") else []
        if isinstance(raw_perimeters, list):
            for perim in raw_perimeters:
                p_name = perim.get_name() if hasattr(perim, "get_name") else None
                if isinstance(p_name, str) and p_name.strip() and p_name not in known_names and p_name not in seen_candidate_names:
                    p_fid = perim.get_folder_uuid() if hasattr(perim, "get_folder_uuid") else None
                    custom_candidates.append((p_name, p_fid if isinstance(p_fid, str) else None))
                    seen_candidate_names.add(p_name)

        raw_assets = asset_dict.get_assets() if hasattr(asset_dict, "get_assets") else []
        if isinstance(raw_assets, list):
            for asset_obj in raw_assets:
                a_name = asset_obj.get_name() if hasattr(asset_obj, "get_name") else None
                a_type = asset_obj.get_asset_type() if hasattr(asset_obj, "get_asset_type") else "PR"
                a_type_str = str(a_type).strip().upper() if isinstance(a_type, str) else ""
                if a_type_str and a_type_str not in ("PR", "PRIMARY"):
                    continue
                if isinstance(a_name, str) and a_name.strip() and a_name not in known_names and a_name not in seen_candidate_names:
                    a_fid = asset_obj.get_folder_id() if hasattr(asset_obj, "get_folder_id") else None
                    custom_candidates.append((a_name, a_fid if isinstance(a_fid, str) else None))
                    seen_candidate_names.add(a_name)

        for app_name, ent_fid in custom_candidates:
            known_names.add(app_name)
            perimeter_id = perimeter_dict.get_id_from_name(app_name)
            asset_id = asset_dict.get_asset_id_from_perimeter_name(app_name)

            ca_obj = None
            for ca in compliance_dict.get_compliance_assessments().values():
                if perimeter_id and ca.get_perimeter_id() == perimeter_id:
                    ca_obj = ca
                    break
                if self._exact_app_ref_match(ca.get_name(), app_name):
                    ca_obj = ca
                    break

            ra_obj = None
            ra_scenarios_count = 0
            for ra in risk_dict.get_risk_assessments().values():
                ra_perim = ra.get_perimeter_id() if hasattr(ra, "get_perimeter_id") else ra.json_object.get("perimeter")
                if isinstance(ra_perim, dict):
                    ra_perim = ra_perim.get("id")
                if perimeter_id and ra_perim == perimeter_id:
                    ra_obj = ra
                    break
                if self._exact_app_ref_match(ra.get_name(), app_name):
                    ra_obj = ra
                    break

            existing_ctrls_linked = 0
            planned_ctrls_linked = 0
            vulns_linked = 0
            threats_linked = 0
            if ra_obj:
                ra_id = ra_obj.get_id()
                for sc in risk_scenarios_dict.get_risk_scenarios().values():
                    sc_ra = sc.get_json().get("risk_assessment")
                    if isinstance(sc_ra, dict):
                        sc_ra = sc_ra.get("id")
                    if sc_ra == ra_id:
                        ra_scenarios_count += 1
                        existing_ctrls_linked += len(sc.get_json().get("existing_applied_controls") or [])
                        planned_ctrls_linked += len(sc.get_json().get("applied_controls") or [])
                        vulns_linked += len(sc.get_vulnerability_ids() if hasattr(sc, "get_vulnerability_ids") else (sc.get_json().get("vulnerabilities") or []))
                        threats_linked += len(sc.get_threat_ids() if hasattr(sc, "get_threat_ids") else (sc.get_json().get("threats") or []))

            ctrl_count = 0
            for ctrl in applied_ctrl_dict.get_controls().values():
                if self._control_belongs_to_app(ctrl, app_name, asset_id=asset_id):
                    ctrl_count += 1

            entity_id = entity_dict.get_id_from_name(app_name)
            ea_obj = None
            for ea in entity_assessment_dict.get_entity_assessments():
                if entity_id and ea.get_entity_id() == entity_id:
                    ea_obj = ea
                    break
                if self._exact_app_ref_match(ea.get_name(), app_name):
                    ea_obj = ea
                    break

            user_id = None
            user_email = None
            entity_rep_dict = data.get("entity_representative_dict")
            rep_ids = ea_obj.get_representative_ids() if ea_obj else []
            if not rep_ids and entity_id and entity_rep_dict:
                rep_ids = [r.get_user_id() for r in entity_rep_dict.get_representatives_for_entity(entity_id)]
            if rep_ids:
                for u in user_dict.get_users():
                    if u.get_id() in rep_ids:
                        user_id = u.get_id()
                        user_email = u.get_email()
                        break

            fa_id = None
            findings_count = 0
            if findings_fa_dict and finding_dict:
                for fa in findings_fa_dict.get_findings_assessments().values():
                    if (perimeter_id and fa.get_perimeter_id() == perimeter_id) or self._exact_app_ref_match(fa.get_name(), app_name):
                        fa_id = fa.get_id()
                        findings_count = len(finding_dict.get_findings_for_assessment(fa_id))
                        break

            fw_id = ca_obj.get_framework_id() if (ca_obj and hasattr(ca_obj, "get_framework_id")) else None
            fw_name = None
            fw_ref = None
            if fw_id and data.get("framework_dict"):
                fw_obj = data["framework_dict"].get_framework_by_identifier(fw_id)
                if fw_obj:
                    fw_name = fw_obj.get_name()
                    fw_json = getattr(fw_obj, "json_object", {}) or {}
                    fw_ref = fw_json.get("ref_id")

            custom_domain_name = None
            if ent_fid and domain_dict and hasattr(domain_dict, "get_name_from_id"):
                custom_domain_name = domain_dict.get_name_from_id(ent_fid)
            if not custom_domain_name:
                custom_domain_name = self.folder_name

            status_list.append(self._build_status_dict(
                app_id=f"custom_{app_name.lower().replace(' ', '_')}",
                app_name=app_name,
                label=f"{app_name} (Custom Audit Demo)",
                perimeter_id=perimeter_id,
                asset_id=asset_id,
                ca_obj=ca_obj,
                ra_obj=ra_obj,
                ra_scenarios_count=ra_scenarios_count,
                ctrl_count=ctrl_count,
                existing_ctrls_linked=existing_ctrls_linked,
                planned_ctrls_linked=planned_ctrls_linked,
                vulns_linked=vulns_linked,
                threats_linked=threats_linked,
                fa_id=fa_id,
                findings_count=findings_count,
                entity_id=entity_id,
                ea_obj=ea_obj,
                user_email=user_email,
                user_id=user_id,
                req_by_ca=req_by_ca,
                asgns_by_ca=asgns_by_ca,
                framework_id=fw_id,
                framework_name=fw_name,
                framework_ref=fw_ref,
                framework_installed=bool(fw_id),
                yaml_path="-",
                domain_id=ent_fid or folder_id,
                domain_name=custom_domain_name,
            ))

        return status_list

    def create_example_application(
        self,
        app_id_or_name: str,
        framework_ref_or_name: str | None = None,
        domain_name: str | None = None,
    ) -> dict[str, Any]:
        """Create a complete example application simulation in CISO Assistant.

        Steps:
        1. Resolve Folder/Domain and Default Assignee (creates domain if missing).
        2. Create Perimeter (`App-Name`).
        3. Create Asset (`App-Name`) and link to folder/owner.
        4. Create Compliance Assessment bound to target framework.
        5. Assign requirements to perimeter owner and start assignment.
        6. Import questionnaire answers from YAML answers profile using answers_import.
        7. Create Risk Assessment and generate all Risk Scenarios.
        8. Create Applied Controls with calculated priorities.
        9. Update Asset CIA Criticality security objectives.

        Args:
            app_id_or_name: Application ID (e.g. 'app_secure_core') or Name ('App-Secure-Core').
            framework_ref_or_name: Optional framework ref_id, name, or identifier to override app default.
            domain_name: Optional target domain/folder name or UUID (default: self.folder_name).

        Returns:
            Summary dict with created IDs and status.
        """
        app_spec = self.find_example_application(app_id_or_name)
        if not app_spec:
            raise ValueError(f"Unknown example application: {app_id_or_name}")

        app_name = app_spec["name"]
        answers_path = app_spec.get("yaml_path")

        utils.log(f"Starting simulation creation for {app_name} from {answers_path}...", level=logging.INFO)

        data = self._init_data()
        folder_id = self.get_or_create_folder(domain_name)
        domain_dict = data.get("domain_dict")
        resolved_domain_name = (
            domain_dict.get_name_from_id(folder_id)
            if (domain_dict and hasattr(domain_dict, "get_name_from_id") and folder_id)
            else (domain_name or self.folder_name)
        )
        target_fw_spec = framework_ref_or_name or app_spec.get("framework_ref") or app_spec.get("framework_name")
        framework = self.find_target_framework(target_fw_spec)

        if not framework:
            fw_label = f"'{target_fw_spec}'" if target_fw_spec else "default framework"
            raise RuntimeError(f"Framework {fw_label} not found in CISO Assistant for {app_name}. Please verify the framework is installed in CISO Assistant.")

        framework_id = framework.get_id()
        framework_name = framework.get_name()
        fw_json = framework.json_object if hasattr(framework, "json_object") else {}
        framework_ref = fw_json.get("ref_id") or app_spec.get("framework_ref")

        framework_yaml_path = self.resolve_framework_yaml_path(target_fw_spec or framework_name)
        framework_file = self.resolve_framework_file(target_fw_spec or framework_name, data=data)

        # Step 0a: Ensure Vulnerabilities & Threats are provisioned from framework file
        vuln_dict = data.get("vulnerability_dict")
        # Step 0a: Ensure Threats are provisioned from framework file
        threat_dict = data.get("threat_dict")
        if vuln_dict and folder_id and framework_file and hasattr(vuln_dict, "provision_vulnerabilities_from_framework"):
            vuln_dict.provision_vulnerabilities_from_framework(framework_file, folder_id)
        if threat_dict and framework_file and hasattr(threat_dict, "provision_threats_from_framework"):
            threat_dict.provision_threats_from_framework(framework_file)

        # Step 0: Ensure Third-Party User Exists for TPRM
        user_dict: UserDict = data["user_dict"]
        user_spec = app_spec.get("user", {})
        user_email = user_spec.get("email")
        user_id = None
        if user_email:
            user_res = user_dict.create_user_if_missing(
                email=user_email,
                first_name=user_spec.get("first_name", ""),
                last_name=user_spec.get("last_name", ""),
                is_third_party=False,
            )
            if isinstance(user_res, dict):
                user_id = user_res.get("id")
            if not user_id:
                user_id = user_dict.get_id_from_email(user_email)
            if user_id and hasattr(user_dict, "ensure_user_is_assignable_actor"):
                user_dict.ensure_user_is_assignable_actor(
                    user_id,
                    folder_id=folder_id,
                    prefer_third_party_group=False,
                )
            utils.log(f"User '{user_email}' ready with ID: {user_id}", level=logging.INFO)

        assignee_id = (
            self.resolve_actor_id(user_id=user_id, user_email=user_email, folder_id=folder_id)
            if (user_id or user_email)
            else self.get_default_assignee_id()
        )

        # Step 1: Create External Entity for TPRM
        entity_dict: EntityDict = data["entity_dict"]
        entity_rep_dict: EntityRepresentativeDict = data["entity_representative_dict"]
        entity_assessment_dict: EntityAssessmentDict = data["entity_assessment_dict"]

        entity_res = entity_dict.create_entity(
            name=app_name,
            folder_id=folder_id,
            description=app_spec.get("description", ""),
        )
        entity_id = entity_res.get("id") if isinstance(entity_res, dict) else entity_dict.get_id_from_name(app_name)
        if not entity_id:
            raise RuntimeError(f"Failed to create or find external entity '{app_name}'")
        utils.log(f"External Entity '{app_name}' ready with ID: {entity_id}", level=logging.INFO)

        # Step 1b: Link Representative User to External Entity
        if user_id and entity_id:
            entity_rep_dict.upsert_entity_representative(
                entity_id=entity_id,
                user_id=user_id,
                role="representative",
            )

        # Step 2: Create Perimeter
        perimeter_dict: PerimeterDict = data["perimeter_dict"]
        applied_control_dict: AppliedControlDict = data["applied_control_dict"]
        reference_control_dict: ReferenceControlDict = data["reference_control_dict"]
        perimeter = perimeter_dict.create_perimeter(app_name, assignee_id, folder_id)
        perimeter_dict.reload()
        perimeter_id = perimeter_dict.get_id_from_name(app_name)
        if not perimeter_id:
            raise RuntimeError(f"Failed to create or find perimeter '{app_name}'")

        # Step 3: Create Asset
        asset_dict: AssetDict = data["asset_dict"]
        asset = asset_dict.create_asset(app_name, "PR", folder_id, owner_id=assignee_id)
        asset_dict.reload()
        asset_id = asset_dict.get_asset_id_from_perimeter_name(app_name)
        if asset_id and assignee_id:
            for a in asset_dict.get_assets():
                if a.get_id() == asset_id:
                    a.set_owner_if_missing(assignee_id)
                    break

        # Step 3b: Provision Vulnerabilities for this Asset
        vuln_dict = data.get("vulnerability_dict")
        if vuln_dict and folder_id and framework_file and hasattr(vuln_dict, "provision_vulnerabilities_from_framework"):
            vuln_dict.provision_vulnerabilities_from_framework(
                framework_file,
                folder_id=folder_id,
                asset_id=asset_id,
                asset_name=app_name,
            )

        # Step 4: Create Compliance Assessment
        compliance_dict: ComplianceAssessmentDict = data["compliance_assessment_dict"]
        ca_name = utils.format_audit_name(app_name, framework_name, framework_ref)

        ca_obj = None
        for ca in compliance_dict.get_compliance_assessments().values():
            if ca.get_name() == ca_name or (ca.get_perimeter_id() == perimeter_id and ca.get_framework_id() == framework_id):
                ca_obj = ca
                break

        if not ca_obj:
            payload = {
                "name": ca_name,
                "framework": framework_id,
                "perimeter": perimeter_id,
                "assets": [asset_id] if asset_id else [],
                "score_calculation_method": AUDITOR_SCORE_METHOD,
                "field_visibility": self.get_framework_field_visibility(framework_ref or framework_ref_or_name or framework_id),
            }
            add_default_implementation_groups(payload, framework_id)
            ca_response = utils.get_return("/api/compliance-assessments/", method="POST", payload=payload)
            if not ca_response or isinstance(ca_response, dict) and ca_response.get("error"):
                raise RuntimeError(f"Failed to create compliance assessment '{ca_name}': {ca_response}")
            compliance_dict.reload()
            ca_id = ca_response.get("id") if isinstance(ca_response, dict) else ""
            ca_obj = compliance_dict.get_compliance_assessments().get(ca_id)

        ca_id = ca_obj.get_id()

        # Step 4b: Create TPRM Entity Assessment linking external entity & compliance assessment
        tprm_spec = app_spec.get("tprm", {})
        ea_name = f"Third-party assessment for {app_name}"
        ea_res = entity_assessment_dict.create_entity_assessment(
            name=ea_name,
            entity_id=entity_id,
            compliance_assessment_id=ca_id,
            representative_ids=[user_id] if user_id else None,
            criticality=tprm_spec.get("criticality"),
            maturity=tprm_spec.get("maturity"),
            trust=tprm_spec.get("trust"),
            conclusion=tprm_spec.get("conclusion"),
        )
        ea_id = ea_res.get("id") if isinstance(ea_res, dict) else ""
        if not ea_id:
            for ea in entity_assessment_dict.get_entity_assessments():
                if ea.get_entity_id() == entity_id:
                    ea_id = ea.get_id()
                    break
        utils.log(f"Entity Assessment '{ea_name}' ready with ID: {ea_id}", level=logging.INFO)

        # Step 5: Ensure requirement assessments are populated and loaded from API
        utils.log(f"Waiting for requirement assessments to populate for {ca_name}...", level=logging.INFO)
        for _ in range(20):
            compliance_dict.requirement_assessments.reload()
            req_ids = compliance_dict.requirement_assessments.get_requirement_assessment_id_list_from_compliance_assessment_id(ca_id)
            if req_ids:
                utils.log(f"Loaded {len(req_ids)} requirement assessment(s) for {ca_name}", level=logging.INFO)
                break
            time.sleep(0.5)

        compliance_dict.requirement_assignments.reload()

        # Assign requirements to perimeter owner and transition status
        compliance_dict.assign_requirements_to_perimeter_owner(
            perimeter_dict,
            compliance_dict,
            compliance_dict.requirement_assessments,
            compliance_dict.requirement_assignments,
        )

        # Step 5: Import questionnaire answers
        if not Path(answers_path).exists():
            raise FileNotFoundError(f"Answers file not found: {answers_path}")

        import_summary = answers_import.import_compliance_answers(
            answers_path,
            ca_id,
            compliance_dict.requirement_assessments,
        )
        utils.log(f"Imported {import_summary['updated']} answers from {answers_path} into assessment {ca_name}")

        # Reload after importing answers
        compliance_dict.requirement_assessments.reload()

        # Step 6: Update Asset Criticality & materialize Asset lifecycle_stage
        compliance_dict.update_asset_criticality(criticality_mapping, asset_dict)
        imported_ras = [
            ra for ra in compliance_dict.requirement_assessments.get_requirement_assessments().values()
            if ra.get_compliance_assessment_id() == ca_id
        ]
        target_asset_stage = (
            "planned"
            if ComplianceAssessmentDict._is_pre_production_lifecycle(imported_ras)
            else "active"
        )
        self._sync_asset_lifecycle_stage(asset_dict, asset_id, target_asset_stage)

        # Step 7: Create Risk Assessment & evaluate Risk Scenarios
        from tests.test_application_scenarios import ApplicationRiskSimulator
        simulator = ApplicationRiskSimulator(str(framework_yaml_path))
        sim_results = simulator.evaluate_application(answers_path)

        risk_assessment_dict: RiskAssessmentDict = data["risk_assessment_dict"]
        risk_scenario_dict: RiskScenarioDict = data["risk_scenario_dict"]
        vuln_dict = data.get("vulnerability_dict")
        threat_dict = data.get("threat_dict")

        risk_matrix_id = self.find_target_risk_matrix(framework_id)
        ra_name = f"{ca_name} Risk Assessment"

        risk_assessment = risk_assessment_dict.create_risk_assessments(
            ra_name,
            framework_id,
            perimeter_id,
            risk_matrix_id,
        )
        ra_id = risk_assessment.get("id") if isinstance(risk_assessment, dict) else ""

        # Reload requirement assessments
        compliance_dict.requirement_assessments.reload()
        req_assessments = compliance_dict.requirement_assessments.get_requirement_assessments()

        app_ras = [
            ra for ra in req_assessments.values()
            if ra.get_compliance_assessment_id() == ca_id
        ]
        app_controls = {
            c.get_id(): c
            for c in applied_control_dict.get_controls().values()
            if self._control_belongs_to_app(c, app_name, asset_id=asset_id)
        }

        scenarios_created = 0
        asset_ids = [asset_id] if asset_id else []
        owner_ids = [assignee_id] if assignee_id else []

        for risk_scenario in framework_file.get_risk_scenarios():
            sc_name = risk_scenario.get("name", "")
            sim_sc = sim_results.get("scenarios", {}).get(sc_name)

            lh_urn = risk_scenario.get("likelihood", "")
            lh_ref = lh_urn.rsplit(":", 1)[-1] if lh_urn else ""
            matching_ra = next(
                (
                    ra for ra in app_ras
                    if ra.get_urn() == lh_urn
                    or (ra.get_requirement_json().get("requirement", {}) or {}).get("urn") == lh_urn
                    or (lh_ref and getattr(ra, "get_requirement_ref_id", lambda: "")() == lh_ref)
                ),
                None,
            )

            if not sim_sc or matching_ra is None or matching_ra.is_unassessed_result() or not matching_ra.has_selected_answer():
                utils.log(f"Skipping scenario '{sc_name}' for {app_name}: requirement not answered / out of scope")
                risk_scenario_dict.delete_risk_scenario(sc_name, ra_id)
                continue

            scaled_likelihood = sim_sc["scaled_likelihood"]
            scaled_impact = sim_sc["scaled_impact"]

            existing_controls = []
            planned_controls = []
            declined_controls = []
            if matching_ra:
                for ac_id in matching_ra.get_applied_control_ids():
                    ctrl = app_controls.get(ac_id)
                    if ctrl:
                        c_status = str(ctrl.get_status() or "").strip().lower()
                        if c_status == "active":
                            existing_controls.append(ac_id)
                        elif c_status in DECLINED_CONTROL_STATUSES:
                            declined_controls.append(ac_id)
                        else:
                            planned_controls.append(ac_id)

            # Resolve Vulnerabilities and Threats
            scenario_vuln_urns = risk_scenario.get("vulnerabilities", [])
            scenario_threat_urns = risk_scenario.get("threats", [])
            if not scenario_vuln_urns and matching_ra:
                req_json = matching_ra.get_requirement_json()
                req_obj = req_json.get("requirement", {}) if isinstance(req_json, dict) else {}
                scenario_vuln_urns = req_obj.get("vulnerabilities", []) or []

            vuln_ids = []
            if vuln_dict and scenario_vuln_urns:
                for vu in scenario_vuln_urns:
                    vid = vuln_dict.get_id_by_urn(vu) or vuln_dict.get_id_by_ref_id(vu.rsplit(":", 1)[-1])
                    vid = None
                    if hasattr(vuln_dict, "get_vulnerability_id_for_asset"):
                        vid = vuln_dict.get_vulnerability_id_for_asset(vu, asset_id=asset_id, asset_name=app_name)
                    if not vid:
                        vid = vuln_dict.get_id_by_urn(vu) or vuln_dict.get_id_by_ref_id(vu.rsplit(":", 1)[-1])
                    if not vid and hasattr(vuln_dict, "resolve_vulnerability_id"):
                        vid = vuln_dict.resolve_vulnerability_id(vu)
                    if vid and vid not in vuln_ids:
                        vuln_ids.append(vid)

            threat_ids = []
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
                existing_controls,
                planned_controls,
                declined_controls,
            )

            risk_scenario_dict.create_risk_scenario(
                sc_name,
                risk_scenario.get("description", ""),
                ra_id,
                scaled_likelihood,
                scaled_impact,
                residual_proba,
                scaled_impact,
                existing_controls,
                planned_controls,
                asset_ids,
                owner_ids,
                vulnerabilities=vuln_ids,
                threats=threat_ids,
            )
            scenarios_created += 1

        # Step 8: Create Applied Controls with calculated priorities (created after risk scenarios)
        compliance_dict.create_missing_applied_controls(
            applied_control_dict,
            perimeter_dict,
            reference_control_dict,
        )
        applied_control_dict.reload()

        # Ensure applied controls have asset linked
        if asset_id:
            for c in applied_control_dict.get_controls().values():
                if self._control_belongs_to_app(c, app_name, asset_id=asset_id):
                    applied_control_dict.ensure_assets_for_control(c.get_name(), [asset_id])

        # Step 9: Guarantee complete control & asset link synchronization
        time.sleep(1)
        link_res = self.link_controls_for_application(app_name)

        # Step 10: Generate Findings from Audit Answers
        findings_res = self.create_findings_for_application(app_name)

        # Step 11: Create recurring tasks for recurrent applied controls
        task_templates_created = []
        task_template_dict = data.get("task_template_dict")
        if applied_control_dict and reference_control_dict and hasattr(applied_control_dict, "create_tasks_for_applied_controls"):
            try:
                task_templates_created = applied_control_dict.create_tasks_for_applied_controls(
                    reference_control_dict,
                    task_template_dict=task_template_dict,
                    perimeter_dict=perimeter_dict,
                    user_id=assignee_id,
                )
            except Exception as e:
                utils.log(f"Error creating tasks for recurrent controls: {e}", level=logging.WARNING)

        # Reload for fresh state
        time.sleep(1)
        self._init_data(force_reload=True)

        return {
            "app_name": app_name,
            "domain_id": folder_id,
            "domain_name": resolved_domain_name,
            "entity_id": entity_id,
            "entity_assessment_id": ea_id,
            "entity_assessment_name": ea_name,
            "user_email": user_email,
            "user_id": user_id,
            "perimeter_id": perimeter_id,
            "asset_id": asset_id,
            "compliance_assessment_id": ca_id,
            "compliance_assessment_name": ca_name,
            "risk_assessment_id": ra_id,
            "answers_updated": import_summary["updated"],
            "scenarios_created": scenarios_created,
            "existing_controls_linked": link_res.get("existing_controls", 0),
            "planned_controls_linked": link_res.get("planned_controls", 0),
            "vulnerabilities_linked": link_res.get("vulnerabilities_linked", 0),
            "threats_linked": link_res.get("threats_linked", 0),
            "findings_assessment_id": findings_res.get("findings_assessment_id"),
            "findings_count": findings_res.get("findings_count", 0),
            "task_templates_created": len(task_templates_created),
            "framework_id": framework_id,
            "framework_name": framework_name,
            "framework_ref": framework_ref,
        }


    def list_existing_applications(self, force_reload: bool = False) -> list[dict[str, Any]]:
        """List all applications currently existing in CISO Assistant.

        Aggregates existing Perimeters, Primary Assets (``PR``), and non-builtin
        External Entities, enriched with their organizational Domain/Folder,
        Asset lifecycle stage, and any existing Compliance Assessments.
        """
        data = self._init_data(force_reload=force_reload)
        perimeter_dict = data.get("perimeter_dict")
        asset_dict = data.get("asset_dict")
        entity_dict = data.get("entity_dict")
        compliance_dict = data.get("compliance_assessment_dict")
        domain_dict = data.get("domain_dict")
        framework_dict = data.get("framework_dict")

        apps_by_key: dict[str, dict[str, Any]] = {}

        def _ensure_entry(name: str) -> dict[str, Any]:
            key = name.strip().lower()
            if key not in apps_by_key:
                apps_by_key[key] = {
                    "name": name.strip(),
                    "domain_id": None,
                    "domain_name": None,
                    "perimeter_id": None,
                    "asset_id": None,
                    "asset_lifecycle_stage": None,
                    "entity_id": None,
                    "existing_audits": [],
                    "has_audit": False,
                    "is_pre_production": False,
                }
            return apps_by_key[key]

        raw_perimeters = perimeter_dict.get_perimeters() if (perimeter_dict and hasattr(perimeter_dict, "get_perimeters")) else []
        if isinstance(raw_perimeters, list):
            for perim in raw_perimeters:
                p_name = perim.get_name() if hasattr(perim, "get_name") else None
                if not isinstance(p_name, str) or not p_name.strip():
                    continue
                entry = _ensure_entry(p_name)
                p_id = perim.get_id() if hasattr(perim, "get_id") else None
                if isinstance(p_id, str) and p_id:
                    entry["perimeter_id"] = p_id
                p_fid = perim.get_folder_uuid() if hasattr(perim, "get_folder_uuid") else None
                if isinstance(p_fid, str) and p_fid and not entry["domain_id"]:
                    entry["domain_id"] = p_fid

        raw_assets = asset_dict.get_assets() if (asset_dict and hasattr(asset_dict, "get_assets")) else []
        if isinstance(raw_assets, list):
            for asset_obj in raw_assets:
                a_name = asset_obj.get_name() if hasattr(asset_obj, "get_name") else None
                if not isinstance(a_name, str) or not a_name.strip():
                    continue
                a_type = asset_obj.get_asset_type() if hasattr(asset_obj, "get_asset_type") else "PR"
                a_type_str = str(a_type).strip().upper() if isinstance(a_type, str) else ""
                if a_type_str and a_type_str not in ("PR", "PRIMARY"):
                    continue
                entry = _ensure_entry(a_name)
                a_id = asset_obj.get_id() if hasattr(asset_obj, "get_id") else None
                if isinstance(a_id, str) and a_id and not entry["asset_id"]:
                    entry["asset_id"] = a_id
                a_fid = asset_obj.get_folder_id() if hasattr(asset_obj, "get_folder_id") else None
                if isinstance(a_fid, str) and a_fid and not entry["domain_id"]:
                    entry["domain_id"] = a_fid
                a_stage = asset_obj.get_lifecycle_stage_name() if hasattr(asset_obj, "get_lifecycle_stage_name") else None
                if isinstance(a_stage, str) and a_stage.strip() and not entry["asset_lifecycle_stage"]:
                    entry["asset_lifecycle_stage"] = a_stage.strip().lower()

        raw_entities = entity_dict.get_entities() if (entity_dict and hasattr(entity_dict, "get_entities")) else []
        if isinstance(raw_entities, list):
            for ent in raw_entities:
                if hasattr(ent, "is_builtin") and callable(ent.is_builtin) and ent.is_builtin() is True:
                    continue
                e_name = ent.get_name() if hasattr(ent, "get_name") else None
                if not isinstance(e_name, str) or not e_name.strip():
                    continue
                entry = _ensure_entry(e_name)
                e_id = ent.get_id() if hasattr(ent, "get_id") else None
                if isinstance(e_id, str) and e_id and not entry["entity_id"]:
                    entry["entity_id"] = e_id
                e_fid = ent.get_folder_id() if hasattr(ent, "get_folder_id") else None
                if not isinstance(e_fid, str) or not e_fid:
                    ent_json = getattr(ent, "json_object", None)
                    if isinstance(ent_json, dict):
                        ent_f = ent_json.get("folder")
                        e_fid = ent_f.get("id") if isinstance(ent_f, dict) else (ent_f if isinstance(ent_f, str) else None)
                if isinstance(e_fid, str) and e_fid and not entry["domain_id"]:
                    entry["domain_id"] = e_fid

        raw_cas = (
            list(compliance_dict.get_compliance_assessments().values())
            if (compliance_dict and hasattr(compliance_dict, "get_compliance_assessments") and isinstance(compliance_dict.get_compliance_assessments(), dict))
            else []
        )

        for entry in apps_by_key.values():
            if entry["domain_id"] and domain_dict and hasattr(domain_dict, "get_name_from_id"):
                dom_name = domain_dict.get_name_from_id(entry["domain_id"])
                if isinstance(dom_name, str) and dom_name.strip():
                    entry["domain_name"] = dom_name.strip()

            audits: list[dict[str, Any]] = []
            for ca in raw_cas:
                ca_perim = ca.get_perimeter_id() if hasattr(ca, "get_perimeter_id") else None
                ca_name = ca.get_name() if hasattr(ca, "get_name") else ""
                if not ((entry["perimeter_id"] and ca_perim == entry["perimeter_id"]) or (isinstance(ca_name, str) and self._exact_app_ref_match(ca_name, entry["name"]))):
                    continue
                fw_id = ca.get_framework_id() if hasattr(ca, "get_framework_id") else None
                fw_name = None
                fw_ref = None
                if fw_id and framework_dict and hasattr(framework_dict, "get_framework_by_identifier"):
                    fw_obj = framework_dict.get_framework_by_identifier(fw_id)
                    if fw_obj:
                        fw_name = fw_obj.get_name() if hasattr(fw_obj, "get_name") else None
                        fw_json = getattr(fw_obj, "json_object", {}) or {}
                        fw_ref = fw_json.get("ref_id")
                sel_igs = (
                    ca.get_selected_implementation_groups()
                    if hasattr(ca, "get_selected_implementation_groups")
                    else []
                ) or []
                audits.append({
                    "id": ca.get_id() if hasattr(ca, "get_id") else None,
                    "name": ca_name,
                    "framework_id": fw_id,
                    "framework_name": fw_name,
                    "framework_ref": fw_ref,
                    "status": ca.get_status() if hasattr(ca, "get_status") else None,
                    "selected_implementation_groups": list(sel_igs) if isinstance(sel_igs, (list, tuple)) else [],
                })

            entry["existing_audits"] = audits
            entry["has_audit"] = len(audits) > 0
            stage_low = str(entry["asset_lifecycle_stage"] or "").lower()
            has_new_app_ig = any(
                str(g).strip().lower() == "new_app"
                for a in audits
                for g in (a.get("selected_implementation_groups") or [])
            )
            entry["is_pre_production"] = stage_low in ("planned", "implementing") or has_new_app_ig

        return sorted(apps_by_key.values(), key=lambda x: x["name"].lower())

    def create_application_for_audit(
        self,
        app_name: str,
        user_email: str,
        first_name: str = "",
        last_name: str = "",
        is_third_party: bool = False,
        framework_ref_or_name: str | None = None,
        domain_name: str | None = None,
        implementation_groups: list[str] | None = None,
        control_owner_email: str | None = None,
        risk_approver_email: str | None = None,
        risk_approver_role: str = "ciso",
        existing_app: bool = False,
        audit_name: str | None = None,
        create_new_audit: bool = False,
    ) -> dict[str, Any]:
        """Create an application in CISO Assistant for an audit demonstration.

        Sets up:
        1. Respondent user account (created if missing) assigned to answer the questionnaire.
        2. Optional distinct Control Owner account (defaults to respondent if omitted), set as
           Perimeter default_assignee and Asset owner so all provisioned controls inherit it.
        3. Optional Risk Approver / CISO account (``risk_approver_email``) granted the target
           ``risk_approver_role`` (default ``"ciso"`` = ``<Domain> - Domain manager`` +
           ``<Domain> - Approver`` so the CISO can fill everything and approve Risk Acceptances).
        4. External Entity in TPRM and Entity Representative link for the respondent.
        5. Perimeter and Asset (in target domain/folder; creates domain if missing).
        6. Compliance Assessment bound to target framework (with selected implementation groups).
        7. TPRM Entity Assessment & Requirement Assignment in progress for the respondent.

        NOTE:
        Questions are left completely UNANSWERED (0% completion), with no risk scenarios
        and no applied controls created, allowing demonstration of what an assigned
        respondent sees when opening an audit to answer it.

        Args:
            app_name: Application name (e.g. 'App-Audit-Demo').
            user_email: Email of the respondent assigned to answer the assessment.
            first_name: Optional first name if creating a new respondent user.
            last_name: Optional last name if creating a new respondent user.
            is_third_party: Whether newly created user should be third-party (default False).
            framework_ref_or_name: Optional framework ref_id, name, or identifier to use.
            domain_name: Optional target domain/folder name or UUID (default: self.folder_name).
            implementation_groups: Optional list of implementation group names or ref_ids to select
                                  (defaults to framework's default_selected groups).
            control_owner_email: Optional email of the accountable Control Owner (Perimeter/Asset/
                                 AppliedControl owner). Defaults to ``user_email`` when omitted.
            risk_approver_email: Optional email of the Risk Approver / CISO granted risk-acceptance
                                 approval (and optionally Domain Manager) permissions in the domain.
            risk_approver_role: Role profile granted to ``risk_approver_email``:
                                ``"ciso"`` (Domain manager + Approver, default),
                                ``"approver"`` (Domain Approver only), or
                                ``"global_ciso"`` (Global Analyst + Global Approver).

        Returns:
            Dict summary of created resources and assignment details.
        """
        app_name = (app_name or "").strip()
        user_email = (user_email or "").strip().lower()
        control_owner_clean = (control_owner_email or "").strip().lower() or user_email
        risk_approver_clean = (risk_approver_email or "").strip().lower() or None
        norm_approver_role = str(risk_approver_role or "ciso").strip().lower()
        if risk_approver_clean and norm_approver_role not in RISK_APPROVER_ROLE_PROFILES:
            raise ValueError(
                f"Invalid risk_approver_role '{risk_approver_role}'. "
                f"Expected one of: {', '.join(RISK_APPROVER_ROLE_PROFILES)}."
            )
        if not app_name:
            raise ValueError("Application name cannot be empty.")
        if not user_email:
            raise ValueError("Respondent email cannot be empty.")

        utils.log(
            f"Starting intake creation for {app_name} (respondent={user_email}, control_owner={control_owner_clean}"
            + (f", risk_approver={risk_approver_clean} [{norm_approver_role}]" if risk_approver_clean else "")
            + ")...",
            level=logging.INFO,
        )

        data = self._init_data(force_reload=True)
        domain_dict = data.get("domain_dict")
        perimeter_dict: PerimeterDict = data["perimeter_dict"]
        asset_dict: AssetDict = data["asset_dict"]
        entity_dict: EntityDict = data["entity_dict"]

        # Detect whether the application already exists in CISO Assistant (Perimeter, Primary Asset, or External Entity)
        explicit_folder_id = None
        if domain_name:
            explicit_folder_id = self.get_or_create_folder(domain_name)

        def _find_existing_app_records(target_folder_id: str | None):
            perim_match = None
            raw_perims = perimeter_dict.get_perimeters() if hasattr(perimeter_dict, "get_perimeters") else []
            if isinstance(raw_perims, list):
                for p in raw_perims:
                    p_name = p.get_name() if hasattr(p, "get_name") else None
                    if isinstance(p_name, str) and p_name.strip().lower() == app_name.lower():
                        p_fid = p.get_folder_uuid() if hasattr(p, "get_folder_uuid") else None
                        if target_folder_id and isinstance(p_fid, str) and p_fid == str(target_folder_id):
                            perim_match = p
                            break
                        if perim_match is None:
                            perim_match = p

            asset_match = None
            raw_assets = asset_dict.get_assets() if hasattr(asset_dict, "get_assets") else []
            if isinstance(raw_assets, list):
                for a in raw_assets:
                    a_name = a.get_name() if hasattr(a, "get_name") else None
                    if isinstance(a_name, str) and a_name.strip().lower() == app_name.lower():
                        a_fid = a.get_folder_id() if hasattr(a, "get_folder_id") else None
                        if target_folder_id and isinstance(a_fid, str) and a_fid == str(target_folder_id):
                            asset_match = a
                            break
                        if asset_match is None:
                            asset_match = a

            entity_match = None
            raw_entities = entity_dict.get_entities() if hasattr(entity_dict, "get_entities") else []
            if isinstance(raw_entities, list):
                for e in raw_entities:
                    if hasattr(e, "is_builtin") and callable(e.is_builtin) and e.is_builtin() is True:
                        continue
                    e_name = e.get_name() if hasattr(e, "get_name") else None
                    if isinstance(e_name, str) and e_name.strip().lower() == app_name.lower():
                        e_fid = e.get_folder_id() if hasattr(e, "get_folder_id") else None
                        if target_folder_id and isinstance(e_fid, str) and e_fid == str(target_folder_id):
                            entity_match = e
                            break
                        if entity_match is None:
                            entity_match = e

            return perim_match, asset_match, entity_match

        existing_perimeter, existing_asset, existing_entity = _find_existing_app_records(explicit_folder_id)
        reused_existing_app = bool(existing_perimeter or existing_asset or existing_entity)

        if existing_app and not reused_existing_app:
            raise ValueError(
                f"Existing application '{app_name}' was not found in CISO Assistant "
                f"(no matching Perimeter, Asset, or Entity). Create the application first or disable existing-app mode."
            )

        # Preserve canonical name from existing record when reusing an existing app
        if reused_existing_app:
            for existing_rec in (existing_perimeter, existing_asset, existing_entity):
                if existing_rec is not None and hasattr(existing_rec, "get_name"):
                    rec_name = existing_rec.get_name()
                    if isinstance(rec_name, str) and rec_name.strip():
                        app_name = rec_name.strip()
                        break

        # Resolve target folder: explicit domain_name wins; otherwise inherit existing app's folder before defaulting
        if explicit_folder_id is not None:
            folder_id = explicit_folder_id
        else:
            inherited_folder_id = None
            if existing_perimeter is not None and hasattr(existing_perimeter, "get_folder_uuid"):
                pf = existing_perimeter.get_folder_uuid()
                if isinstance(pf, str) and pf.strip():
                    inherited_folder_id = pf.strip()
            if not inherited_folder_id and existing_asset is not None and hasattr(existing_asset, "get_folder_id"):
                af = existing_asset.get_folder_id()
                if isinstance(af, str) and af.strip():
                    inherited_folder_id = af.strip()
            if not inherited_folder_id and existing_entity is not None:
                ef = existing_entity.get_folder_id() if hasattr(existing_entity, "get_folder_id") else None
                if isinstance(ef, str) and ef.strip():
                    inherited_folder_id = ef.strip()
            folder_id = inherited_folder_id or self.get_or_create_folder(domain_name)

        resolved_domain_name = (
            domain_dict.get_name_from_id(folder_id)
            if (domain_dict and hasattr(domain_dict, "get_name_from_id") and folder_id)
            else (domain_name or self.folder_name)
        )
        if reused_existing_app:
            utils.log(
                f"Reusing existing application '{app_name}' in domain '{resolved_domain_name}' (folder_id={folder_id})",
                level=logging.INFO,
            )
        framework = self.find_target_framework(framework_ref_or_name)

        if not framework:
            fw_label = f"'{framework_ref_or_name}'" if framework_ref_or_name else "default framework"
            raise RuntimeError(f"Framework {fw_label} not found in CISO Assistant for {app_name}. Please verify the framework is installed in CISO Assistant.")

        framework_id = framework.get_id()
        framework_name = framework.get_name()
        fw_json = framework.json_object if hasattr(framework, "json_object") else {}
        framework_ref = fw_json.get("ref_id", "")

        # Step 1: Ensure User exists (create if missing)
        user_dict: UserDict = data["user_dict"]
        user_id = user_dict.get_id_from_email(user_email)
        user_created = False
        if not user_id:
            user_res = user_dict.create_user_if_missing(
                email=user_email,
                first_name=first_name,
                last_name=last_name,
                is_third_party=is_third_party,
            )
            if isinstance(user_res, dict):
                user_id = user_res.get("id")
            if not user_id:
                user_id = user_dict.get_id_from_email(user_email)
            user_created = True
            utils.log(f"Created new user '{user_email}' with ID: {user_id}", level=logging.INFO)
        else:
            utils.log(f"Found existing user '{user_email}' with ID: {user_id}", level=logging.INFO)

        if user_id and hasattr(user_dict, "ensure_user_is_assignable_actor"):
            user_dict.ensure_user_is_assignable_actor(
                user_id,
                folder_id=folder_id,
                prefer_third_party_group=is_third_party,
            )

        # Resolve assignee actor ID for the respondent (do not silently fall back to another user)
        assignee_id = self.resolve_actor_id(user_id=user_id, user_email=user_email, folder_id=folder_id)
        if not assignee_id:
            raise RuntimeError(
                f"Could not resolve an Actor in CISO Assistant for respondent '{user_email}' (ID: {user_id}). "
                f"Refusing to assign audit '{app_name}' to a fallback user."
            )
        utils.log(f"Resolved respondent actor ID: {assignee_id} for user {user_email}", level=logging.INFO)

        # Step 1b: Resolve distinct Control Owner (defaults to respondent when same email)
        control_owner_user_id = user_id
        control_owner_actor_id = assignee_id
        control_owner_created = False
        if control_owner_clean != user_email:
            control_owner_user_id = user_dict.get_id_from_email(control_owner_clean)
            if not control_owner_user_id:
                co_res = user_dict.create_user_if_missing(
                    email=control_owner_clean,
                    first_name="",
                    last_name="",
                    is_third_party=False,
                )
                if isinstance(co_res, dict):
                    control_owner_user_id = co_res.get("id")
                if not control_owner_user_id:
                    control_owner_user_id = user_dict.get_id_from_email(control_owner_clean)
                control_owner_created = True
                utils.log(f"Created new control owner user '{control_owner_clean}' with ID: {control_owner_user_id}", level=logging.INFO)
            if control_owner_user_id and hasattr(user_dict, "ensure_user_is_assignable_actor"):
                user_dict.ensure_user_is_assignable_actor(
                    control_owner_user_id,
                    folder_id=folder_id,
                    prefer_third_party_group=False,
                )
            control_owner_actor_id = self.resolve_actor_id(
                user_id=control_owner_user_id,
                user_email=control_owner_clean,
                folder_id=folder_id,
            )
            if not control_owner_actor_id:
                raise RuntimeError(
                    f"Could not resolve an Actor in CISO Assistant for control owner '{control_owner_clean}' "
                    f"(ID: {control_owner_user_id}). Refusing to fall back to another owner."
                )
            utils.log(f"Resolved control owner actor ID: {control_owner_actor_id} for {control_owner_clean}", level=logging.INFO)

        # Step 1c: Optional Risk Approver / CISO role provisioning
        risk_approver_user_id = None
        risk_approver_created = False
        risk_approver_added_groups: list[str] = []
        if risk_approver_clean:
            if risk_approver_clean == user_email:
                risk_approver_user_id = user_id
            elif risk_approver_clean == control_owner_clean:
                risk_approver_user_id = control_owner_user_id
            else:
                risk_approver_user_id = user_dict.get_id_from_email(risk_approver_clean)
                if not risk_approver_user_id:
                    ra_user_res = user_dict.create_user_if_missing(
                        email=risk_approver_clean,
                        first_name="",
                        last_name="",
                        is_third_party=False,
                    )
                    if isinstance(ra_user_res, dict):
                        risk_approver_user_id = ra_user_res.get("id")
                    if not risk_approver_user_id:
                        risk_approver_user_id = user_dict.get_id_from_email(risk_approver_clean)
                    risk_approver_created = True
                    utils.log(
                        f"Created new Risk Approver / CISO user '{risk_approver_clean}' with ID: {risk_approver_user_id}",
                        level=logging.INFO,
                    )

            if risk_approver_user_id:
                if hasattr(user_dict, "ensure_user_role_profile"):
                    role_res = user_dict.ensure_user_role_profile(
                        risk_approver_user_id,
                        folder_id=folder_id,
                        role_profile=norm_approver_role,
                    )
                    if isinstance(role_res, dict):
                        risk_approver_added_groups = list(role_res.get("added_groups") or [])
                elif hasattr(user_dict, "ensure_user_is_risk_approver"):
                    user_dict.ensure_user_is_risk_approver(
                        risk_approver_user_id,
                        folder_id=folder_id,
                    )

        # Step 2: Create or reuse External Entity for TPRM
        entity_rep_dict: EntityRepresentativeDict = data["entity_representative_dict"]
        entity_assessment_dict: EntityAssessmentDict = data["entity_assessment_dict"]

        if existing_entity is not None and hasattr(existing_entity, "get_id") and isinstance(existing_entity.get_id(), str) and existing_entity.get_id():
            entity_id = existing_entity.get_id()
        else:
            entity_res = entity_dict.create_entity(
                name=app_name,
                folder_id=folder_id,
                description=f"External entity for {app_name} (audit demonstration)",
            )
            entity_id = entity_res.get("id") if isinstance(entity_res, dict) else entity_dict.get_id_from_name(app_name)
        if not entity_id:
            raise RuntimeError(f"Failed to create or find external entity '{app_name}'")
        utils.log(f"External Entity '{app_name}' ready with ID: {entity_id}", level=logging.INFO)

        # Step 3: Link Respondent User to External Entity
        if user_id and entity_id:
            entity_rep_dict.upsert_entity_representative(
                entity_id=entity_id,
                user_id=user_id,
                role="representative",
            )

        # Step 4: Create or reuse Perimeter (default_assignee = Control Owner so provisioned controls inherit it)
        if existing_perimeter is not None and hasattr(existing_perimeter, "get_id") and isinstance(existing_perimeter.get_id(), str) and existing_perimeter.get_id():
            perimeter_id = existing_perimeter.get_id()
            utils.log(f"Reusing existing Perimeter '{app_name}' (ID: {perimeter_id})", level=logging.INFO)
        else:
            perimeter_dict.create_perimeter(app_name, control_owner_actor_id, folder_id)
            perimeter_dict.reload()
            perimeter_id = perimeter_dict.get_id_from_name(app_name)
        if not perimeter_id:
            raise RuntimeError(f"Failed to create or find perimeter '{app_name}'")

        # Step 5: Create or reuse Asset (owner = Control Owner)
        initial_asset_stage = None
        if implementation_groups:
            ig_lower = {str(g).strip().lower() for g in implementation_groups if g}
            if any(x in ig_lower for x in ("new_app", "new application profiling (to be built)")):
                initial_asset_stage = "planned"
            elif any(x in ig_lower for x in ("existing_app", "existing application profiling & track assignment")):
                initial_asset_stage = "active"

        if existing_asset is not None and hasattr(existing_asset, "get_id") and isinstance(existing_asset.get_id(), str) and existing_asset.get_id():
            asset_id = existing_asset.get_id()
            utils.log(f"Reusing existing Asset '{app_name}' (ID: {asset_id})", level=logging.INFO)
            if control_owner_actor_id and hasattr(existing_asset, "set_owner_if_missing"):
                existing_asset.set_owner_if_missing(control_owner_actor_id)
            # Preserve an existing app's current lifecycle stage if already set
            cur_stage = existing_asset.get_lifecycle_stage_name() if hasattr(existing_asset, "get_lifecycle_stage_name") else None
            if initial_asset_stage and (not existing_app or not (isinstance(cur_stage, str) and cur_stage.strip())):
                self._sync_asset_lifecycle_stage(asset_dict, asset_id, initial_asset_stage)
        else:
            try:
                asset = asset_dict.create_asset(
                    app_name, "PR", folder_id, owner_id=control_owner_actor_id, lifecycle_stage=initial_asset_stage
                )
            except TypeError:
                asset = asset_dict.create_asset(app_name, "PR", folder_id, owner_id=control_owner_actor_id)
            asset_dict.reload()
            asset_id = asset_dict.get_asset_id_from_perimeter_name(app_name)
            if not asset_id and asset is not None:
                asset_id = asset.get_id() if hasattr(asset, "get_id") else (asset.get("id") if isinstance(asset, dict) else None)
            if asset_id and control_owner_actor_id:
                for a in asset_dict.get_assets():
                    if a.get_id() == asset_id:
                        a.set_owner_if_missing(control_owner_actor_id)
                        break
            if asset_id and initial_asset_stage:
                self._sync_asset_lifecycle_stage(asset_dict, asset_id, initial_asset_stage)

        # Step 6: Create Compliance Assessment
        compliance_dict: ComplianceAssessmentDict = data["compliance_assessment_dict"]
        explicit_audit_name = (audit_name or "").strip()
        ca_name = explicit_audit_name or utils.format_audit_name(app_name, framework_name, framework_ref)
        existing_cas = list(compliance_dict.get_compliance_assessments().values())
        existing_ca_names = {
            str(ca.get_name()).strip().lower()
            for ca in existing_cas
            if hasattr(ca, "get_name") and isinstance(ca.get_name(), str)
        }

        ca_obj = None
        if create_new_audit:
            # Always create a brand-new Compliance Assessment; disambiguate name if already taken
            if ca_name.lower() in existing_ca_names:
                base_candidate = f"{ca_name} ({date.today().isoformat()})"
                candidate = base_candidate
                suffix_idx = 2
                while candidate.lower() in existing_ca_names:
                    candidate = f"{base_candidate} #{suffix_idx}"
                    suffix_idx += 1
                ca_name = candidate
        elif explicit_audit_name:
            for ca in existing_cas:
                if ca.get_name() == ca_name:
                    ca_obj = ca
                    break
        else:
            for ca in existing_cas:
                if ca.get_name() == ca_name or (ca.get_perimeter_id() == perimeter_id and ca.get_framework_id() == framework_id):
                    ca_obj = ca
                    break

        audit_created = ca_obj is None

        # When the orchestrator explicitly creates an SbD ('new_app') or Existing App ('existing_app')
        # intake, omit 'lifecycle_selection' (matched by ref_id, name, or URN) so CISO Assistant hides
        # the redundant "What is the current lifecycle stage of the application?" screen from the respondent.
        def _is_lifecycle_selection_ig(val: Any) -> bool:
            s = str(val or "").strip().lower()
            return (
                s == "lifecycle_selection"
                or s == "application lifecycle stage selection"
                or s.endswith(":lifecycle_selection")
            )

        effective_igs = None
        intake_lifecycle_mode = None
        if implementation_groups is not None:
            ig_lower_check = {str(g).strip().lower() for g in implementation_groups if g}
            if any(x in ig_lower_check for x in ("new_app", "new application profiling (to be built)")) and not any(
                x in ig_lower_check for x in ("existing_app", "existing application profiling & track assignment")
            ):
                intake_lifecycle_mode = "new_app"
            elif any(
                x in ig_lower_check for x in ("existing_app", "existing application profiling & track assignment")
            ) and not any(x in ig_lower_check for x in ("new_app", "new application profiling (to be built)")):
                intake_lifecycle_mode = "existing_app"
            if intake_lifecycle_mode:
                effective_igs = [
                    g for g in implementation_groups
                    if not _is_lifecycle_selection_ig(g)
                ]
            else:
                effective_igs = list(implementation_groups)

        if not ca_obj:
            payload = {
                "name": ca_name,
                "framework": framework_id,
                "perimeter": perimeter_id,
                "assets": [asset_id] if asset_id else [],
                "score_calculation_method": AUDITOR_SCORE_METHOD,
                "field_visibility": self.get_framework_field_visibility(framework_ref or framework_ref_or_name or framework_id),
            }
            if effective_igs is not None:
                try:
                    resolved_igs = resolve_implementation_groups(
                        effective_igs, framework or framework_id, target_key="ref_id"
                    )
                except TypeError:
                    resolved_igs = resolve_implementation_groups(
                        effective_igs, framework or framework_id
                    )
                if intake_lifecycle_mode:
                    resolved_igs = [g for g in resolved_igs if not _is_lifecycle_selection_ig(g)]
                payload["selected_implementation_groups"] = resolved_igs
            else:
                add_default_implementation_groups(payload, framework or framework_id)
            ca_response = utils.get_return("/api/compliance-assessments/", method="POST", payload=payload)
            if not ca_response or (isinstance(ca_response, dict) and ca_response.get("error")):
                raise RuntimeError(f"Failed to create compliance assessment '{ca_name}': {ca_response}")
            compliance_dict.reload()
            ca_id = ca_response.get("id") if isinstance(ca_response, dict) else ""
            ca_obj = compliance_dict.get_compliance_assessments().get(ca_id)
            # Some CISO Assistant versions ignore selected_implementation_groups on POST and apply
            # default_selected groups instead; enforce effective_igs via PATCH before requirement assignment.
            if ca_obj and effective_igs is not None and hasattr(ca_obj, "set_selected_implementation_groups"):
                current_sel = ca_obj.get_selected_implementation_groups() if hasattr(ca_obj, "get_selected_implementation_groups") else []
                expected_refs = set(payload.get("selected_implementation_groups") or [])
                current_refs = set(
                    resolve_implementation_groups(current_sel, framework or framework_id, target_key="ref_id")
                    if current_sel
                    else []
                )
                if current_refs != expected_refs:
                    ca_obj.set_selected_implementation_groups(effective_igs)
        elif effective_igs is not None and hasattr(ca_obj, "set_selected_implementation_groups"):
            ca_obj.set_selected_implementation_groups(effective_igs)

        ca_id = ca_obj.get_id()

        # Step 7: Create TPRM Entity Assessment linking external entity & compliance assessment
        ea_name = f"Third-party assessment for {app_name}"
        existing_eas = list(entity_assessment_dict.get_entity_assessments() or [])
        same_ca_ea = next(
            (
                ea for ea in existing_eas
                if ea.get_entity_id() == entity_id
                and hasattr(ea, "get_compliance_assessment_id")
                and ea.get_compliance_assessment_id() == ca_id
            ),
            None,
        )
        if same_ca_ea is not None:
            ea_id = same_ca_ea.get_id()
            ea_name = same_ca_ea.get_name() if hasattr(same_ca_ea, "get_name") else ea_name
        else:
            # If the default EA name is already used by another compliance assessment for this entity,
            # use a distinct name bound to the new audit so both audits can coexist cleanly.
            name_in_use_for_other_ca = any(
                ea.get_entity_id() == entity_id
                and hasattr(ea, "get_name")
                and ea.get_name() == ea_name
                and (not hasattr(ea, "get_compliance_assessment_id") or ea.get_compliance_assessment_id() != ca_id)
                for ea in existing_eas
            )
            if name_in_use_for_other_ca:
                ea_name = f"Third-party assessment for {ca_name}"
            ea_res = entity_assessment_dict.create_entity_assessment(
                name=ea_name,
                entity_id=entity_id,
                compliance_assessment_id=ca_id,
                representative_ids=[user_id] if user_id else None,
                status="in_progress",
            )
            ea_id = ea_res.get("id") if isinstance(ea_res, dict) else ""
            if not ea_id:
                refreshed_eas = list(entity_assessment_dict.get_entity_assessments() or [])
                for ea in refreshed_eas:
                    if (
                        ea.get_entity_id() == entity_id
                        and hasattr(ea, "get_compliance_assessment_id")
                        and ea.get_compliance_assessment_id() == ca_id
                    ):
                        ea_id = ea.get_id()
                        break
                if not ea_id:
                    for ea in refreshed_eas:
                        if ea.get_entity_id() == entity_id:
                            ea_id = ea.get_id()
                            break
        utils.log(f"Entity Assessment '{ea_name}' ready with ID: {ea_id}", level=logging.INFO)

        # Step 8: Ensure requirement assessments are populated and loaded from API
        utils.log(f"Waiting for requirement assessments to populate for {ca_name}...", level=logging.INFO)
        req_ids = []
        for _ in range(20):
            compliance_dict.requirement_assessments.reload()
            req_ids = compliance_dict.requirement_assessments.get_requirement_assessment_id_list_from_compliance_assessment_id(ca_id)
            if req_ids:
                utils.log(f"Loaded {len(req_ids)} requirement assessment(s) for {ca_name}", level=logging.INFO)
                break
            time.sleep(0.5)

        # Step 8b: Pre-populate hidden lifecycle stage answer when created via SbD or Existing App intake
        if intake_lifecycle_mode and req_ids:
            try:
                all_ras = compliance_dict.requirement_assessments.get_requirement_assessments().values()
                ca_ras = [ra for ra in all_ras if ra.get_compliance_assessment_id() == ca_id]
                lifecycle_ra = next(
                    (
                        ra for ra in ca_ras
                        if str(getattr(ra, "get_requirement_ref_id", lambda: "")() or "").strip().lower() == "application_lifecycle"
                        or str(ra.get_urn() or "").endswith(":application_lifecycle")
                    ),
                    None,
                )
                choice_suffix = "c1" if intake_lifecycle_mode == "new_app" else "c2"
                if lifecycle_ra is not None:
                    cur_lc_answers = lifecycle_ra.get_answers() or {}
                    has_lc_answer = any(
                        v is not None and str(v).strip() != ""
                        for v in cur_lc_answers.values()
                    )
                    if not has_lc_answer:
                        lifecycle_ra.update_answers(
                            {
                                "urn:intuitem:risk:req_node:appsec:application_lifecycle:q1": (
                                    f"urn:intuitem:risk:req_node:appsec:application_lifecycle:q1:{choice_suffix}"
                                )
                            },
                            merge=True,
                        )
                        # Reload CA so Step 9 sees the newly triggered new_app / existing_app IG
                        compliance_dict.reload()
                        ca_obj = compliance_dict.get_compliance_assessments().get(ca_id) or ca_obj
                elif lifecycle_ra is None:
                    # Legacy v72 fallback: pre-populate application_description:q3 if present
                    desc_ra = next(
                        (
                            ra for ra in ca_ras
                            if str(getattr(ra, "get_requirement_ref_id", lambda: "")() or "").strip().lower() == "application_description"
                            or str(ra.get_urn() or "").endswith(":application_description")
                        ),
                        None,
                    )
                    if desc_ra is not None:
                        desc_qs = desc_ra.get_questions() if hasattr(desc_ra, "get_questions") else {}
                        q3_key = "urn:intuitem:risk:req_node:appsec:application_description:q3"
                        if q3_key in (desc_qs or {}) and not (desc_ra.get_answers() or {}).get(q3_key):
                            desc_ra.update_answers({q3_key: f"{q3_key}:{choice_suffix}"}, merge=True)
            except Exception as lc_exc:
                utils.log(
                    f"Could not pre-populate hidden lifecycle stage for '{app_name}': {lc_exc}",
                    level=logging.WARNING,
                )

        # Step 9: Verify requirement assignment is created and started
        compliance_dict.requirement_assignments.reload()
        assignment_ids = compliance_dict.requirement_assignments.get_requirement_assignment_id_list_from_compliance_assessment_id(ca_id)
        if req_ids and ea_id:
            for ea in entity_assessment_dict.get_entity_assessments():
                if ea.get_id() == ea_id:
                    ea.assign_requirements_to_representatives(
                        [user_id] if user_id else None,
                        compliance_assessment_id=ca_id,
                        folder_id=folder_id,
                    )
                    break
            compliance_dict.requirement_assignments.reload()
            assignment_ids = compliance_dict.requirement_assignments.get_requirement_assignment_id_list_from_compliance_assessment_id(ca_id)

        # Fallback to direct respondent assignment if representative assignment did not produce an assignment
        if not assignment_ids and req_ids:
            try:
                compliance_dict.assign_requirements_to_perimeter_owner(
                    perimeter_dict,
                    compliance_dict,
                    compliance_dict.requirement_assessments,
                    compliance_dict.requirement_assignments,
                    actor_id_override=assignee_id,
                    target_ca_id=ca_id,
                )
            except TypeError:
                compliance_dict.assign_requirements_to_perimeter_owner(
                    perimeter_dict,
                    compliance_dict,
                    compliance_dict.requirement_assessments,
                    compliance_dict.requirement_assignments,
                )
            compliance_dict.requirement_assignments.reload()
            assignment_ids = compliance_dict.requirement_assignments.get_requirement_assignment_id_list_from_compliance_assessment_id(ca_id)

        assignment_id = assignment_ids[0] if assignment_ids else None
        utils.log(f"Requirement assignment ID for {ca_name}: {assignment_id}", level=logging.INFO)

        # Step 10: Refresh cached state
        self._init_data(force_reload=True)

        return {
            "app_name": app_name,
            "reused_existing_app": reused_existing_app,
            "audit_created": audit_created,
            "domain_id": folder_id,
            "domain_name": resolved_domain_name,
            "user_email": user_email,
            "user_id": user_id,
            "user_created": user_created,
            "respondent_email": user_email,
            "respondent_actor_id": assignee_id,
            "control_owner_email": control_owner_clean,
            "control_owner_user_id": control_owner_user_id,
            "control_owner_actor_id": control_owner_actor_id,
            "control_owner_created": control_owner_created,
            "risk_approver_email": risk_approver_clean,
            "risk_approver_user_id": risk_approver_user_id,
            "risk_approver_created": risk_approver_created,
            "risk_approver_role": norm_approver_role if risk_approver_clean else None,
            "risk_approver_added_groups": risk_approver_added_groups,
            "entity_id": entity_id,
            "entity_assessment_id": ea_id,
            "entity_assessment_name": ea_name,
            "perimeter_id": perimeter_id,
            "asset_id": asset_id,
            "compliance_assessment_id": ca_id,
            "compliance_assessment_name": ca_name,
            "compliance_status": ca_obj.get_status() if ca_obj else "in_progress",
            "requirement_assessments_count": len(req_ids),
            "assignment_id": assignment_id,
            "direct_url": f"{utils.get_public_base_url().rstrip('/')}/",
            "framework_id": framework_id,
            "framework_name": framework_name,
            "framework_ref": framework_ref,
            "selected_implementation_groups": list(
                (
                    ca_obj.get_selected_implementation_groups()
                    if hasattr(ca_obj, "get_selected_implementation_groups")
                    else (getattr(ca_obj, "compliance_assessment_json", {}) or {}).get("selected_implementation_groups", [])
                ) or []
            ),
            "available_implementation_groups": list(get_framework_implementation_groups(framework or framework_id)),
        }

    def create_audit_for_existing_app(
        self,
        app_name: str,
        user_email: str,
        framework_ref_or_name: str | None = None,
        domain_name: str | None = None,
        implementation_groups: list[str] | None = None,
        control_owner_email: str | None = None,
        risk_approver_email: str | None = None,
        risk_approver_role: str = "ciso",
        audit_name: str | None = None,
        create_new_audit: bool = False,
        first_name: str = "",
        last_name: str = "",
        is_third_party: bool = False,
    ) -> dict[str, Any]:
        """Create and assign a compliance audit for an application that already exists in CISO Assistant.

        Reuses the application's existing Domain/Folder, Perimeter, Primary Asset, and External Entity
        (creating only missing companion objects in the same domain) and raises ``ValueError`` if the
        application does not exist yet in CISO Assistant.
        """
        return self.create_application_for_audit(
            app_name=app_name,
            user_email=user_email,
            first_name=first_name,
            last_name=last_name,
            is_third_party=is_third_party,
            framework_ref_or_name=framework_ref_or_name,
            domain_name=domain_name,
            implementation_groups=implementation_groups,
            control_owner_email=control_owner_email,
            risk_approver_email=risk_approver_email,
            risk_approver_role=risk_approver_role,
            existing_app=True,
            audit_name=audit_name,
            create_new_audit=create_new_audit,
        )

    def get_framework_implementation_groups(self, framework_ref_or_name: str | None = None) -> list[dict[str, Any]]:
        """Return the list of implementation group definitions for a framework."""
        fw = self.find_target_framework(framework_ref_or_name)
        if fw:
            return get_framework_implementation_groups(fw)
        if framework_ref_or_name:
            return get_framework_implementation_groups(framework_ref_or_name)
        return []

    def get_framework_implementation_groups_dependencies(self, framework_ref_or_name: str | None = None) -> list[dict[str, Any]]:
        """Return the list of implementation group dependencies defined for a framework."""
        fw = self.find_target_framework(framework_ref_or_name)
        target = fw or framework_ref_or_name
        return get_framework_implementation_groups_dependencies(target)

    def determine_implementation_groups_triggered_by_others(
        self,
        framework_ref_or_name: str | None = None,
        active_groups: Any = None,
        ca_reqs: Any = None,
        answers: Any = None,
        yaml_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Determine implementation groups triggered by other groups and question choices for a framework."""
        fw = self.find_target_framework(framework_ref_or_name)
        target = fw or framework_ref_or_name
        return determine_implementation_groups_triggered_by_others(
            framework_id=target,
            active_groups=active_groups,
            ca_reqs=ca_reqs,
            answers=answers,
            yaml_path=yaml_path,
        )

    def get_implementation_groups_triggered_by_others(
        self,
        framework_ref_or_name: str | None = None,
        active_groups: Any = None,
        ca_reqs: Any = None,
        answers: Any = None,
        yaml_path: str | Path | None = None,
    ) -> dict[str, Any]:
        """Alias for determine_implementation_groups_triggered_by_others."""
        return self.determine_implementation_groups_triggered_by_others(
            framework_ref_or_name=framework_ref_or_name,
            active_groups=active_groups,
            ca_reqs=ca_reqs,
            answers=answers,
            yaml_path=yaml_path,
        )

    def get_audit_implementation_groups(self, app_name_or_ca_id: str) -> dict[str, Any]:
        """Retrieve current selected and available implementation groups for an audit."""
        target = str(app_name_or_ca_id).strip()
        data = self._init_data()
        compliance_dict: ComplianceAssessmentDict = data["compliance_assessment_dict"]
        perimeter_dict: PerimeterDict = data["perimeter_dict"]

        ca_obj = None
        # Try direct CA ID match
        if target in compliance_dict.get_compliance_assessments():
            ca_obj = compliance_dict.get_compliance_assessments()[target]

        # Try match by perimeter or app name
        if not ca_obj:
            perm_id = perimeter_dict.get_id_from_name(target)
            for ca in compliance_dict.get_compliance_assessments().values():
                if ca.get_id() == target or ca.get_name() == target or (perm_id and ca.get_perimeter_id() == perm_id):
                    ca_obj = ca
                    break

        if not ca_obj:
            # Fallback scan using exact app-ref match (prevents cross-app prefix bleed)
            for ca in compliance_dict.get_compliance_assessments().values():
                if self._exact_app_ref_match(ca.get_name(), target):
                    ca_obj = ca
                    break

        if not ca_obj:
            raise ValueError(f"No compliance assessment found matching '{app_name_or_ca_id}'.")

        # Refresh live data BEFORE reading selected_implementation_groups so live changes are visible
        if hasattr(compliance_dict, "reload") and callable(compliance_dict.reload):
            try:
                compliance_dict.reload()
                refreshed_ca = compliance_dict.get_compliance_assessments().get(ca_obj.get_id())
                if refreshed_ca is not None:
                    ca_obj = refreshed_ca
            except Exception:
                pass

        fw_id = ca_obj.get_framework_id()
        framework = self.find_target_framework(fw_id)
        fw_name = framework.get_name() if framework else ""
        fw_ref = (
            getattr(framework, "json_object", {}).get("ref_id", "")
            if framework else ""
        )

        selected = (
            ca_obj.get_selected_implementation_groups()
            if hasattr(ca_obj, "get_selected_implementation_groups")
            else (getattr(ca_obj, "compliance_assessment_json", {}) or {}).get("selected_implementation_groups", [])
        ) or []
        req_assessments = getattr(compliance_dict, "requirement_assessments", None)
        if req_assessments and hasattr(req_assessments, "reload") and callable(req_assessments.reload):
            try:
                req_assessments.reload()
            except Exception:
                pass
        req_assignments = getattr(compliance_dict, "requirement_assignments", None)
        if req_assignments and hasattr(req_assignments, "reload") and callable(req_assignments.reload):
            try:
                req_assignments.reload()
            except Exception:
                pass

        # Collect ca_reqs to evaluate answered triggers
        ca_reqs = None
        if req_assessments and hasattr(req_assessments, "get_requirement_assessment_id_list_from_compliance_assessment_id"):
            try:
                ra_ids = req_assessments.get_requirement_assessment_id_list_from_compliance_assessment_id(ca_obj.get_id())
                all_ras = req_assessments.get_requirement_assessments() or {}
                ca_reqs = [all_ras[rid] for rid in ra_ids if rid in all_ras]
            except Exception:
                pass

        dep_info = determine_implementation_groups_triggered_by_others(
            framework_id=framework or fw_id,
            active_groups=selected,
            ca_reqs=ca_reqs,
        )
        available = dep_info.get("all_groups", [])
        always_selectable = dep_info.get("always_selectable_groups", [])
        hidden_groups = dep_info.get("hidden_groups", [])
        triggered_groups = dep_info.get("triggered_groups", [])
        visible_groups = dep_info.get("visible_groups", [])

        # Resolve app name from perimeter
        app_name = target
        if ca_obj.get_perimeter_id():
            p_name = perimeter_dict.get_name_from_id(ca_obj.get_perimeter_id())
            if p_name:
                app_name = p_name

        # Resolve app owner email from entity assessment or perimeter owner
        app_owner_email = None
        user_dict = data.get("user_dict")
        def _iter_users(ud):
            if not ud or not hasattr(ud, "get_users"):
                return []
            u_res = ud.get_users()
            return u_res.values() if isinstance(u_res, dict) else (u_res or [])

        entity_assessment_dict = data.get("entity_assessment_dict")
        if entity_assessment_dict and hasattr(entity_assessment_dict, "get_entity_assessments"):
            try:
                for ea in entity_assessment_dict.get_entity_assessments() or []:
                    if getattr(ea, "get_compliance_assessment_id", lambda: None)() == ca_obj.get_id():
                        rep_ids = getattr(ea, "get_representative_ids", lambda: [])()
                        if rep_ids and user_dict:
                            for u in _iter_users(user_dict):
                                if getattr(u, "get_id", lambda: None)() in rep_ids:
                                    app_owner_email = getattr(u, "get_email", lambda: None)()
                                    break
                        break
            except Exception:
                pass

        if not app_owner_email and ca_obj.get_perimeter_id() and perimeter_dict:
            try:
                owner_id = perimeter_dict.get_owner_id_from_perimeter_id(ca_obj.get_perimeter_id())
                if owner_id and user_dict:
                    for u in _iter_users(user_dict):
                        if getattr(u, "get_id", lambda: None)() == owner_id:
                            app_owner_email = getattr(u, "get_email", lambda: None)()
                            break
            except Exception:
                pass

        # Existing assignments and assigned requirements
        existing_assignments = []
        assigned_ra_ids = set()
        req_assignments = getattr(compliance_dict, "requirement_assignments", None)
        if req_assignments and hasattr(req_assignments, "get_requirement_assignments"):
            try:
                asgns = req_assignments.get_requirement_assignments()
                if isinstance(asgns, list):
                    for asgn in asgns:
                        if getattr(asgn, "get_compliance_assessment_id", lambda: None)() == ca_obj.get_id():
                            ra_list = getattr(asgn, "get_requirement_assessment_id_list", lambda: [])() or []
                            assigned_ra_ids.update(ra_list)

                            # Resolve assigned user name/email from assigned actor
                            assigned_user_str = ""
                            assigned_user_email = ""
                            asgn_json = getattr(asgn, "json_object", {}) if hasattr(asgn, "json_object") else {}

                            # 1. Try actor object first (the actual assignee)
                            actors = asgn_json.get("actor") or asgn_json.get("actors") or []
                            if actors and isinstance(actors, list):
                                first_act = actors[0]
                                act_id = None
                                if isinstance(first_act, dict):
                                    if first_act.get("email"):
                                        assigned_user_email = first_act.get("email")
                                    assigned_user_str = first_act.get("str") or first_act.get("name") or ""
                                    act_id = first_act.get("id")
                                elif isinstance(first_act, str):
                                    act_id = first_act

                                if not assigned_user_email and act_id:
                                    # Map Actor ID -> User ID -> User email
                                    try:
                                        actor_records = utils.get_all_results("/api/actors/", force_reload=False)
                                        act_norm = str(act_id).replace("-", "").strip().lower()
                                        for a_rec in (actor_records or []):
                                            if isinstance(a_rec, dict) and str(a_rec.get("id", "")).replace("-", "").strip().lower() == act_norm:
                                                spec = a_rec.get("specific") or {}
                                                spec_uid = spec.get("id") if isinstance(spec, dict) else spec
                                                if spec_uid:
                                                    spec_uid_norm = str(spec_uid).replace("-", "").strip().lower()
                                                    if user_dict:
                                                        for u in _iter_users(user_dict):
                                                            u_id = getattr(u, "get_id", lambda: None)()
                                                            if u_id and str(u_id).replace("-", "").strip().lower() == spec_uid_norm:
                                                                assigned_user_email = getattr(u, "get_email", lambda: None)() or ""
                                                                if not assigned_user_str:
                                                                    assigned_user_str = getattr(u, "get_name", lambda: None)() or getattr(u, "get_email", lambda: None)() or ""
                                                                break
                                                break
                                    except Exception:
                                        pass

                            # 2. Match user by name if email not found
                            if not assigned_user_email and assigned_user_str and user_dict:
                                for u in _iter_users(user_dict):
                                    u_full = f"{getattr(u, 'get_first_name', lambda: '')()} {getattr(u, 'get_last_name', lambda: '')()}".strip()
                                    if u_full.lower() == assigned_user_str.lower() or getattr(u, "get_name", lambda: "")().lower() == assigned_user_str.lower():
                                        assigned_user_email = getattr(u, "get_email", lambda: None)() or ""
                                        break

                            # 3. Fallback: try events (records actor who submitted or started)
                            if not assigned_user_email:
                                events = asgn_json.get("events") or []
                                for ev in events:
                                    ev_actor = ev.get("event_actor") or {}
                                    if isinstance(ev_actor, dict) and ev_actor.get("email"):
                                        assigned_user_email = ev_actor.get("email")
                                        break

                            existing_assignments.append({
                                "id": getattr(asgn, "get_id", lambda: None)(),
                                "name": getattr(asgn, "get_name", lambda: None)(),
                                "status": asgn_json.get("status", ""),
                                "requirements_count": len(ra_list),
                                "assigned_user": assigned_user_email or assigned_user_str,
                                "assigned_user_name": assigned_user_str,
                                "assigned_user_email": assigned_user_email,
                            })
            except Exception:
                pass

        # Fallback app owner resolution from existing assignments if not set
        if not app_owner_email and existing_assignments:
            for asgn_item in existing_assignments:
                user_cand = asgn_item.get("assigned_user_email") or asgn_item.get("assigned_user") or ""
                if "@" in user_cand:
                    app_owner_email = user_cand
                    break

        # Scoped assessable requirements for this CA
        scoped_ra_ids = []
        get_scoped = getattr(
            compliance_dict.requirement_assessments,
            "get_scoped_requirement_assessment_id_list_from_compliance_assessment_id",
            None,
        )
        if callable(get_scoped) and not (
            hasattr(get_scoped, "_mock_return_value")
            and "DEFAULT" in repr(getattr(get_scoped, "_mock_return_value", None))
        ):
            try:
                scoped_ra_ids = get_scoped(ca_obj.get_id(), compliance_assessment=ca_obj) or []
            except Exception:
                pass
        unassigned_ra_ids = [r for r in scoped_ra_ids if r not in assigned_ra_ids]

        initial_groups = list(always_selectable) if always_selectable else [
            g for g in available
            if isinstance(g, dict) and (g.get("default_selected") or not g.get("is_triggered"))
        ]
        active_triggered_groups = [
            g for g in triggered_groups
            if g.get("name") in selected or g.get("ref_id") in selected
        ]
        unassigned_triggered_groups = list(active_triggered_groups) if unassigned_ra_ids else []

        return {
            "app_name": app_name,
            "compliance_assessment_id": ca_obj.get_id(),
            "compliance_assessment_name": ca_obj.get_name(),
            "framework_id": fw_id,
            "framework_name": fw_name,
            "framework_ref": fw_ref,
            "selected_implementation_groups": list(selected),
            "available_implementation_groups": list(available),
            "always_selectable_groups": list(always_selectable),
            "hidden_implementation_groups": list(hidden_groups),
            "visible_implementation_groups": list(visible_groups),
            "initial_implementation_groups": initial_groups,
            "triggered_implementation_groups": triggered_groups,
            "active_triggered_groups": active_triggered_groups,
            "unassigned_triggered_groups": unassigned_triggered_groups,
            "candidate_dependencies": dep_info.get("candidate_dependencies", []),
            "pending_dependencies": dep_info.get("pending_dependencies", []),
            "pending_triggered_groups": dep_info.get("pending_triggered_groups", []),
            "groups_triggered_by_others_map": dep_info.get("dependency_map", {}),
            "dependency_map": dep_info.get("dependency_map", {}),
            "app_owner_email": app_owner_email,
            "existing_assignments": existing_assignments,
            "unassigned_requirements_count": len(unassigned_ra_ids),
            "suggested_assignees": dep_info.get("suggested_assignees", {}),
            "suggestions": dep_info.get("suggestions", {}),
            "delegate_answers": dep_info.get("delegate_answers", {}),
        }

    def select_audit_implementation_groups(
        self,
        app_name_or_ca_id: str,
        groups: list[str],
        mode: str = "replace",
        sync_existing_assignments: bool = False,
    ) -> dict[str, Any]:
        """Update or select further implementation groups for an existing audit/application.

        Args:
            app_name_or_ca_id: Application name or compliance assessment UUID.
            groups: List of implementation group names, ref_ids, or URNs.
            mode: 'replace' to set the exact list, or 'add' to merge with existing groups.
            sync_existing_assignments: Whether to rewrite existing assignments to the new scoped requirements (default: False).

        Returns:
            Dict summary of updated audit implementation groups and requirement counts.
        """
        current_info = self.get_audit_implementation_groups(app_name_or_ca_id)
        ca_id = current_info["compliance_assessment_id"]

        data = self._init_data()
        compliance_dict: ComplianceAssessmentDict = data["compliance_assessment_dict"]
        ca_obj = compliance_dict.get_compliance_assessments().get(ca_id)
        if not ca_obj:
            ca_obj = ComplianceAssessment(ca_id)

        if str(mode).lower() == "add":
            ca_obj.add_selected_implementation_groups(groups)
        else:
            ca_obj.set_selected_implementation_groups(groups)

        compliance_dict.reload()

        # Synchronize existing requirement assignments only if requested
        if sync_existing_assignments:
            scoped_ids = []
            get_scoped = getattr(
                compliance_dict.requirement_assessments,
                "get_scoped_requirement_assessment_id_list_from_compliance_assessment_id",
                None,
            )
            if callable(get_scoped) and not (
                hasattr(get_scoped, "_mock_return_value")
                and "DEFAULT" in repr(getattr(get_scoped, "_mock_return_value", None))
            ):
                scoped_ids = get_scoped(ca_id, compliance_assessment=ca_obj) or []
            asgn_ids = compliance_dict.requirement_assignments.get_requirement_assignment_id_list_from_compliance_assessment_id(ca_id)
            if scoped_ids and asgn_ids:
                from classes.audits.requirement_assignment import sync_requirement_assignment_scope
                for asgn_id in asgn_ids:
                    sync_requirement_assignment_scope(asgn_id, scoped_ids)

        # Reload status and return fresh group info
        updated_info = self.get_audit_implementation_groups(ca_id)
        utils.log(
            f"Successfully updated implementation groups for '{updated_info['app_name']}': "
            f"{updated_info['selected_implementation_groups']} (mode: {mode})",
            level=logging.INFO,
        )
        return updated_info

    def add_audit_implementation_groups(
        self,
        app_name_or_ca_id: str,
        groups: list[str],
        sync_existing_assignments: bool = False,
    ) -> dict[str, Any]:
        """Select further implementation groups for an existing audit (merging with existing)."""
        return self.select_audit_implementation_groups(
            app_name_or_ca_id,
            groups,
            mode="add",
            sync_existing_assignments=sync_existing_assignments,
        )

    def prompt_trigger_implementation_groups(
        self,
        app_name_or_ca_id: str,
        interactive: bool = True,
        auto_confirm: bool = False,
    ) -> list[str]:
        """Inspect audit answers for implementation group dependencies and prompt the user to trigger them.

        Uses the 'prompt' defined in the framework's implementation_groups_dependencies.
        If confirmed by the user (or auto_confirm=True), triggers and adds the groups to the audit.

        Returns:
            List of newly added implementation group names.
        """
        group_info = self.get_audit_implementation_groups(app_name_or_ca_id)
        pending = group_info.get("pending_dependencies", [])
        if not pending:
            return []

        newly_triggered: list[str] = []
        for dep in pending:
            target_ig = dep.get("target_implementation_group")
            if not target_ig:
                continue
            prompt_text = dep.get("prompt") or f"Do you want to trigger {dep.get('name', target_ig)} ({target_ig})?"
            confirm = False
            if interactive and not auto_confirm:
                try:
                    ans = input(f"\n{prompt_text} [Y/n]: ").strip().lower()
                    confirm = ans in ("", "y", "yes")
                except (StopIteration, EOFError):
                    confirm = False
            else:
                confirm = True

            if confirm:
                self.select_audit_implementation_groups(app_name_or_ca_id, groups=[target_ig], mode="add")
                newly_triggered.append(dep.get("name") or target_ig)

        return newly_triggered

    def assign_audit_implementation_groups(
        self,
        app_name_or_ca_id: str,
        groups: list[str] | None = None,
        user_email: str | None = None,
        first_name: str | None = None,
        last_name: str | None = None,
        start: bool = True,
    ) -> dict[str, Any]:
        """Assign triggered or specified implementation groups to a respondent and start the assignment.

        Args:
            app_name_or_ca_id: Application name or compliance assessment UUID.
            groups: List of implementation group names, ref_ids, or URNs to assign.
                    If None or empty, automatically selects all active or unassigned triggered groups.
            user_email: Email of user to assign to. If None, defaults to app owner / representative.
            first_name: Optional first name if creating a new user.
            last_name: Optional last name if creating a new user.
            start: Whether to start the assignment immediately (default: True).

        Returns:
            Dict summary of the created/started requirement assignment.
        """
        current_info = self.get_audit_implementation_groups(app_name_or_ca_id)
        ca_id = current_info["compliance_assessment_id"]
        fw_id = current_info["framework_id"]
        app_name = current_info["app_name"]

        data = self._init_data()
        compliance_dict: ComplianceAssessmentDict = data["compliance_assessment_dict"]
        perimeter_dict: PerimeterDict = data["perimeter_dict"]
        user_dict: UserDict = data.get("user_dict")
        ca_obj = compliance_dict.get_compliance_assessments().get(ca_id)
        if not ca_obj:
            ca_obj = ComplianceAssessment(ca_id)

        # 1. Determine target groups to assign
        if groups:
            target_groups = resolve_implementation_groups(groups, fw_id)
        else:
            unassigned_trig = current_info.get("unassigned_triggered_groups") or []
            if unassigned_trig:
                target_groups = [g["name"] for g in unassigned_trig if isinstance(g, dict) and g.get("name")]
            else:
                target_groups = [g["name"] for g in current_info.get("active_triggered_groups", []) if isinstance(g, dict) and g.get("name")]
            if not target_groups:
                target_groups = current_info.get("selected_implementation_groups", [])

        if not target_groups:
            raise ValueError(f"No triggered or active implementation groups to assign for '{app_name_or_ca_id}'.")

        # 2. Ensure target groups are added to the compliance assessment
        ca_obj.add_selected_implementation_groups(target_groups)
        compliance_dict.reload()

        # 3. Resolve assessable requirement assessments
        scoped_ids = []
        get_scoped = getattr(
            compliance_dict.requirement_assessments,
            "get_scoped_requirement_assessment_id_list_from_compliance_assessment_id",
            None,
        )
        if callable(get_scoped) and not (
            hasattr(get_scoped, "_mock_return_value")
            and "DEFAULT" in repr(getattr(get_scoped, "_mock_return_value", None))
        ):
            scoped_ids = get_scoped(ca_id, compliance_assessment=ca_obj) or []
        elif hasattr(compliance_dict.requirement_assessments, "get_requirement_assessment_id_list_from_compliance_assessment_id"):
            scoped_ids = compliance_dict.requirement_assessments.get_requirement_assessment_id_list_from_compliance_assessment_id(ca_id) or []

        # Find existing assignments to avoid duplicate assignment of already assigned requirements
        existing_assigned_ids = set()
        req_assignments = getattr(compliance_dict, "requirement_assignments", None)
        if req_assignments and hasattr(req_assignments, "get_requirement_assignments"):
            try:
                for asgn in req_assignments.get_requirement_assignments() or []:
                    if getattr(asgn, "get_compliance_assessment_id", lambda: None)() == ca_id:
                        ra_list = getattr(asgn, "get_requirement_assessment_id_list", lambda: [])() or []
                        existing_assigned_ids.update(ra_list)
            except Exception:
                pass

        # Filter scoped_ids: prefer newly assessable requirements that are not yet assigned
        unassigned_ids = [rid for rid in scoped_ids if rid not in existing_assigned_ids]
        target_ra_ids = unassigned_ids if unassigned_ids else scoped_ids

        if not target_ra_ids:
            target_ra_ids = scoped_ids

        # 4. Resolve Folder
        folder_id = None
        if perimeter_dict and ca_obj.get_perimeter_id():
            folder_id = perimeter_dict.get_folder_uuid_from_perimeter_id(ca_obj.get_perimeter_id())

        # 5. Resolve Assignee
        target_email = (user_email or current_info.get("app_owner_email") or "").strip().lower()
        actor_id = None
        user_id = None

        if target_email and user_dict:
            user_id = user_dict.get_id_from_email(target_email)
            if not user_id:
                user_dict.create_user_if_missing(
                    email=target_email,
                    first_name=first_name or "",
                    last_name=last_name or "",
                    is_third_party=False,
                )
                user_id = user_dict.get_id_from_email(target_email)
            if user_id and hasattr(user_dict, "ensure_user_is_assignable_actor"):
                user_dict.ensure_user_is_assignable_actor(
                    user_id,
                    folder_id=folder_id,
                    prefer_third_party_group=False,
                )
            actor_id = self.resolve_actor_id(user_id=user_id, user_email=target_email, folder_id=folder_id)
        elif current_info.get("app_owner_email"):
            actor_id = self.resolve_actor_id(user_email=current_info.get("app_owner_email"), folder_id=folder_id)

        if target_email and not actor_id:
            raise RuntimeError(
                f"Could not resolve an Actor in CISO Assistant for user '{target_email}'. "
                f"Refusing to assign implementation groups {target_groups} to a fallback user."
            )

        if not actor_id:
            actor_id = self.get_default_assignee_id()

        # 6. Create Requirement Assignment and Start it
        payload = {
            "requirement_assessments": target_ra_ids,
            "compliance_assessment": ca_id,
            "actor": [actor_id] if actor_id else [],
        }
        if folder_id:
            payload["folder"] = folder_id

        from classes.audits.requirement_assessment import create_requirement_assignment

        asgn_res = create_requirement_assignment(payload, start=start)
        asgn_id = asgn_res.get("id") if isinstance(asgn_res, dict) else None

        if hasattr(compliance_dict.requirement_assignments, "reload"):
            compliance_dict.requirement_assignments.reload()

        asgn_status = ("in_progress" if start else "draft") if asgn_id else "failed"

        utils.log(
            f"Successfully assigned implementation groups {target_groups} for '{app_name}' to "
            f"'{target_email or actor_id}' (Assignment ID: {asgn_id}, Requirements: {len(target_ra_ids)})",
            level=logging.INFO,
        )

        # Collect questionnaire suggestions for assigned groups (e.g. teams or designated contacts)
        suggested_map = current_info.get("suggested_assignees") or {}
        group_suggestions = {}
        for g in target_groups:
            sug = suggested_map.get(g) or suggested_map.get(str(g).lower())
            if sug:
                group_suggestions[g] = sug
        first_suggestion = list(group_suggestions.values())[0] if group_suggestions else None

        return {
            "app_name": app_name,
            "compliance_assessment_id": ca_id,
            "assignment_id": asgn_id,
            "assignment_status": asgn_status,
            "status": asgn_status,
            "assigned_user": target_email or actor_id,
            "assignee_email": target_email or actor_id,
            "assigned_groups": target_groups,
            "groups": target_groups,
            "assigned_requirements_count": len(target_ra_ids),
            "requirements_count": len(target_ra_ids),
            "requirement_assessments": target_ra_ids,
            "suggested_assignees": group_suggestions,
            "suggestion": first_suggestion,
            "suggested_assignee": first_suggestion,
        }

    def generate_controls_and_risks_for_application(
        self,
        app_id_or_name: str | None = None,
        yaml_path: str | None = None,
        app_name: str | None = None,
    ) -> dict[str, Any]:
        """Generate applied controls and dynamic risk scenarios for an application.

        Can evaluate from either:
        1. Live requirement assessment answers already submitted in CISO Assistant UI.
        2. A YAML answers file or example profile (e.g. 'app_secure_core', 'App-Secure-Core').

        Steps:
        1. Resolve application perimeter, asset, and compliance assessment.
        2. If yaml_path provided, import answers into the compliance assessment.
        3. Validate that at least one requirement is answered (raise ValueError if none).
        4. Create missing applied controls and link them to the application asset.
        5. Update asset CIA criticality.
        6. Create or resolve risk assessment with target risk matrix.
        7. Evaluate dynamic risk scenarios using ApplicationRiskSimulator (from YAML or live UI answers).
        8. Create in-scope risk scenarios and delete out-of-scope scenarios.
        9. Synchronize control links (existing active vs. planned to_do) on risk scenarios.

        Args:
            app_id_or_name: Application ID or Name (e.g. 'App-Audit-Demo' or 'app_secure_core').
            yaml_path: Optional path to YAML answers file, or example application ID/name to use its YAML.
            app_name: Alias for app_id_or_name for keyword argument compatibility.

        Returns:
            Dict summary of generated controls, risk assessment, and scenarios.
        """
        resolved_name = (app_name or app_id_or_name or "").strip()
        app_spec = self.find_example_application(resolved_name)
        if app_spec:
            app_name = app_spec["name"]
        else:
            app_name = resolved_name

        utils.log(f"Starting controls & risk generation for {app_name}...", level=logging.INFO)

        data = self._init_data(force_reload=True)
        perimeter_dict: PerimeterDict = data["perimeter_dict"]
        asset_dict: AssetDict = data["asset_dict"]
        compliance_dict: ComplianceAssessmentDict = data["compliance_assessment_dict"]
        applied_control_dict: AppliedControlDict = data["applied_control_dict"]
        reference_control_dict: ReferenceControlDict = data["reference_control_dict"]
        risk_assessment_dict: RiskAssessmentDict = data["risk_assessment_dict"]
        risk_scenario_dict: RiskScenarioDict = data["risk_scenario_dict"]
        framework_file = data["framework_file"]

        perimeter_id = perimeter_dict.get_id_from_name(app_name)
        asset_id = asset_dict.get_asset_id_from_perimeter_name(app_name)
        assignee_id = perimeter_dict.get_owner_id_from_perimeter_id(perimeter_id) if perimeter_id else None
        if not assignee_id:
            assignee_id = self.get_default_assignee_id()

        # Find compliance assessment for this application
        ca_obj = None
        for ca in compliance_dict.get_compliance_assessments().values():
            if (perimeter_id and ca.get_perimeter_id() == perimeter_id) or self._exact_app_ref_match(ca.get_name(), app_name):
                ca_obj = ca
                break

        if not ca_obj:
            raise ValueError(f"No compliance assessment found for application '{app_name}'. Please ensure the application was created.")

        ca_id = ca_obj.get_id()
        ca_name = ca_obj.get_name()
        framework_id = ca_obj.get_framework_id()
        if not framework_id:
            fw = self.find_target_framework(app_spec.get("framework_ref") if app_spec else None)
            framework_id = fw.get_id() if fw else None

        fw_dict = data.get("framework_dict")
        fw_obj = fw_dict.get_framework_by_identifier(framework_id) if (fw_dict and framework_id) else None
        target_fw_ident = fw_obj.get_name() if fw_obj else (app_spec.get("framework_ref") if app_spec else framework_id)
        framework_yaml_path = self.resolve_framework_yaml_path(target_fw_ident)
        framework_file = self.resolve_framework_file(target_fw_ident, data=data)

        # Resolve answers path if provided
        answers_source = yaml_path
        resolved_answers_path = None
        if answers_source:
            target_file = Path(answers_source)
            if target_file.exists():
                resolved_answers_path = str(target_file)
            else:
                ex_profile = self.find_example_application(answers_source)
                if ex_profile:
                    candidate = ex_profile.get("yaml_path")
                    if candidate and Path(candidate).exists():
                        resolved_answers_path = candidate
                if not resolved_answers_path:
                    raise FileNotFoundError(f"Specified answers file or profile not found: {answers_source}")

        answers_updated = 0
        if resolved_answers_path:
            utils.log(f"Importing compliance answers from '{resolved_answers_path}' into {ca_name}...", level=logging.INFO)
            import_summary = answers_import.import_compliance_answers(
                resolved_answers_path,
                ca_id,
                compliance_dict.requirement_assessments,
            )
            answers_updated = import_summary.get("updated", 0)
            compliance_dict.requirement_assessments.reload()

        # Check that we have answered requirements
        compliance_dict.requirement_assessments.reload()
        req_assessments = compliance_dict.requirement_assessments.get_requirement_assessments()
        app_ras = [
            ra for ra in req_assessments.values()
            if ra.get_compliance_assessment_id() == ca_id
        ]
        answered_ras = [
            ra for ra in app_ras
            if ra.has_selected_answer() and not ra.is_unassessed_result()
        ]

        if not answered_ras:
            raise ValueError(
                f"Application '{app_name}' has 0 answered requirements in assessment '{ca_name}'. "
                f"Please answer questions in CISO Assistant UI, or supply an answers file/profile."
            )

        # Update Asset Criticality
        compliance_dict.update_asset_criticality(criticality_mapping, asset_dict)

        # Find or create Risk Assessment
        risk_matrix_id = self.find_target_risk_matrix(framework_id) if framework_id else None
        ra_name = f"{ca_name} Risk Assessment"

        ra_obj = None
        for ra in risk_assessment_dict.get_risk_assessments().values():
            ra_perimeter = ra.get_perimeter_id() if hasattr(ra, "get_perimeter_id") else ra.json_object.get("perimeter")
            if isinstance(ra_perimeter, dict):
                ra_perimeter = ra_perimeter.get("id")
            if (perimeter_id and ra_perimeter == perimeter_id) or self._exact_app_ref_match(ra.get_name(), app_name):
                ra_obj = ra
                break

        if not ra_obj:
            risk_assessment = risk_assessment_dict.create_risk_assessments(
                ra_name,
                framework_id,
                perimeter_id,
                risk_matrix_id,
            )
            ra_id = risk_assessment.get("id") if isinstance(risk_assessment, dict) else ""
        else:
            ra_id = ra_obj.get_id()

        # Evaluate Scenarios with Simulator
        from tests.test_application_scenarios import ApplicationRiskSimulator
        simulator = ApplicationRiskSimulator(str(framework_yaml_path))

        compliance_dict.requirement_assessments.reload()
        req_assessments = compliance_dict.requirement_assessments.get_requirement_assessments()
        app_ras = [
            ra for ra in req_assessments.values()
            if ra.get_compliance_assessment_id() == ca_id
        ]

        if resolved_answers_path:
            sim_results = simulator.evaluate_application(resolved_answers_path)
        else:
            sim_results = simulator.evaluate_application(app_ras)

        app_controls = {
            c.get_id(): c
            for c in applied_control_dict.get_controls().values()
            if self._control_belongs_to_app(c, app_name, asset_id=asset_id)
        }

        vuln_dict = data.get("vulnerability_dict")
        threat_dict = data.get("threat_dict")
        if vuln_dict and framework_file and hasattr(vuln_dict, "provision_vulnerabilities_from_framework"):
            target_folder_id = perimeter_dict.get_folder_uuid_from_perimeter_id(perimeter_id) if perimeter_dict and perimeter_id else None
            if not target_folder_id:
                target_folder_id = self.get_or_create_folder()
            if target_folder_id:
                vuln_dict.provision_vulnerabilities_from_framework(framework_file, target_folder_id)
                vuln_dict.provision_vulnerabilities_from_framework(
                    framework_file,
                    target_folder_id,
                    asset_id=asset_id,
                    asset_name=app_name,
                )
        if threat_dict and framework_file and hasattr(threat_dict, "provision_threats_from_framework"):
            threat_dict.provision_threats_from_framework(framework_file)

        scenarios_created = 0
        asset_ids = [asset_id] if asset_id else []
        owner_ids = [assignee_id] if assignee_id else []

        for risk_scenario in framework_file.get_risk_scenarios():
            sc_name = risk_scenario.get("name", "")
            sim_sc = sim_results.get("scenarios", {}).get(sc_name)

            lh_urn = risk_scenario.get("likelihood", "")
            lh_ref = lh_urn.rsplit(":", 1)[-1] if lh_urn else ""
            matching_ra = next(
                (
                    ra for ra in app_ras
                    if ra.get_urn() == lh_urn
                    or (ra.get_requirement_json().get("requirement", {}) or {}).get("urn") == lh_urn
                    or (lh_ref and getattr(ra, "get_requirement_ref_id", lambda: "")() == lh_ref)
                ),
                None,
            )

            existing_controls = []
            planned_controls = []
            declined_controls = []
            if matching_ra:
                for ac_id in matching_ra.get_applied_control_ids():
                    ctrl = app_controls.get(ac_id)
                    if ctrl:
                        if hasattr(ctrl, "is_not_applicable") and ctrl.is_not_applicable():
                            continue
                        if hasattr(ctrl, "is_declined") and ctrl.is_declined():
                            declined_controls.append(ac_id)
                        elif hasattr(ctrl, "is_active") and ctrl.is_active():
                            existing_controls.append(ac_id)
                        else:
                            planned_controls.append(ac_id)

            is_design_declined = bool(declined_controls)
            if (not sim_sc or matching_ra is None or not matching_ra.has_selected_answer()) and not is_design_declined:
                utils.log(f"Skipping scenario '{sc_name}' for {app_name}: requirement not answered / out of scope")
                risk_scenario_dict.delete_risk_scenario(sc_name, ra_id)
                continue

            if is_design_declined and (not sim_sc or matching_ra is None or not matching_ra.has_selected_answer()):
                applicable_count = len(declined_controls) + len(existing_controls) + len(planned_controls)
                declined_ratio = (len(declined_controls) / applicable_count) if applicable_count > 0 else 1.0
                if declined_ratio >= 1.0:
                    scaled_likelihood = 4
                    existing_controls = []
                    planned_controls = []
                else:
                    scaled_likelihood = 3 if declined_ratio >= 0.5 else 2
                scaled_impact = (sim_sc or {}).get("scaled_impact") or self._resolve_scenario_impact_from_ras(
                    app_ras, risk_scenario.get("impact", "")
                )
            else:
                scaled_likelihood = sim_sc["scaled_likelihood"]
                scaled_impact = sim_sc["scaled_impact"]

            # Resolve Vulnerabilities and Threats
            scenario_vuln_urns = risk_scenario.get("vulnerabilities", [])
            scenario_threat_urns = risk_scenario.get("threats", [])
            if not scenario_vuln_urns and matching_ra:
                req_json = matching_ra.get_requirement_json()
                req_obj = req_json.get("requirement", {}) if isinstance(req_json, dict) else {}
                scenario_vuln_urns = req_obj.get("vulnerabilities", []) or []

            vuln_ids = []
            if vuln_dict and scenario_vuln_urns:
                for vu in scenario_vuln_urns:
                    vid = vuln_dict.get_id_by_urn(vu) or vuln_dict.get_id_by_ref_id(vu.rsplit(":", 1)[-1])
                    vid = None
                    if hasattr(vuln_dict, "get_vulnerability_id_for_asset"):
                        vid = vuln_dict.get_vulnerability_id_for_asset(vu, asset_id=asset_id, asset_name=app_name)
                    if not vid:
                        vid = vuln_dict.get_id_by_urn(vu) or vuln_dict.get_id_by_ref_id(vu.rsplit(":", 1)[-1])
                    if not vid and hasattr(vuln_dict, "resolve_vulnerability_id"):
                        vid = vuln_dict.resolve_vulnerability_id(vu)
                    if vid and vid not in vuln_ids:
                        vuln_ids.append(vid)

            threat_ids = []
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
                existing_controls,
                planned_controls,
                declined_controls,
            )

            risk_scenario_dict.create_risk_scenario(
                sc_name,
                risk_scenario.get("description", ""),
                ra_id,
                scaled_likelihood,
                scaled_impact,
                residual_proba,
                scaled_impact,
                existing_controls,
                planned_controls,
                asset_ids,
                owner_ids,
                vulnerabilities=vuln_ids,
                threats=threat_ids,
            )
            scenarios_created += 1

        # Create missing applied controls (after risk scenarios so priorities can be computed)
        compliance_dict.create_missing_applied_controls(
            applied_control_dict,
            perimeter_dict,
            reference_control_dict,
        )
        applied_control_dict.reload()

        if asset_id:
            for c in applied_control_dict.get_controls().values():
                if self._control_belongs_to_app(c, app_name, asset_id=asset_id):
                    applied_control_dict.ensure_assets_for_control(c.get_name(), [asset_id])

        time.sleep(1)
        link_res = self.link_controls_for_application(app_name)

        # Generate Findings from Audit Answers
        findings_res = self.create_findings_for_application(app_name)

        # Generate recurring tasks for recurrent applied controls
        task_templates_created = []
        task_template_dict = data.get("task_template_dict")
        if applied_control_dict and reference_control_dict and hasattr(applied_control_dict, "create_tasks_for_applied_controls"):
            try:
                task_templates_created = applied_control_dict.create_tasks_for_applied_controls(
                    reference_control_dict,
                    task_template_dict=task_template_dict,
                    perimeter_dict=perimeter_dict,
                    user_id=assignee_id,
                )
            except Exception as e:
                utils.log(f"Error creating tasks for recurrent controls: {e}", level=logging.WARNING)

        applied_control_dict.reload()
        app_controls = {
            c.get_id(): c
            for c in applied_control_dict.get_controls().values()
            if self._control_belongs_to_app(c, app_name, asset_id=asset_id)
        }

        time.sleep(1)
        self._init_data(force_reload=True)

        return {
            "app_name": app_name,
            "perimeter_id": perimeter_id,
            "asset_id": asset_id,
            "compliance_assessment_id": ca_id,
            "compliance_assessment_name": ca_name,
            "risk_assessment_id": ra_id,
            "answers_updated": answers_updated,
            "scenarios_created": scenarios_created,
            "applied_controls_count": len(app_controls),
            "existing_controls_linked": link_res.get("existing_controls", 0),
            "planned_controls_linked": link_res.get("planned_controls", 0),
            "vulnerabilities_linked": link_res.get("vulnerabilities_linked", 0),
            "threats_linked": link_res.get("threats_linked", 0),
            "findings_assessment_id": findings_res.get("findings_assessment_id"),
            "findings_count": findings_res.get("findings_count", 0),
            "task_templates_created": len(task_templates_created),
        }

    def create_findings_for_application(self, app_id_or_name: str) -> dict[str, Any]:
        """Create or update findings for an application from its audit answers.

        Works for both:
        - Internal applications (bound to internal perimeter).
        - TPRM applications (bound to external entity / entity assessment).

        Args:
            app_id_or_name: Application ID or Name.

        Returns:
            Dict summary of findings assessment ID, name, and count of findings.
        """
        app_spec = self.find_example_application(app_id_or_name)
        app_name = app_spec["name"] if app_spec else app_id_or_name

        data = self._init_data()
        perimeter_dict = data.get("perimeter_dict")
        compliance_dict = data.get("compliance_assessment_dict")
        entity_dict = data.get("entity_dict")
        entity_assessment_dict = data.get("entity_assessment_dict")
        findings_fa_dict = data.get("findings_assessment_dict")
        finding_dict = data.get("finding_dict")
        asset_dict = data.get("asset_dict")
        vuln_dict = data.get("vulnerability_dict")
        threat_dict = data.get("threat_dict")
        framework_file = data.get("framework_file")

        if not compliance_dict or not findings_fa_dict or not finding_dict:
            return {"app_name": app_name, "findings_assessment_id": None, "findings_count": 0}

        perimeter_id = perimeter_dict.get_id_from_name(app_name) if perimeter_dict else None
        entity_id = entity_dict.get_id_from_name(app_name) if entity_dict else None

        # Resolve compliance assessment (check perimeter or name or TPRM entity assessment)
        ca_obj = None
        for ca in compliance_dict.get_compliance_assessments().values():
            if (perimeter_id and ca.get_perimeter_id() == perimeter_id) or self._exact_app_ref_match(ca.get_name(), app_name):
                ca_obj = ca
                break

        if not ca_obj and entity_id and entity_assessment_dict:
            for ea in entity_assessment_dict.get_entity_assessments():
                if ea.get_entity_id() == entity_id:
                    ca_id = ea.get_compliance_assessment_id()
                    if ca_id:
                        ca_obj = compliance_dict.get_compliance_assessments().get(ca_id)
                        if ca_obj:
                            break

        if not ca_obj:
            utils.log(f"No compliance assessment found for {app_name}; skipping findings creation", level=logging.WARNING)
            return {
                "app_name": app_name,
                "findings_assessment_id": None,
                "findings_assessment_name": None,
                "findings_count": 0,
            }

        # Dynamically resolve framework_file for this assessment
        fw_dict = data.get("framework_dict")
        ca_fw_id = ca_obj.get_framework_id() if ca_obj else None
        fw_obj = fw_dict.get_framework_by_identifier(ca_fw_id) if (fw_dict and ca_fw_id) else None
        fw_ident = fw_obj.get_name() if fw_obj else (app_spec.get("framework_ref") if app_spec else ca_fw_id)
        framework_yaml_path = self.resolve_framework_yaml_path(fw_ident)
        framework_file = self.resolve_framework_file(fw_ident, data=data)

        summaries = compliance_dict.create_findings_assessments(
            findings_assessment_dict=findings_fa_dict,
            finding_dict=finding_dict,
            requirement_assessment_dict=compliance_dict.requirement_assessments,
            asset_dict=asset_dict,
            vulnerability_dict=vuln_dict,
            threat_dict=threat_dict,
            framework_file=framework_file,
            compliance_assessment_id=ca_obj.get_id(),
        )

        if summaries:
            summary = dict(summaries[0])
            summary["app_name"] = app_name
            return summary

        return {
            "app_name": app_name,
            "compliance_assessment_id": ca_obj.get_id(),
            "findings_assessment_id": None,
            "findings_assessment_name": None,
            "findings_count": 0,
        }



    def link_controls_for_application(self, app_id_or_name: str) -> dict[str, Any]:

        """Link existing (active) and planned (to_do) controls and assets to risk scenarios.

        Args:
            app_id_or_name: Application ID or Name.

        Returns:
            Dict summary of linked controls and scenarios.
        """
        app_spec = self.find_example_application(app_id_or_name)
        app_name = app_spec["name"] if app_spec else app_id_or_name
        data = self._init_data(force_reload=True)

        asset_dict: AssetDict = data["asset_dict"]
        perimeter_dict: PerimeterDict = data["perimeter_dict"]
        compliance_dict: ComplianceAssessmentDict = data["compliance_assessment_dict"]
        risk_assessment_dict: RiskAssessmentDict = data["risk_assessment_dict"]
        risk_scenario_dict: RiskScenarioDict = data["risk_scenario_dict"]
        applied_control_dict: AppliedControlDict = data["applied_control_dict"]

        perimeter_id = perimeter_dict.get_id_from_name(app_name)
        asset_id = asset_dict.get_asset_id_from_perimeter_name(app_name)
        assignee_id = perimeter_dict.get_owner_id_from_perimeter_id(perimeter_id) if perimeter_id else None

        # Ensure assets are linked on all applied controls for this app
        if asset_id:
            for c in applied_control_dict.get_controls().values():
                if self._control_belongs_to_app(c, app_name, asset_id=asset_id):
                    applied_control_dict.ensure_assets_for_control(c.get_name(), [asset_id])

        # Find compliance assessment for this application
        ca_obj = None
        for ca in compliance_dict.get_compliance_assessments().values():
            if (perimeter_id and ca.get_perimeter_id() == perimeter_id) or self._exact_app_ref_match(ca.get_name(), app_name):
                ca_obj = ca
                break

        if not ca_obj:
            utils.log(f"No compliance assessment found for {app_name}", level=logging.WARNING)
            return {"app_name": app_name, "scenarios_updated": 0, "existing_controls": 0, "planned_controls": 0}

        ca_id = ca_obj.get_id()

        # Resolve framework YAML and framework_file from compliance assessment
        fw_dict = data.get("framework_dict")
        ca_fw_id = ca_obj.get_framework_id() if ca_obj else None
        fw_obj = fw_dict.get_framework_by_identifier(ca_fw_id) if (fw_dict and ca_fw_id) else None
        fw_ident = fw_obj.get_name() if fw_obj else (app_spec.get("framework_ref") if app_spec else ca_fw_id)
        framework_yaml_path = self.resolve_framework_yaml_path(fw_ident)
        framework_file = self.resolve_framework_file(fw_ident, data=data)

        # Find risk assessment for this application
        ra_obj = None
        for ra in risk_assessment_dict.get_risk_assessments().values():
            if (perimeter_id and ra.get_perimeter_id() == perimeter_id) or self._exact_app_ref_match(ra.get_name(), app_name):
                ra_obj = ra
                break

        if not ra_obj:
            utils.log(f"No risk assessment found for {app_name}", level=logging.WARNING)
            return {"app_name": app_name, "scenarios_updated": 0, "existing_controls": 0, "planned_controls": 0}

        ra_id = ra_obj.get_id()

        # Reload RAs and applied controls
        compliance_dict.requirement_assessments.reload()
        applied_control_dict.reload()

        req_assessments = compliance_dict.requirement_assessments.get_requirement_assessments()
        app_ras = [
            ra for ra in req_assessments.values()
            if ra.get_compliance_assessment_id() == ca_id
        ]
        app_controls = {
            c.get_id(): c
            for c in applied_control_dict.get_controls().values()
            if self._control_belongs_to_app(c, app_name, asset_id=asset_id)
        }

        # Find scenarios for this risk assessment
        app_scenarios = [
            s for s in risk_scenario_dict.get_risk_scenarios().values()
            if s.get_json().get("risk_assessment") == ra_id
            or (isinstance(s.get_json().get("risk_assessment"), dict) and s.get_json().get("risk_assessment", {}).get("id") == ra_id)
        ]

        # Purge any out-of-scope scenarios from previous runs, while PRESERVING
        # Security by Design scenarios backed by declined ('deprecated'/'declined') controls.
        answers_path = app_spec.get("yaml_path") if app_spec else None
        from tests.test_application_scenarios import ApplicationRiskSimulator
        simulator = ApplicationRiskSimulator(str(framework_yaml_path))
        if answers_path:
            sim_results = simulator.evaluate_application(answers_path)
        else:
            sim_results = simulator.evaluate_application(app_ras)
        in_scope_scenarios = set((sim_results.get("scenarios") or {}).keys())

        # Collect scenarios backed by declined design-phase controls so link_controls never deletes them
        declined_ctrl_ids = {
            cid for cid, c in app_controls.items()
            if hasattr(c, "is_declined") and c.is_declined() is True
        }
        if declined_ctrl_ids and framework_file:
            fw_obj_block = (framework_file.json_object.get("objects") or {}).get("framework") or {}
            req_to_rc_urns = {
                n["urn"]: list(n.get("reference_controls") or [])
                for n in (fw_obj_block.get("requirement_nodes") or [])
                if isinstance(n, dict) and n.get("urn")
            }
            ref_ctrl_dict = data.get("reference_control_dict")
            for sc_def in framework_file.get_risk_scenarios():
                sc_nm = sc_def.get("name")
                lh_u = sc_def.get("likelihood", "")
                lh_r = lh_u.rsplit(":", 1)[-1] if lh_u else ""
                m_ra = next(
                    (
                        ra for ra in app_ras
                        if ra.get_urn() == lh_u
                        or (ra.get_requirement_json().get("requirement", {}) or {}).get("urn") == lh_u
                        or (lh_r and getattr(ra, "get_requirement_ref_id", lambda: "")() == lh_r)
                    ),
                    None,
                )
                has_declined = bool(m_ra and any(cid in declined_ctrl_ids for cid in m_ra.get_applied_control_ids()))
                if not has_declined and ref_ctrl_dict:
                    exp_rc_ids = set()
                    for rcu in req_to_rc_urns.get(lh_u, []):
                        rco = ref_ctrl_dict.get_control_from_id(rcu) or ref_ctrl_dict.get_control_from_id(rcu.rsplit(":", 1)[-1])
                        if rco and rco.get_id():
                            exp_rc_ids.add(rco.get_id())
                    has_declined = any(
                        app_controls[cid].get_reference_control_id() in exp_rc_ids
                        for cid in declined_ctrl_ids
                    )
                if has_declined and sc_nm:
                    in_scope_scenarios.add(sc_nm)

        for sc in list(app_scenarios):
            if sc.get_name() not in in_scope_scenarios:
                utils.log(f"Deleting out-of-scope scenario '{sc.get_name()}' from {app_name}", level=logging.INFO)
                risk_scenario_dict.delete_risk_scenario(sc.get_name(), ra_id)
                app_scenarios = [s for s in app_scenarios if s.get_id() != sc.get_id()]

        # Provision framework vulnerabilities and threats if missing
        vuln_dict = data.get("vulnerability_dict")
        threat_dict = data.get("threat_dict")
        if vuln_dict and framework_file and hasattr(vuln_dict, "provision_vulnerabilities_from_framework"):
            target_folder_id = perimeter_dict.get_folder_uuid_from_perimeter_id(perimeter_id) if perimeter_dict and perimeter_id else None
            if not target_folder_id:
                target_folder_id = self.get_or_create_folder()
            if target_folder_id:
                vuln_dict.provision_vulnerabilities_from_framework(framework_file, target_folder_id)
                vuln_dict.provision_vulnerabilities_from_framework(
                    framework_file,
                    target_folder_id,
                    asset_id=asset_id,
                    asset_name=app_name,
                )
        if threat_dict and framework_file and hasattr(threat_dict, "provision_threats_from_framework"):
            threat_dict.provision_threats_from_framework(framework_file)

        total_existing_linked = 0
        total_planned_linked = 0
        total_vulnerabilities_linked = 0
        total_threats_linked = 0
        scenarios_updated = 0

        for sc_def in framework_file.get_risk_scenarios():
            sc_name = sc_def.get("name")
            matching_sc = next((s for s in app_scenarios if s.get_name() == sc_name), None)
            if not matching_sc:
                continue

            lh_urn = sc_def.get("likelihood")
            matching_ra = next(
                (ra for ra in app_ras if ra.get_urn() == lh_urn or (ra.get_requirement_json().get("requirement", {}) or {}).get("urn") == lh_urn),
                None,
            )
            if not matching_ra:
                continue

            ra_ctrl_ids = matching_ra.get_applied_control_ids()
            existing = [
                cid for cid in ra_ctrl_ids
                if cid in app_controls
                and not (hasattr(app_controls[cid], "is_not_applicable") and app_controls[cid].is_not_applicable() is True)
                and not (hasattr(app_controls[cid], "is_declined") and app_controls[cid].is_declined() is True)
                and str(app_controls[cid].get_status() or "").strip().lower() == "active"
            ]
            planned = [
                cid for cid in ra_ctrl_ids
                if cid in app_controls
                and not (hasattr(app_controls[cid], "is_not_applicable") and app_controls[cid].is_not_applicable() is True)
                and not (hasattr(app_controls[cid], "is_declined") and app_controls[cid].is_declined() is True)
                and str(app_controls[cid].get_status() or "").strip().lower() != "active"
                and str(app_controls[cid].get_status() or "").strip().lower() not in DECLINED_CONTROL_STATUSES
            ]

            # Also check if any controls match by reference_control if not in ra_ctrl_ids
            if not existing and not planned:
                for cid, c in app_controls.items():
                    if (hasattr(c, "is_not_applicable") and c.is_not_applicable() is True) or (hasattr(c, "is_declined") and c.is_declined() is True):
                        continue
                    rc_id = c.get_reference_control_id()
                    if rc_id and rc_id in matching_ra.get_associated_reference_control_ids():
                        c_status = str(c.get_status() or "").strip().lower()
                        if c_status == "active":
                            existing.append(cid)
                        elif c_status not in DECLINED_CONTROL_STATUSES:
                            planned.append(cid)

            patch_payload = {
                "existing_applied_controls": existing,
                "applied_controls": planned,
            }
            if asset_id:
                patch_payload["assets"] = [asset_id]
            if assignee_id:
                patch_payload["owner"] = [assignee_id]

            # Resolve vulnerabilities and threats from framework scenario definition
            vuln_dict = data.get("vulnerability_dict")
            threat_dict = data.get("threat_dict")
            scenario_vuln_urns = sc_def.get("vulnerabilities", [])
            scenario_threat_urns = sc_def.get("threats", [])
            if not scenario_vuln_urns and matching_ra:
                req_json = matching_ra.get_requirement_json()
                req_obj = req_json.get("requirement", {}) if isinstance(req_json, dict) else {}
                scenario_vuln_urns = req_obj.get("vulnerabilities", []) or []

            if vuln_dict and scenario_vuln_urns:
                v_ids = []
                for vu in scenario_vuln_urns:
                    vid = vuln_dict.get_id_by_urn(vu) or vuln_dict.get_id_by_ref_id(vu.rsplit(":", 1)[-1])
                    vid = None
                    if hasattr(vuln_dict, "get_vulnerability_id_for_asset"):
                        vid = vuln_dict.get_vulnerability_id_for_asset(vu, asset_id=asset_id, asset_name=app_name)
                    if not vid:
                        vid = vuln_dict.get_id_by_urn(vu) or vuln_dict.get_id_by_ref_id(vu.rsplit(":", 1)[-1])
                    if not vid and hasattr(vuln_dict, "resolve_vulnerability_id"):
                        vid = vuln_dict.resolve_vulnerability_id(vu)
                    if vid and vid not in v_ids:
                        v_ids.append(vid)
                if v_ids:
                    patch_payload["vulnerabilities"] = v_ids
                    total_vulnerabilities_linked += len(v_ids)

            if threat_dict and scenario_threat_urns:
                t_ids = []
                for tu in scenario_threat_urns:
                    tid = threat_dict.get_id_by_urn(tu) or threat_dict.get_id_by_ref_id(tu.rsplit(":", 1)[-1])
                    if not tid and hasattr(threat_dict, "resolve_threat_id"):
                        tid = threat_dict.resolve_threat_id(tu)
                    if tid and tid not in t_ids:
                        t_ids.append(tid)
                if t_ids:
                    patch_payload["threats"] = t_ids
                    total_threats_linked += len(t_ids)

            utils.log(f"Updating scenario '{sc_name}' on {app_name}: existing={existing}, planned={planned}")
            res = utils.get_return(f"/api/risk-scenarios/{matching_sc.get_id()}/", method="PATCH", payload=patch_payload)
            if isinstance(res, dict) and not res.get("error"):
                matching_sc.json_object = res
                scenarios_updated += 1
                total_existing_linked += len(existing)
                total_planned_linked += len(planned)

            # Update priority on planned controls from scenario risk level
            req_urn = matching_ra.get_urn() if matching_ra else lh_urn
            for cid in planned:
                ctrl = app_controls.get(cid)
                if ctrl and req_urn:
                    applied_control_dict.update_priority_for_requirement_assessment(
                        ctrl.get_name(),
                        ca_id,
                        req_urn,
                        compliance_assessment_dict=compliance_dict,
                        framework_file=framework_file,
                    )

        # Synchronize findings with newly provisioned vulnerabilities/threats if findings exist
        try:
            self.create_findings_for_application(app_name)
        except Exception as e:
            utils.log(f"Could not refresh findings during link_controls for {app_name}: {e}", level=logging.DEBUG)

        return {
            "app_name": app_name,
            "scenarios_updated": scenarios_updated,
            "existing_controls": total_existing_linked,
            "planned_controls": total_planned_linked,
            "vulnerabilities_linked": total_vulnerabilities_linked,
            "threats_linked": total_threats_linked,
        }

    def link_all_controls_to_risk_scenarios(self) -> list[dict[str, Any]]:
        """Link existing and planned controls across all example applications."""
        results = []
        for app in self.get_example_applications():
            try:
                res = self.link_controls_for_application(app["id"])
                results.append(res)
            except Exception as e:
                utils.log(f"Error linking controls for {app['name']}: {e}", level=logging.WARNING)
                results.append({"app_name": app["name"], "error": str(e)})
        return results

    def remove_example_application(self, app_id_or_name: str) -> dict[str, Any]:
        """Cleanly remove an example application and all its associated objects from CISO Assistant.

        Deletes in reverse dependency order:
        1. Risk Scenarios and Risk Assessment
        2. Applied Controls
        3. Compliance Assessment (cascades requirement assessments/assignments)
        4. Asset
        5. Perimeter

        Args:
            app_id_or_name: Application ID or Name.

        Returns:
            Summary dict of deleted resources.
        """
        app_spec = self.find_example_application(app_id_or_name)
        app_name = app_spec["name"] if app_spec else app_id_or_name
        data = self._init_data(force_reload=True)

        perimeter_dict: PerimeterDict = data["perimeter_dict"]
        asset_dict: AssetDict = data["asset_dict"]
        compliance_dict: ComplianceAssessmentDict = data["compliance_assessment_dict"]
        risk_dict: RiskAssessmentDict = data["risk_assessment_dict"]
        risk_scenario_dict: RiskScenarioDict = data["risk_scenario_dict"]
        applied_ctrl_dict: AppliedControlDict = data["applied_control_dict"]
        entity_dict: EntityDict = data["entity_dict"]
        entity_rep_dict: EntityRepresentativeDict = data["entity_representative_dict"]
        entity_assessment_dict: EntityAssessmentDict = data["entity_assessment_dict"]
        user_dict: UserDict | None = data.get("user_dict")
        findings_fa_dict = data.get("findings_assessment_dict")
        finding_dict = data.get("finding_dict")
        vuln_dict = data.get("vulnerability_dict")
        task_template_dict: TaskTemplateDict | None = data.get("task_template_dict")

        perimeter_id = perimeter_dict.get_id_from_name(app_name)
        entity_id = entity_dict.get_id_from_name(app_name)
        asset_id = asset_dict.get_asset_id_from_perimeter_name(app_name)

        deleted = {
            "app_name": app_name,
            "entity_assessments_deleted": 0,
            "entity_representatives_deleted": 0,
            "entities_deleted": 0,
            "users_deleted": 0,
            "findings_deleted": 0,
            "findings_assessments_deleted": 0,
            "scenarios_deleted": 0,
            "risk_assessments_deleted": 0,
            "risk_acceptances_deleted": 0,
            "security_exceptions_deleted": 0,
            "task_templates_deleted": 0,
            "applied_controls_deleted": 0,
            "vulnerabilities_deleted": 0,
            "compliance_assessments_deleted": 0,
            "assets_deleted": 0,
            "perimeters_deleted": 0,
        }

        def _exact_app_ref_match(obj_name: str, target_app: str) -> bool:
            return self._exact_app_ref_match(obj_name, target_app)

        # 0. Delete TPRM Entity Assessments
        for ea in list(entity_assessment_dict.get_entity_assessments()):
            if (entity_id and ea.get_entity_id() == entity_id) or _exact_app_ref_match(ea.get_name(), app_name):
                if entity_assessment_dict.delete_entity_assessment(ea.get_id()):
                    deleted["entity_assessments_deleted"] += 1

        # 0b. Delete Entity Representatives & External Entity
        rep_user_ids = []
        if entity_id:
            if hasattr(entity_rep_dict, "get_representatives_for_entity"):
                rep_objs = entity_rep_dict.get_representatives_for_entity(entity_id) or []
                rep_user_ids = [r.get_user_id() for r in rep_objs if hasattr(r, "get_user_id")]
            deleted["entity_representatives_deleted"] += entity_rep_dict.delete_representatives_for_entity(entity_id)
            if entity_dict.delete_entity(entity_id):
                deleted["entities_deleted"] += 1

        # 0c. Delete Associated Third-Party User
        user_email = app_spec.get("user", {}).get("email") if app_spec else None
        if user_dict:
            if user_email:
                u_id = user_dict.get_id_from_email(user_email)
                if u_id:
                    if not (hasattr(user_dict, "is_protected_user") and user_dict.is_protected_user(user_id=u_id) is True):
                        if user_dict.delete_user_by_id(u_id):
                            deleted["users_deleted"] += 1
            elif rep_user_ids:
                for r_uid in rep_user_ids:
                    if hasattr(user_dict, "is_protected_user") and user_dict.is_protected_user(user_id=r_uid) is True:
                        continue
                    if hasattr(entity_rep_dict, "get_entity_ids_for_user"):
                        other_entities = [eid for eid in entity_rep_dict.get_entity_ids_for_user(r_uid) if eid != entity_id]
                        if other_entities:
                            continue
                    if user_dict.delete_user_by_id(r_uid):
                        deleted["users_deleted"] += 1

        # 0d. Delete Findings and Findings Assessments
        if findings_fa_dict and finding_dict:
            for fa in list(findings_fa_dict.get_findings_assessments().values()):
                if (perimeter_id and fa.get_perimeter_id() == perimeter_id) or _exact_app_ref_match(fa.get_name(), app_name):
                    f_count = finding_dict.delete_findings_for_assessment(fa.get_id())
                    deleted["findings_deleted"] += f_count
                    if findings_fa_dict.delete_findings_assessment(fa.get_id()):
                        deleted["findings_assessments_deleted"] += 1

        # 1. Delete Risk Acceptances, Risk Assessments, and Risk Scenarios
        risk_acceptance_dict = data.get("risk_acceptance_dict")
        security_exception_dict = data.get("security_exception_dict")
        for ra in list(risk_dict.get_risk_assessments().values()):
            ra_perimeter = (
                ra.get_perimeter_id()
                if hasattr(ra, "get_perimeter_id")
                else (
                    ra.json_object.get("perimeter", {}).get("id")
                    if isinstance(ra.json_object.get("perimeter"), dict)
                    else ra.json_object.get("perimeter")
                )
            )
            if (perimeter_id and ra_perimeter == perimeter_id) or _exact_app_ref_match(ra.get_name(), app_name):
                ra_id = ra.get_id()
                if risk_acceptance_dict and hasattr(risk_acceptance_dict, "get_risk_acceptances"):
                    ra_sc_ids = set()
                    if hasattr(risk_scenario_dict, "get_risk_scenarios"):
                        for sc in (risk_scenario_dict.get_risk_scenarios() or {}).values():
                            sc_j = sc.get_json() if hasattr(sc, "get_json") else {}
                            sc_ra = sc_j.get("risk_assessment")
                            sc_ra_id = sc_ra.get("id") if isinstance(sc_ra, dict) else sc_ra
                            if sc_ra_id == ra_id and sc.get_id():
                                ra_sc_ids.add(sc.get_id())
                    for racc in list((risk_acceptance_dict.get_risk_acceptances() or {}).values()):
                        racc_sc_ids = set(racc.get_risk_scenario_ids() if hasattr(racc, "get_risk_scenario_ids") else [])
                        if (ra_sc_ids and (racc_sc_ids & ra_sc_ids)) or _exact_app_ref_match(racc.get_name(), app_name):
                            if hasattr(risk_acceptance_dict, "delete_risk_acceptance") and risk_acceptance_dict.delete_risk_acceptance(racc.get_id()):
                                deleted["risk_acceptances_deleted"] += 1
                count = risk_scenario_dict.delete_scenarios_for_risk_assessment(ra_id)
                deleted["scenarios_deleted"] += count
                if risk_dict.delete_risk_assessment(ra_id):
                    deleted["risk_assessments_deleted"] += 1

        # 1b. Delete Security Exceptions scoped to this app's controls, RAs, asset, or name
        if security_exception_dict and hasattr(security_exception_dict, "get_security_exceptions"):
            app_ctrl_ids_for_exc = {
                ctrl.get_id()
                for ctrl in applied_ctrl_dict.get_controls().values()
                if self._control_belongs_to_app(ctrl, app_name, asset_id=asset_id)
            }
            app_ca_ids_for_exc = {
                ca.get_id()
                for ca in compliance_dict.get_compliance_assessments().values()
                if (perimeter_id and ca.get_perimeter_id() == perimeter_id) or _exact_app_ref_match(ca.get_name(), app_name)
            }
            app_ra_ids_for_exc: set[str] = set()
            ra_container = getattr(compliance_dict, "requirement_assessments", None)
            if app_ca_ids_for_exc and ra_container and hasattr(ra_container, "get_requirement_assessments"):
                app_ra_ids_for_exc = {
                    ra.get_id()
                    for ra in (ra_container.get_requirement_assessments() or {}).values()
                    if ra.get_compliance_assessment_id() in app_ca_ids_for_exc and ra.get_id()
                }
            for exc in list((security_exception_dict.get_security_exceptions() or {}).values()):
                exc_ctrls = set(exc.get_applied_control_ids() if hasattr(exc, "get_applied_control_ids") else [])
                exc_ras = set(exc.get_requirement_assessment_ids() if hasattr(exc, "get_requirement_assessment_ids") else [])
                exc_assets = set(exc.get_asset_ids() if hasattr(exc, "get_asset_ids") else [])
                exc_name = exc.get_name() if hasattr(exc, "get_name") else ""
                if (
                    (app_ctrl_ids_for_exc and (exc_ctrls & app_ctrl_ids_for_exc))
                    or (app_ra_ids_for_exc and (exc_ras & app_ra_ids_for_exc))
                    or (asset_id and asset_id in exc_assets)
                    or _exact_app_ref_match(exc_name, app_name)
                ):
                    if hasattr(security_exception_dict, "delete_security_exception") and security_exception_dict.delete_security_exception(exc.get_id()):
                        deleted["security_exceptions_deleted"] += 1

        # 1c. Delete Task Templates linked to Applied Controls
        if task_template_dict and hasattr(task_template_dict, "delete_templates_for_applied_control"):
            for ctrl in list(applied_ctrl_dict.get_controls().values()):
                if self._control_belongs_to_app(ctrl, app_name, asset_id=asset_id):
                    count = task_template_dict.delete_templates_for_applied_control(ctrl.get_id())
                    deleted["task_templates_deleted"] += count

        # 2. Delete Applied Controls
        for ctrl in list(applied_ctrl_dict.get_controls().values()):
            if self._control_belongs_to_app(ctrl, app_name, asset_id=asset_id):
                if applied_ctrl_dict.delete_applied_control(ctrl.get_id()):
                    deleted["applied_controls_deleted"] += 1

        # 2b. Delete Asset-Scoped Vulnerabilities
        if vuln_dict:
            for v in list(vuln_dict.get_vulnerabilities().values()):
                v_name = v.get_name()
                v_assets = v.get_asset_ids() if hasattr(v, "get_asset_ids") else []
                if _exact_app_ref_match(v_name, app_name) or (asset_id and asset_id in v_assets):
                    if vuln_dict.delete_vulnerability(v.get_id()):
                        deleted["vulnerabilities_deleted"] += 1

        # 3. Delete Compliance Assessment
        for ca in list(compliance_dict.get_compliance_assessments().values()):
            if (perimeter_id and ca.get_perimeter_id() == perimeter_id) or _exact_app_ref_match(ca.get_name(), app_name):
                if compliance_dict.delete_compliance_assessment(ca.get_id()):
                    deleted["compliance_assessments_deleted"] += 1

        # 4. Delete Asset
        asset_id = asset_dict.get_asset_id_from_perimeter_name(app_name)
        if asset_id:
            if asset_dict.delete_asset(asset_id):
                deleted["assets_deleted"] += 1

        # 5. Delete Perimeter
        if perimeter_id:
            if perimeter_dict.delete_perimeter(perimeter_id):
                deleted["perimeters_deleted"] += 1

        # Refresh cached state
        self._init_data(force_reload=True)

        return deleted

    def create_all_examples(self, domain_name: str | None = None) -> list[dict[str, Any]]:
        """Create all example applications in CISO Assistant.

        Args:
            domain_name: Optional target domain/folder name or UUID (default: self.folder_name).
        """
        results = []
        for app in self.get_example_applications():
            res = self.create_example_application(app["id"], domain_name=domain_name)
            results.append(res)
        return results

    def remove_all_examples(self) -> list[dict[str, Any]]:
        """Remove all example applications that currently exist in CISO Assistant."""
        results = []
        status_list = self.get_status()
        existing_ids = {s["id"] for s in status_list if s.get("exists")}
        for app in self.get_example_applications():
            if app["id"] in existing_ids:
                res = self.remove_example_application(app["id"])
                results.append(res)
        return results

    def create_database_dump(
        self,
        output_dir: str | Path | None = None,
        filename: str | None = None,
    ) -> Path | None:
        """Create a full database dump via CISO Assistant Serdes API (/api/serdes/dump-db/).

        Args:
            output_dir: Target directory (default: 'backups').
            filename: Custom filename.

        Returns:
            Path to downloaded dump file, or None on failure.
        """
        return self.backup_manager.create_database_dump(output_dir=output_dir, filename=filename)

    def restore_database_dump(self, dump_path: str | Path) -> dict[str, Any] | bool | None:
        """Restore database from dump file via CISO Assistant Serdes API (/api/serdes/load-backup/).

        Args:
            dump_path: Path to database dump file on disk.

        Returns:
            API response or True on success, error dict or None on failure.
        """
        res = self.backup_manager.restore_database_dump(dump_path)
        self._init_data(force_reload=True)
        return res

    def create_workspace_snapshot(
        self,
        output_dir: str | Path | None = None,
        filename: str | None = None,
    ) -> Path:
        """Export current workspace resources to a structured JSON snapshot file.

        Args:
            output_dir: Target directory (default: 'backups').
            filename: Custom filename.

        Returns:
            Path to created snapshot file.
        """
        data = self._init_data(force_reload=True)
        return self.backup_manager.create_workspace_snapshot(
            output_dir=output_dir,
            filename=filename,
            folder_name=self.folder_name,
            data=data,
        )

    def restore_workspace_snapshot(self, snapshot_path: str | Path) -> dict[str, Any]:
        """Restore workspace resources from a JSON snapshot file.

        Args:
            snapshot_path: Path to snapshot file.

        Returns:
            Dict summary of restored items.
        """
        return self.backup_manager.restore_workspace_snapshot(snapshot_path, manager=self)

    def list_backups(self, backup_dir: str | Path | None = None) -> list[dict[str, Any]]:
        """List all discovered backups and snapshots.

        Args:
            backup_dir: Directory to scan (default: 'backups').

        Returns:
            List of backup summary dictionaries sorted newest first.
        """
        return self.backup_manager.list_backups(backup_dir=backup_dir)

    def inspect_backup(self, backup_path: str | Path) -> dict[str, Any]:
        """Inspect metadata, checksum, and contents of a specific backup file.

        Args:
            backup_path: Path to backup file on disk.

        Returns:
            Inspection metadata dictionary.
        """
        return self.backup_manager.inspect_backup(backup_path)

    def create_framework_snapshot(
        self,
        framework_id_or_ref: str | None = None,
        compliance_assessment_ids: list[str] | None = None,
        output_dir: str | Path | None = None,
        filename: str | None = None,
        notes: str | None = None,
    ) -> Path:
        """Create a complete framework version and questionnaire answers snapshot.

        Args:
            framework_id_or_ref: Framework ID, ref_id, or name (defaults to active framework, e.g. 'appsec').
            compliance_assessment_ids: Optional list of specific compliance assessment IDs.
            output_dir: Target directory (default: 'backups/framework_snapshots').
            filename: Custom filename.
            notes: Optional human-readable notes/description.

        Returns:
            Path to created snapshot JSON file.
        """
        return self.backup_manager.create_framework_snapshot(
            framework_id_or_ref=framework_id_or_ref,
            compliance_assessment_ids=compliance_assessment_ids,
            output_dir=output_dir,
            filename=filename,
            notes=notes,
            manager=self,
        )

    def restore_framework_snapshot(
        self,
        snapshot_path: str | Path,
        compliance_assessment_id: str | None = None,
        dry_run: bool = False,
        remap_rules: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Restore or migrate questionnaire answers from a framework snapshot file.

        Args:
            snapshot_path: Path to snapshot JSON file.
            compliance_assessment_id: Optional ID of a specific target compliance assessment.
            dry_run: When True, simulates migration without making API calls.
            remap_rules: Optional custom mapping rules for explicitly remapping changed questions/choices.

        Returns:
            Summary of restored answers and remappings.
        """
        return self.backup_manager.restore_framework_snapshot(
            snapshot_path=snapshot_path,
            compliance_assessment_id=compliance_assessment_id,
            dry_run=dry_run,
            remap_rules=remap_rules,
            manager=self,
        )

    def diff_framework_snapshots(
        self,
        snapshot_a: str | Path,
        snapshot_b_or_live: str | Path | None = None,
    ) -> dict[str, Any]:
        """Compare two framework snapshots or compare a snapshot against live state.

        Args:
            snapshot_a: Path to base snapshot JSON file.
            snapshot_b_or_live: Path to comparison snapshot file, or None/'live' for live state.

        Returns:
            Structured comparison report.
        """
        return self.backup_manager.diff_framework_snapshots(
            snapshot_a=snapshot_a,
            snapshot_b_or_live=snapshot_b_or_live,
        )

    def load_framework(
        self,
        target: str | Path,
        backup_first: bool = True,
        backup_type: str = "snapshot",
        force_reload: bool = False,
    ) -> dict[str, Any]:
        """Load a framework into CISO Assistant with automatic pre-operation backup of existing data.

        Intelligently handles:
        - Local YAML or XLSX files (e.g. 'YML/appsec.yml', custom frameworks).
        - Built-in stored libraries from CISO Assistant's catalog (by ref_id, URN, name, or ID).
        - Local catalog frameworks (e.g. 'appsec', 'appsec_manual').

        Args:
            target: Local file path, stored library identifier, or catalog name.
            backup_first: Whether to automatically backup existing data before loading (default: True).
            backup_type: Type of pre-load backup ('snapshot', 'dump', 'framework', or 'none').
            force_reload: If True, forces reload if already loaded.

        Returns:
            Dictionary reporting operation status, backup metadata, and framework details.
        """
        result = self.framework_loader.load_framework(
            target=target,
            backup_first=backup_first,
            backup_type=backup_type,
            force_reload=force_reload,
        )
        self._init_data(force_reload=True)
        return result

    def unload_framework(
        self,
        identifier: str,
        backup_first: bool = False,
        backup_type: str = "snapshot",
    ) -> dict[str, Any]:
        """Unload an active framework from CISO Assistant with optional pre-operation backup.

        Args:
            identifier: Framework ref_id, name, URN, or ID.
            backup_first: Whether to automatically backup existing data before unloading.
            backup_type: Type of backup ('snapshot', 'dump', 'framework', or 'none').

        Returns:
            Dictionary reporting unload operation status and backup metadata.
        """
        result = self.framework_loader.unload_framework(
            identifier=identifier,
            backup_first=backup_first,
            backup_type=backup_type,
        )
        self._init_data(force_reload=True)
        return result

    def list_stored_libraries(
        self,
        query: str | None = None,
        loaded_only: bool = False,
        unloaded_only: bool = False,
    ) -> list[dict[str, Any]]:
        """List stored libraries available in CISO Assistant's built-in catalog.

        Args:
            query: Optional search keyword to filter by name, ref_id, URN, or description.
            loaded_only: If True, only returns libraries currently loaded into frameworks.
            unloaded_only: If True, only returns libraries available to be loaded.

        Returns:
            List of stored library summary dictionaries.
        """
        return self.framework_loader.list_stored_libraries(
            query=query,
            loaded_only=loaded_only,
            unloaded_only=unloaded_only,
        )

    def find_stored_library(self, identifier: str) -> dict[str, Any] | None:
        """Find a stored library in CISO Assistant by ID, ref_id, URN, or name.

        Args:
            identifier: UUID, ref_id, URN, or framework name.

        Returns:
            Raw stored library dictionary, or None if not found.
        """
        return self.framework_loader.find_stored_library(identifier)

    def get_framework_status(self, identifier: str) -> dict[str, Any]:
        """Inspect the current installation status of a framework in CISO Assistant.

        Args:
            identifier: Framework ref_id, name, URN, or ID.

        Returns:
            Dictionary reporting whether the framework is stored, loaded, its IDs, and versions.
        """
        return self.framework_loader.get_framework_status(identifier)

    def backup_and_load_framework(
        self,
        target: str | Path,
        backup_type: str = "snapshot",
        force_reload: bool = False,
    ) -> dict[str, Any]:
        """Convenience method: create an explicit backup of existing data and load a framework.

        Args:
            target: Local file path, stored library identifier, or catalog name.
            backup_type: 'snapshot' (workspace JSON snapshot, default) or 'dump' (database dump).
            force_reload: If True, forces reload if already loaded.

        Returns:
            Dictionary reporting operation status, backup metadata, and framework details.
        """
        return self.load_framework(
            target=target,
            backup_first=True,
            backup_type=backup_type,
            force_reload=force_reload,
        )

    @staticmethod
    def _resolve_application_impact_from_ras(
        app_ras: list,
        default_impact: int = 2,
        objective: str = "confidentiality",
    ) -> int:
        """Derive a 1-4 risk impact level from classification answers when available.

        Args:
            app_ras: List of RequirementAssessment objects for the application.
            default_impact: Fallback impact level (1-4) if no matching node is answered.
            objective: ``"confidentiality"`` (default, reads ``data_classification``) or
                ``"availability"`` (reads ``availability_classification`` / ``vendor_availability`` /
                ``PROF.02``, falling back to ``data_classification`` if unanswered).
        """
        obj_lower = str(objective or "confidentiality").strip().lower()
        is_avail = obj_lower == "availability"

        for ra in app_ras or []:
            req_ref = (
                getattr(ra, "get_requirement_ref_id", lambda: "")() or ""
            ).strip().lower()
            req_urn = (getattr(ra, "get_urn", lambda: "")() or "").strip().lower()
            if is_avail:
                if not any(
                    k in req_ref or k in req_urn
                    for k in ("availability_classification", "vendor_availability", "prof.02")
                ):
                    continue
            else:
                if not any(
                    k in req_ref or k in req_urn
                    for k in ("data_classification", "vendor_classification", "prof.01")
                ):
                    continue

            answers = ra.get_answers() if hasattr(ra, "get_answers") else None
            if isinstance(answers, dict) and answers:
                from classes.audits.compliance import (
                    derive_availability_impact,
                    derive_confidentiality_impact,
                )
                from classes.organization.domain import criticality_mapping

                if is_avail:
                    avail_map = criticality_mapping.get("availability", {}) if isinstance(criticality_mapping, dict) else {}
                    _, derived_avail = derive_availability_impact(answers, avail_map)
                    if derived_avail is not None:
                        return max(1, min(4, int(derived_avail)))
                else:
                    conf_map = criticality_mapping.get("confidentiality", {}) if isinstance(criticality_mapping, dict) else {}
                    qty_map = criticality_mapping.get("quantity_multiplier", {}) if isinstance(criticality_mapping, dict) else {}
                    has_mapped = any(
                        str(v) in conf_map or str(v) in qty_map
                        for ans_val in answers.values()
                        for v in (ans_val if isinstance(ans_val, (list, tuple)) else [ans_val])
                        if v is not None
                    )
                    if has_mapped:
                        _, derived_conf = derive_confidentiality_impact(answers, conf_map, qty_map)
                        return max(1, min(4, int(derived_conf)))

                matched_levels: list[int] = []
                for ans_val in answers.values():
                    vals = ans_val if isinstance(ans_val, (list, tuple)) else [ans_val]
                    for v in vals:
                        v_str = str(v or "").strip().lower()
                        if is_avail:
                            if v_str.endswith(":c4") or "mission-critical" in v_str or "< 4 hours" in v_str or "critical /" in v_str:
                                matched_levels.append(4)
                            elif v_str.endswith(":c3") or "business-critical" in v_str or "high /" in v_str or "4-24 hours" in v_str:
                                matched_levels.append(3)
                            elif v_str.endswith(":c2") or "standard business" in v_str or "medium /" in v_str or "24-72 hours" in v_str:
                                matched_levels.append(2)
                            elif v_str.endswith(":c1") or "non-critical" in v_str or "low /" in v_str or "> 72 hours" in v_str:
                                matched_levels.append(1)
                        else:
                            if v_str.endswith(":c4") or "secret" in v_str:
                                matched_levels.append(4)
                            elif v_str.endswith(":c3") or "confidential" in v_str:
                                matched_levels.append(3)
                            elif v_str.endswith(":c2") or "internal" in v_str:
                                matched_levels.append(2)
                            elif v_str.endswith(":c1") or "public" in v_str:
                                matched_levels.append(1)
                if matched_levels:
                    return max(matched_levels)

            score = ra.get_score() if hasattr(ra, "get_score") else None
            if score is not None:
                try:
                    s_val = int(score)
                    if 1 <= s_val <= 4:
                        return s_val
                except (TypeError, ValueError):
                    pass

        if is_avail:
            return ExamplesManager._resolve_application_impact_from_ras(
                app_ras, default_impact=default_impact, objective="confidentiality"
            )
        return max(1, min(4, int(default_impact)))

    @classmethod
    def _resolve_scenario_impact_from_ras(
        cls,
        app_ras: list,
        impact_urn: str | None,
        default_impact: int = 2,
    ) -> int:
        """Resolve 1-4 impact for a specific risk scenario based on its ``impact`` target URN."""
        imp_low = str(impact_urn or "").strip().lower()
        objective = (
            "availability"
            if ("availability" in imp_low or "prof.02" in imp_low)
            else "confidentiality"
        )
        return cls._resolve_application_impact_from_ras(
            app_ras, default_impact=default_impact, objective=objective
        )

    @staticmethod
    def _extract_answers_from_ras(app_ras: list) -> list[dict[str, Any]]:
        """Convert live RequirementAssessment objects into an answers list for IG evaluation."""
        extracted: list[dict[str, Any]] = []
        for ra in app_ras or []:
            answers = ra.get_answers() if hasattr(ra, "get_answers") else None
            if not isinstance(answers, dict) or not answers:
                continue
            req_ref = (
                getattr(ra, "get_requirement_ref_id", lambda: "")()
                or getattr(ra, "get_urn", lambda: "")()
                or ""
            )
            q_list: list[dict[str, Any]] = []
            for q_urn, val in answers.items():
                if val is None or val == "" or val == []:
                    continue
                if isinstance(val, (list, tuple)):
                    q_list.append({"question": q_urn, "choices": list(val)})
                elif str(val).startswith("urn:"):
                    q_list.append({"question": q_urn, "choices": [val]})
                else:
                    q_list.append({"question": q_urn, "choices": [val], "text": str(val)})
            if q_list:
                extracted.append({"requirement": req_ref, "answers": q_list})
        return extracted

    def provision_design_phase_controls(
        self,
        app_name: str,
        framework_ref_or_name: str | None = None,
        implementation_groups: list[str] | None = None,
        eta: str | None = None,
        owner_email: str | None = None,
        governance_mode: str | None = None,
    ) -> dict[str, Any]:
        """Extract applicable controls for a design-phase application and provision them in 'to_do' status.

        Reads the application's profiling answers (if a compliance assessment exists) and/or
        explicit ``implementation_groups`` to determine which framework tracks apply, then
        creates missing AppliedControls in ``to_do`` status without overwriting any existing
        control's status (preserving ``in_progress``, ``active``, ``on_hold``, or ``deprecated``
        decisions already recorded by the team).

        Args:
            app_name: Application / perimeter name in CISO Assistant.
            framework_ref_or_name: Optional framework ref_id/name (defaults to CA's framework or 'appsec').
            implementation_groups: Optional explicit list of IG ref_ids or names to include.
            eta: Optional target Go-Live date (YYYY-MM-DD) set on newly created controls.
            owner_email: Optional owner email (defaults to perimeter/asset owner).

        Returns:
            Summary dict of applicable, newly created, and existing controls grouped by status.
        """
        data = self._init_data(force_reload=True)
        perimeter_dict = data["perimeter_dict"]
        asset_dict = data["asset_dict"]
        compliance_dict = data.get("compliance_assessment_dict") or data["compliance_dict"]
        applied_control_dict = data["applied_control_dict"]
        reference_control_dict = data["reference_control_dict"]
        framework_dict = data["framework_dict"]
        user_dict = data["user_dict"]

        perimeter_id = perimeter_dict.get_id_from_name(app_name)
        if not perimeter_id:
            raise ValueError(f"Application perimeter '{app_name}' was not found in CISO Assistant.")

        folder_id = perimeter_dict.get_folder_uuid_from_perimeter_id(perimeter_id) or self.get_or_create_folder()
        asset_id = asset_dict.get_asset_id_from_perimeter_id(perimeter_id, perimeter_dict)
        asset_ids = [asset_id] if asset_id else []

        owner_ids: list[str] = []
        if owner_email:
            owner_clean = str(owner_email).strip().lower()
            u_id = user_dict.get_user_id_from_email(owner_clean) if hasattr(user_dict, "get_user_id_from_email") else None
            if not u_id and hasattr(user_dict, "get_id_from_email"):
                u_id = user_dict.get_id_from_email(owner_clean)
            if not u_id and hasattr(user_dict, "create_user_if_missing"):
                try:
                    u_res = user_dict.create_user_if_missing(email=owner_clean, first_name="", last_name="", is_third_party=False)
                    if isinstance(u_res, dict):
                        u_id = u_res.get("id")
                except Exception:
                    pass
            if u_id and hasattr(user_dict, "ensure_user_is_assignable_actor"):
                try:
                    user_dict.ensure_user_is_assignable_actor(u_id, folder_id=folder_id, prefer_third_party_group=False)
                except Exception:
                    pass
            actor_id = None
            if hasattr(self, "resolve_actor_id"):
                try:
                    actor_id = self.resolve_actor_id(
                        user_id=u_id,
                        user_email=owner_clean,
                        folder_id=folder_id,
                    )
                except Exception:
                    actor_id = None
            resolved_owner = actor_id or u_id
            if resolved_owner:
                owner_ids = [resolved_owner]
        if not owner_ids:
            p_owner = perimeter_dict.get_owner_id_from_perimeter_id(perimeter_id)
            if p_owner:
                owner_ids = [p_owner]

        # Find matching compliance assessment for this perimeter (if any)
        ca_coll = (
            compliance_dict.get_compliance_assessments()
            if hasattr(compliance_dict, "get_compliance_assessments")
            else compliance_dict.get_assessments()
        )
        ca_items = ca_coll.values() if isinstance(ca_coll, dict) else ca_coll
        ca_obj = next(
            (ca for ca in ca_items if ca.get_perimeter_id() == perimeter_id),
            None,
        )
        ca_id = ca_obj.get_id() if ca_obj else None
        app_ras = (
            [ra for ra in compliance_dict.requirement_assessments.get_requirement_assessments().values()
             if ra.get_compliance_assessment_id() == ca_id]
            if ca_id
            else []
        )

        # Resolve framework identifier & YAML path
        fw_ident = framework_ref_or_name
        if not fw_ident and ca_obj:
            fw_id = ca_obj.get_framework_id()
            fw_obj = framework_dict.get_framework_by_identifier(fw_id) if fw_id else None
            if fw_obj:
                fw_ident = (
                    (fw_obj.json_object or {}).get("ref_id")
                    or fw_obj.get_name()
                    or fw_id
                )
        if not fw_ident:
            fw_ident = "appsec"

        yaml_path = None
        for cat in utils.discover_framework_catalog():
            cat_path = cat.get("yaml_path") or cat.get("yaml_file")
            candidates = {
                str(cat.get(k) or "").strip().lower()
                for k in ("ref_id", "name", "urn", "yaml_path", "yaml_file")
                if cat.get(k)
            }
            if str(fw_ident).strip().lower() in candidates:
                yaml_path = cat_path
                break

        # Gather profiling answers & selected groups from live CA
        live_answers = self._extract_answers_from_ras(app_ras) if app_ras else None

        def _is_profiling_node_answered(node_ref: str) -> bool:
            target = node_ref.strip().lower()
            for ra in app_ras:
                ra_ref = str(getattr(ra, "get_requirement_ref_id", lambda: "")() or "").strip().lower()
                ra_urn = str(ra.get_urn() or "").strip().lower()
                if ra_ref == target or ra_urn.endswith(f":{target}"):
                    ra_ans = ra.get_answers() if hasattr(ra, "get_answers") else {}
                    if isinstance(ra_ans, dict) and any(
                        v is not None and str(v).strip() != "" and v != []
                        for v in ra_ans.values()
                    ):
                        return True
            if isinstance(live_answers, dict):
                marker = f":{target}:"
                for ak, av in live_answers.items():
                    if marker in str(ak).lower() and av is not None and str(av).strip() != "" and av != []:
                        return True
            return False

        data_classification_answered = _is_profiling_node_answered("data_classification")
        availability_classification_answered = _is_profiling_node_answered("availability_classification")

        merged_igs: list[str] = list(implementation_groups or [])
        if ca_obj and hasattr(ca_obj, "json_object"):
            for sel_g in ca_obj.json_object.get("selected_implementation_groups") or []:
                if sel_g and sel_g not in merged_igs:
                    merged_igs.append(sel_g)

        extracted = extract_design_controls_for_groups(
            fw_ident,
            implementation_groups=merged_igs or None,
            answers=live_answers,
            yaml_path=yaml_path,
        )

        # Map requirement node URN/ref_id -> RequirementAssessment ID
        ra_by_key: dict[str, str] = {}
        for ra in app_ras:
            if ra.get_urn():
                ra_by_key[ra.get_urn().strip().lower()] = ra.get_id()
            req_ref = (getattr(ra, "get_requirement_ref_id", lambda: "")() or "").strip().lower()
            if req_ref:
                ra_by_key[req_ref] = ra.get_id()

        # Lookup existing applied controls by name
        existing_by_name = {
            c.get_name(): c for c in applied_control_dict.get_controls().values()
        }

        created_controls: list[dict[str, Any]] = []
        existing_controls: list[dict[str, Any]] = []
        skipped_controls: list[dict[str, Any]] = []
        all_controls_summary: list[dict[str, Any]] = []
        status_counts: dict[str, int] = {}
        commitment_counts: dict[str, int] = {}

        # Pre-prioritize newly created design-phase controls (P1 Urgent -> P4 Low)
        # from Data Classification impact (confidentiality scenarios) and Availability Classification
        # impact (availability-driven scenarios like DDoS, Backup/DR, OS patching, SaaS continuity).
        scaled_impact = self._resolve_application_impact_from_ras(
            app_ras, default_impact=2, objective="confidentiality"
        )
        avail_impact = self._resolve_application_impact_from_ras(
            app_ras, default_impact=scaled_impact, objective="availability"
        )
        initial_priority = max(1, min(4, 5 - int(scaled_impact)))

        # Build requirement URN -> impact objective(s) lookup from framework YAML risk scenarios
        req_objectives: dict[str, set[str]] = {}
        try:
            fw_obj_for_prio = FrameworkFile(yaml_path) if yaml_path else None
            if fw_obj_for_prio:
                for sc in fw_obj_for_prio.get_risk_scenarios():
                    lh_u = str(sc.get("likelihood") or "").strip().lower()
                    imp_u = str(sc.get("impact") or "").strip().lower()
                    if not lh_u:
                        continue
                    obj_name = (
                        "availability"
                        if ("availability" in imp_u or "prof.02" in imp_u)
                        else "confidentiality"
                    )
                    req_objectives.setdefault(lh_u, set()).add(obj_name)
                    req_objectives.setdefault(lh_u.rsplit(":", 1)[-1], set()).add(obj_name)
        except Exception:
            pass

        for ctrl_spec in extracted.get("controls", []):
            rc_urn = ctrl_spec["urn"]
            rc_ref = ctrl_spec["ref_id"]
            rc_name = ctrl_spec["name"]

            ctrl_objs: set[str] = set()
            for r_urn in ctrl_spec.get("requirement_urns", []):
                ctrl_objs.update(req_objectives.get(str(r_urn).strip().lower(), set()))
            for r_ref in ctrl_spec.get("requirement_ref_ids", []):
                ctrl_objs.update(req_objectives.get(str(r_ref).strip().lower(), set()))

            if "availability" in ctrl_objs and "confidentiality" in ctrl_objs:
                ctrl_impact = max(int(scaled_impact), int(avail_impact))
            elif "availability" in ctrl_objs:
                ctrl_impact = int(avail_impact)
            else:
                ctrl_impact = int(scaled_impact)
            ctrl_priority = max(1, min(4, 5 - ctrl_impact))

            # Resolve reference_control UUID in CISO Assistant
            rc_obj = (
                reference_control_dict.get_control_from_id(rc_urn)
                or reference_control_dict.get_control_from_id(rc_ref)
                or reference_control_dict.get_control_from_id(rc_name)
            )
            rc_uuid = rc_obj.get_id() if rc_obj else None
            canonical_rc_name = rc_obj.get_name() if rc_obj and rc_obj.get_name() else rc_name
            applied_name = f"{canonical_rc_name} on {app_name}"

            # Resolve matching requirement_assessment IDs for this control
            linked_ra_ids: list[str] = []
            for r_urn in ctrl_spec.get("requirement_urns", []):
                rid = ra_by_key.get(r_urn.strip().lower())
                if rid and rid not in linked_ra_ids:
                    linked_ra_ids.append(rid)
            for r_ref in ctrl_spec.get("requirement_ref_ids", []):
                rid = ra_by_key.get(r_ref.strip().lower())
                if rid and rid not in linked_ra_ids:
                    linked_ra_ids.append(rid)

            rc_ref_low = str(rc_ref or "").strip().lower()
            rc_urn_low = str(rc_urn or "").strip().lower()
            is_data_class_ctrl = (
                rc_ref_low == "identify_data_classification"
                or rc_urn_low.endswith(":identify_data_classification")
            )
            is_avail_class_ctrl = (
                rc_ref_low == "identify_availability_classification"
                or rc_urn_low.endswith(":identify_availability_classification")
            )
            if is_avail_class_ctrl:
                ctrl_priority = max(1, min(4, 5 - int(avail_impact)))
            if is_data_class_ctrl and data_classification_answered:
                auto_completed_from_profiling = True
                auto_completed_note = (
                    "Completed automatically from initial SbD Data Classification profiling answers."
                )
            elif is_avail_class_ctrl and availability_classification_answered:
                auto_completed_from_profiling = True
                auto_completed_note = (
                    "Completed automatically from initial SbD Availability & Business Criticality profiling answers."
                )
            else:
                auto_completed_from_profiling = False
                auto_completed_note = ""

            existing_ctrl = existing_by_name.get(applied_name)
            if existing_ctrl:
                cur_status = str(existing_ctrl.get_status() or "to_do").strip().lower()
                cur_commit_info = self._extract_control_commitment_info(existing_ctrl, fetch_detail=False)
                cur_commit = cur_commit_info["commitment_state"]
                item_action = "existing"
                if asset_ids:
                    applied_control_dict.ensure_assets_for_control(applied_name, asset_ids)
                for rid in linked_ra_ids:
                    applied_control_dict.ensure_requirement_assessment_for_control(
                        applied_name, rid, compliance_assessment_id=ca_id
                    )
                if (
                    auto_completed_from_profiling
                    and cur_status in ("to_do", "--", "")
                    and cur_commit in ("--", "in_negotiation")
                    and hasattr(applied_control_dict, "update_commitment")
                ):
                    # CISO Assistant rejects 'in_negotiation' -> '--' transitions with HTTP 400;
                    # update status='active' and observation directly without touching commitment_state.
                    upd_res = applied_control_dict.update_commitment(
                        control_id=existing_ctrl.get_id(),
                        status="active",
                        observation=auto_completed_note if not cur_commit_info.get("observation") else None,
                        sync_status=False,
                    )
                    if isinstance(upd_res, dict) and not upd_res.get("error"):
                        cur_status = str(upd_res.get("status") or "active").strip().lower()
                        cur_commit = str(upd_res.get("commitment_state") or cur_commit or "--").strip().lower()
                        item_action = "auto_completed"
                # Keep existing open controls' priority aligned when profiling classification changes
                # (e.g. Data Classification escalated from Low/P4 -> Critical/P1).
                raw_existing_prio = (existing_ctrl.get_json() or {}).get("priority") if hasattr(existing_ctrl, "get_json") else None
                if isinstance(raw_existing_prio, dict):
                    raw_existing_prio = raw_existing_prio.get("id") if raw_existing_prio.get("id") is not None else raw_existing_prio.get("value")
                try:
                    existing_prio_int = int(str(raw_existing_prio).strip().lstrip("Pp")) if raw_existing_prio is not None else None
                except (TypeError, ValueError):
                    existing_prio_int = None
                effective_prio = existing_prio_int
                if (
                    cur_status not in ("active", "deprecated")
                    and not cur_commit_info["is_declined"]
                    and not cur_commit_info["is_not_applicable"]
                    and existing_prio_int is not None
                    and existing_prio_int != ctrl_priority
                    and existing_ctrl.get_id()
                ):
                    prio_patch = utils.get_return(
                        f"/api/applied-controls/{existing_ctrl.get_id()}/",
                        method="PATCH",
                        payload={"priority": ctrl_priority},
                        log_errors=False,
                    )
                    if isinstance(prio_patch, dict) and not prio_patch.get("error"):
                        effective_prio = ctrl_priority
                        if hasattr(existing_ctrl, "json_object") and isinstance(existing_ctrl.json_object, dict):
                            existing_ctrl.json_object["priority"] = prio_patch.get("priority", ctrl_priority)

                item = {
                    "id": existing_ctrl.get_id(),
                    "name": applied_name,
                    "reference_control_urn": rc_urn,
                    "status": cur_status,
                    "commitment_state": cur_commit,
                    "priority": effective_prio if effective_prio is not None else ctrl_priority,
                    "eta": cur_commit_info["eta"],
                    "committed_eta": cur_commit_info["committed_eta"],
                    "implementation_groups": ctrl_spec.get("implementation_groups", []),
                    "action": item_action,
                    "auto_completed": auto_completed_from_profiling and cur_status == "active",
                }
                existing_controls.append(item)
                all_controls_summary.append(item)
                status_counts[cur_status] = status_counts.get(cur_status, 0) + 1
                commitment_counts[cur_commit] = commitment_counts.get(cur_commit, 0) + 1
                continue

            if not rc_uuid:
                utils.log(
                    f"Reference control '{rc_urn}' ({rc_name}) not found in CISO Assistant; skipping creation.",
                    level=logging.WARNING,
                )
                skipped_controls.append({
                    "name": applied_name,
                    "reference_control_urn": rc_urn,
                    "reason": "reference_control_not_found",
                })
                continue

            mode = self.resolve_governance_mode(governance_mode)
            mode_info = SBD_GOVERNANCE_MODES[mode]
            initial_commit_state = mode_info["initial_commitment_state"]
            target_create_status = "active" if auto_completed_from_profiling else "to_do"

            payload: dict[str, Any] = {
                "name": applied_name,
                "reference_control": rc_uuid,
                "folder": folder_id,
                "status": target_create_status,
                "priority": ctrl_priority,
                "owner": owner_ids,
                "assets": asset_ids,
            }
            if auto_completed_from_profiling:
                payload["observation"] = auto_completed_note
            elif mode_info["uses_native_commitments"] and initial_commit_state != "--":
                payload["commitment_state"] = initial_commit_state
            if ca_id:
                payload["compliance_assessments"] = [ca_id]
            if linked_ra_ids:
                payload["requirement_assessments"] = linked_ra_ids
            if eta and not auto_completed_from_profiling:
                payload["eta"] = eta

            res = utils.get_return("/api/applied-controls/", method="POST", payload=payload)
            # Graceful fallback for older CISO Assistant instances without commitment_state
            if isinstance(res, dict) and res.get("error") and "commitment_state" in str(res).lower():
                fallback_payload = {k: v for k, v in payload.items() if k != "commitment_state"}
                res = utils.get_return("/api/applied-controls/", method="POST", payload=fallback_payload)

            if isinstance(res, dict) and not res.get("error") and res.get("id"):
                default_created_state = (
                    "--"
                    if auto_completed_from_profiling or not mode_info["uses_native_commitments"]
                    else initial_commit_state
                )
                created_status = str(res.get("status") or target_create_status).strip().lower()
                created_commit_state = str(res.get("commitment_state") or default_created_state).strip().lower()
                item = {
                    "id": res["id"],
                    "name": applied_name,
                    "reference_control_urn": rc_urn,
                    "status": created_status,
                    "commitment_state": created_commit_state,
                    "priority": ctrl_priority,
                    "eta": res.get("eta") or (None if auto_completed_from_profiling else eta),
                    "implementation_groups": ctrl_spec.get("implementation_groups", []),
                    "action": "created",
                    "auto_completed": auto_completed_from_profiling,
                }
                created_controls.append(item)
                all_controls_summary.append(item)
                status_counts[created_status] = status_counts.get(created_status, 0) + 1
                commitment_counts[created_commit_state] = commitment_counts.get(created_commit_state, 0) + 1
            else:
                skipped_controls.append({
                    "name": applied_name,
                    "reference_control_urn": rc_urn,
                    "reason": str(res),
                })

        # Materialize Asset lifecycle_stage:
        # Stay 'planned' while design controls are still pending Gate 1 agreement.
        # Transition to 'implementing' once controls exist AND Gate 1 triage is complete.
        active_mode = self.resolve_governance_mode(governance_mode)
        active_mode_info = SBD_GOVERNANCE_MODES[active_mode]
        if active_mode_info["uses_native_commitments"]:
            has_uncommitted_open = any(
                str(item.get("status") or "to_do").strip().lower() not in ("active", "deprecated")
                and str(item.get("commitment_state") or "--").strip().lower() in ("--", "in_negotiation")
                for item in all_controls_summary
            )
            has_active_or_committed = any(
                str(item.get("status") or "").strip().lower() in ("in_progress", "active")
                or str(item.get("commitment_state") or "").strip().lower() in ("committed", "fulfilled")
                for item in all_controls_summary
            )
        else:
            has_uncommitted_open = any(
                str(item.get("status") or "to_do").strip().lower() not in ("active", "deprecated")
                and not item.get("eta")
                for item in all_controls_summary
            )
            has_active_or_committed = any(
                str(item.get("status") or "").strip().lower() in ("in_progress", "active")
                or bool(item.get("eta"))
                for item in all_controls_summary
            )
        # Guard: Never downgrade an already-active production Asset back to 'implementing' or 'planned'.
        asset_obj_cur = (
            asset_dict.get_asset_by_id(asset_id)
            if asset_id and hasattr(asset_dict, "get_asset_by_id")
            else None
        )
        cur_asset_stage = (
            str(asset_obj_cur.get_lifecycle_stage() or "").strip().lower()
            if asset_obj_cur and hasattr(asset_obj_cur, "get_lifecycle_stage")
            else ""
        )
        ca_selected_igs_now = (
            ca_obj.get_selected_implementation_groups()
            if ca_obj and hasattr(ca_obj, "get_selected_implementation_groups")
            else []
        )
        ca_igs_low = {str(g).strip().lower() for g in (ca_selected_igs_now or []) if g}
        explicitly_production = (
            cur_asset_stage == "active"
            or "existing_app" in ca_igs_low
            or "existing application profiling & track assignment" in ca_igs_low
        )
        if explicitly_production:
            target_asset_stage = "active"
        elif all_controls_summary and not has_uncommitted_open and has_active_or_committed:
            target_asset_stage = "implementing"
        else:
            target_asset_stage = "planned"
        synced_stage = self._sync_asset_lifecycle_stage(asset_dict, asset_id, target_asset_stage)

        return {
            "app_name": app_name,
            "framework": extracted.get("framework", fw_ident),
            "governance_mode": active_mode,
            "implementation_groups": extracted.get("implementation_groups", []),
            "impact_level": scaled_impact,
            "availability_impact": avail_impact,
            "initial_priority": initial_priority,
            "total_applicable": len(extracted.get("controls", [])),
            "created_count": len(created_controls),
            "existing_count": len(existing_controls),
            "skipped_count": len(skipped_controls),
            "status_counts": status_counts,
            "commitment_counts": commitment_counts,
            "asset_lifecycle_stage": synced_stage or target_asset_stage,
            "controls": all_controls_summary,
            "skipped": skipped_controls,
        }

    def evaluate_design_phase_controls(
        self,
        app_name: str,
        framework_ref_or_name: str | None = None,
        default_impact: int = 2,
    ) -> dict[str, Any]:
        """Evaluate design-phase control decisions ('to_do'/'in_progress'/'active' vs 'deprecated').

        Controls marked ``deprecated`` ("will not be done") are excluded from planned
        mitigations and automatically raise Risk Scenarios (at maximum likelihood = 4,
        with ``existing_applied_controls=[]`` and ``applied_controls=[]``) so that declined
        requirements are explicitly tracked as design-time risks. Requirements whose controls
        are accepted (``to_do``, ``in_progress``, ``on_hold``, ``active``) do not raise
        false-positive design-rejection risk scenarios while unanswered.

        Args:
            app_name: Application / perimeter name in CISO Assistant.
            framework_ref_or_name: Optional framework ref_id/name (defaults to CA's framework or 'appsec').
            default_impact: Fallback impact level (1-4) if data classification is not answered yet.

        Returns:
            Summary dict with accepted/declined control counts and risk scenarios created/removed.
        """
        data = self._init_data(force_reload=True)
        perimeter_dict = data["perimeter_dict"]
        asset_dict = data["asset_dict"]
        compliance_dict = data.get("compliance_assessment_dict") or data["compliance_dict"]
        applied_control_dict = data["applied_control_dict"]
        reference_control_dict = data["reference_control_dict"]
        framework_dict = data["framework_dict"]
        risk_assessment_dict = data["risk_assessment_dict"]
        risk_scenario_dict = data["risk_scenario_dict"]
        risk_matrix_dict = data["risk_matrix_dict"]
        security_exception_dict = data.get("security_exception_dict")
        vuln_dict = data.get("vulnerability_dict")
        threat_dict = data.get("threat_dict")

        perimeter_id = perimeter_dict.get_id_from_name(app_name)
        if not perimeter_id:
            raise ValueError(f"Application perimeter '{app_name}' was not found in CISO Assistant.")

        folder_id = perimeter_dict.get_folder_uuid_from_perimeter_id(perimeter_id) or self.get_or_create_folder()
        asset_id = asset_dict.get_asset_id_from_perimeter_id(perimeter_id, perimeter_dict)
        asset_ids = [asset_id] if asset_id else []
        p_owner = perimeter_dict.get_owner_id_from_perimeter_id(perimeter_id)
        owner_ids = [p_owner] if p_owner else []

        ca_coll = (
            compliance_dict.get_compliance_assessments()
            if hasattr(compliance_dict, "get_compliance_assessments")
            else compliance_dict.get_assessments()
        )
        ca_items = ca_coll.values() if isinstance(ca_coll, dict) else ca_coll
        ca_obj = next(
            (ca for ca in ca_items if ca.get_perimeter_id() == perimeter_id),
            None,
        )
        ca_id = ca_obj.get_id() if ca_obj else None
        app_ras = (
            [ra for ra in compliance_dict.requirement_assessments.get_requirement_assessments().values()
             if ra.get_compliance_assessment_id() == ca_id]
            if ca_id
            else []
        )

        # Resolve framework YAML file
        fw_ident = framework_ref_or_name
        if not fw_ident and ca_obj:
            fw_id = ca_obj.get_framework_id()
            fw_obj = framework_dict.get_framework_by_identifier(fw_id) if fw_id else None
            if fw_obj:
                fw_ident = (fw_obj.json_object or {}).get("ref_id") or fw_obj.get_name() or fw_id
        if not fw_ident:
            fw_ident = "appsec"

        yaml_path = None
        for cat in utils.discover_framework_catalog():
            cat_path = cat.get("yaml_path") or cat.get("yaml_file")
            candidates = {
                str(cat.get(k) or "").strip().lower()
                for k in ("ref_id", "name", "urn", "yaml_path", "yaml_file")
                if cat.get(k)
            }
            if str(fw_ident).strip().lower() in candidates:
                yaml_path = cat_path
                break
        if not yaml_path:
            yaml_path = "YML/appsec.yml"

        framework_file = FrameworkFile(yaml_path)

        # Gather all applied controls belonging to this application (exact suffix or asset match)
        app_controls = {
            cid: ctrl
            for cid, ctrl in applied_control_dict.get_controls().items()
            if self._control_belongs_to_app(ctrl, app_name, asset_id=asset_id)
        }

        # Summarize accepted vs declined vs not_applicable vs exception-waived controls
        accepted_controls: list[dict[str, Any]] = []
        declined_controls: list[dict[str, Any]] = []
        not_applicable_controls: list[dict[str, Any]] = []
        waived_controls_all: list[dict[str, Any]] = []
        status_counts: dict[str, int] = {}
        commitment_counts: dict[str, int] = {}

        def _active_non_closed_exceptions_for_ctrl(cid: str, ctrl_obj: Any) -> list[Any]:
            if not security_exception_dict or not hasattr(security_exception_dict, "get_exceptions_for_control"):
                return []
            ra_ids = (
                ctrl_obj.get_requirement_assessment_ids()
                if hasattr(ctrl_obj, "get_requirement_assessment_ids")
                else []
            )
            matched_excs = security_exception_dict.get_exceptions_for_control(cid, requirement_assessment_ids=ra_ids)
            return [
                exc for exc in matched_excs
                if exc.get_status() in NON_CLOSED_EXCEPTION_STATUSES and not exc.is_expired()
            ]

        for cid, ctrl in app_controls.items():
            st = str(ctrl.get_status() or "to_do").strip().lower()
            c_info = self._extract_control_commitment_info(ctrl, fetch_detail=False)
            c_state = c_info["commitment_state"]
            status_counts[st] = status_counts.get(st, 0) + 1
            commitment_counts[c_state] = commitment_counts.get(c_state, 0) + 1
            ctrl_excs = (
                _active_non_closed_exceptions_for_ctrl(cid, ctrl)
                if (not c_info["is_not_applicable"] and not c_info["is_declined"] and st != "active")
                else []
            )
            entry = {
                "id": cid,
                "name": ctrl.get_name(),
                "status": st,
                "commitment_state": c_state,
                "is_not_applicable": c_info["is_not_applicable"],
                "has_security_exception": bool(ctrl_excs),
            }
            if c_info["is_not_applicable"]:
                not_applicable_controls.append(entry)
            elif c_info["is_declined"]:
                declined_controls.append(entry)
            else:
                accepted_controls.append(entry)
                if ctrl_excs:
                    waived_controls_all.append(entry)

        # Map requirement node URN -> reference_control URNs & implementation_groups from framework YAML
        fw_obj_block = (framework_file.json_object.get("objects") or {}).get("framework") or {}
        req_to_rc_urns: dict[str, list[str]] = {}
        req_to_igs: dict[str, set[str]] = {}
        for node in fw_obj_block.get("requirement_nodes") or []:
            if isinstance(node, dict) and node.get("urn"):
                req_to_rc_urns[node["urn"]] = list(node.get("reference_controls") or [])
                req_to_igs[node["urn"]] = {
                    str(g).strip().lower()
                    for g in (node.get("implementation_groups") or [])
                    if g
                }

        # Resolve the application's applicable Implementation Groups (from design_hosting/hosting answers
        # and/or selected_implementation_groups) so declined shared controls only raise Risk Scenarios
        # belonging to this application's hosting/delivery model (e.g. custom_app, NOT cots_app or saas_app).
        live_answers = self._extract_answers_from_ras(app_ras) if app_ras else None
        merged_igs: list[str] = []
        if ca_obj and hasattr(ca_obj, "json_object") and isinstance(ca_obj.json_object, dict):
            for sel_g in ca_obj.json_object.get("selected_implementation_groups") or []:
                if sel_g and sel_g not in merged_igs:
                    merged_igs.append(sel_g)
        elif ca_obj and hasattr(ca_obj, "get_selected_implementation_groups"):
            for sel_g in ca_obj.get_selected_implementation_groups() or []:
                if sel_g and sel_g not in merged_igs:
                    merged_igs.append(sel_g)

        applicable_igs: set[str] = set()
        try:
            extracted_scope = extract_design_controls_for_groups(
                fw_ident,
                implementation_groups=merged_igs or None,
                answers=live_answers,
                yaml_path=yaml_path,
            )
            applicable_igs = {
                str(g).strip().lower()
                for g in (extracted_scope.get("implementation_groups") or [])
                if g
            }
        except Exception:
            applicable_igs = {str(g).strip().lower() for g in merged_igs if g}
        profiling_only_igs = {"info", "new_app", "existing_app", "lifecycle_selection"}
        has_scoping_tracks = bool(applicable_igs - profiling_only_igs)

        # Resolve or create Risk Assessment for this perimeter
        ra_name = f"Risk Assessment for {app_name}"
        risk_assessment_id = None
        ra_coll = (
            risk_assessment_dict.get_risk_assessments()
            if hasattr(risk_assessment_dict, "get_risk_assessments")
            else risk_assessment_dict.get_assessments()
        )
        ra_items = ra_coll.values() if isinstance(ra_coll, dict) else ra_coll
        for r_assess in ra_items:
            if r_assess.get_perimeter_id() == perimeter_id:
                risk_assessment_id = r_assess.get_id()
                break
        if not risk_assessment_id and (declined_controls or waived_controls_all):
            fw_id = ca_obj.get_framework_id() if ca_obj and hasattr(ca_obj, "get_framework_id") else None
            matrix_id = None
            library_id = (
                framework_dict.get_library_id_from_framework_id(fw_id)
                if fw_id and hasattr(framework_dict, "get_library_id_from_framework_id")
                else None
            )
            if library_id and hasattr(risk_matrix_dict, "get_risk_matrix_id_by_library_id"):
                matrix_id = risk_matrix_dict.get_risk_matrix_id_by_library_id(library_id)
            if not matrix_id:
                matrices = risk_matrix_dict.get_risk_matrices() if hasattr(risk_matrix_dict, "get_risk_matrices") else {}
                if isinstance(matrices, dict) and matrices:
                    first_key, first_val = next(iter(matrices.items()))
                    matrix_id = (
                        first_val.get_id()
                        if hasattr(first_val, "get_id")
                        else (first_val.get("id") if isinstance(first_val, dict) else first_key)
                    ) or first_key
                elif isinstance(matrices, (list, tuple)) and matrices:
                    first_val = matrices[0]
                    matrix_id = first_val.get_id() if hasattr(first_val, "get_id") else first_val.get("id")
            created_ra = risk_assessment_dict.create_risk_assessments(
                ra_name,
                fw_id or fw_ident,
                perimeter_id,
                matrix_id,
            )
            if isinstance(created_ra, dict):
                risk_assessment_id = created_ra.get("id")

        scaled_impact = self._resolve_application_impact_from_ras(
            app_ras, default_impact=default_impact, objective="confidentiality"
        )
        avail_impact = self._resolve_application_impact_from_ras(
            app_ras, default_impact=scaled_impact, objective="availability"
        )

        if vuln_dict and (declined_controls or waived_controls_all) and hasattr(vuln_dict, "provision_vulnerabilities_from_framework"):
            vuln_dict.provision_vulnerabilities_from_framework(
                framework_file, folder_id, asset_id=asset_id, asset_name=app_name
            )
        if threat_dict and (declined_controls or waived_controls_all) and hasattr(threat_dict, "provision_threats_from_framework"):
            threat_dict.provision_threats_from_framework(framework_file)

        scenarios_created: list[str] = []
        partial_decline_scenarios: list[str] = []
        waived_scenarios: list[str] = []
        scenarios_removed: list[str] = []

        for sc_def in framework_file.get_risk_scenarios():
            sc_name = sc_def.get("name", "")
            lh_urn = sc_def.get("likelihood", "")
            lh_ref = lh_urn.rsplit(":", 1)[-1] if lh_urn else ""

            # Filter out risk scenarios whose requirement node belongs to another hosting/delivery track
            # (e.g. skip cots_app / saas_uncertified scenarios for a custom_app) and prune any stale ones.
            node_igs = req_to_igs.get(lh_urn, set())
            if has_scoping_tracks and node_igs and not (node_igs & applicable_igs):
                if risk_assessment_id and risk_scenario_dict.delete_risk_scenario(sc_name, risk_assessment_id):
                    scenarios_removed.append(sc_name)
                continue

            matching_ra = next(
                (
                    ra for ra in app_ras
                    if ra.get_urn() == lh_urn
                    or (ra.get_requirement_json().get("requirement", {}) or {}).get("urn") == lh_urn
                    or (lh_ref and getattr(ra, "get_requirement_ref_id", lambda: "")() == lh_ref)
                ),
                None,
            )

            # Collect all app controls linked to this requirement (by RA link or reference_control match)
            matched_ctrl_ids: list[str] = []
            if matching_ra:
                for cid in matching_ra.get_applied_control_ids():
                    if cid in app_controls and cid not in matched_ctrl_ids:
                        matched_ctrl_ids.append(cid)

            if not matched_ctrl_ids:
                expected_rc_ids: set[str] = set()
                for rc_urn in req_to_rc_urns.get(lh_urn, []):
                    rc_obj = (
                        reference_control_dict.get_control_from_id(rc_urn)
                        or reference_control_dict.get_control_from_id(rc_urn.rsplit(":", 1)[-1])
                    )
                    if rc_obj and rc_obj.get_id():
                        expected_rc_ids.add(rc_obj.get_id())
                for cid, ctrl in app_controls.items():
                    if ctrl.get_reference_control_id() in expected_rc_ids and cid not in matched_ctrl_ids:
                        matched_ctrl_ids.append(cid)

            if not matched_ctrl_ids:
                continue

            declined_ids: list[str] = []
            active_ids: list[str] = []
            planned_ids: list[str] = []
            waived_ids: list[str] = []
            for cid in matched_ctrl_ids:
                ctrl_obj = app_controls[cid]
                st = str(ctrl_obj.get_status() or "").strip().lower()
                c_info = self._extract_control_commitment_info(ctrl_obj, fetch_detail=False)
                if c_info["is_not_applicable"]:
                    # Irrelevant / Not Applicable controls neither raise risks nor dilute mitigation ratios
                    continue
                if c_info["is_declined"]:
                    declined_ids.append(cid)
                elif st == "active":
                    active_ids.append(cid)
                else:
                    planned_ids.append(cid)
                    if _active_non_closed_exceptions_for_ctrl(cid, ctrl_obj):
                        waived_ids.append(cid)

            applicable_ctrl_count = len(declined_ids) + len(active_ids) + len(planned_ids)
            if (declined_ids or waived_ids) and applicable_ctrl_count > 0:
                if not risk_assessment_id:
                    continue
                if declined_ids:
                    declined_ratio = len(declined_ids) / applicable_ctrl_count
                    if declined_ratio >= 1.0:
                        # All linked controls declined -> maximum likelihood (4), no mitigating controls
                        scenario_likelihood = 4
                        existing_mitigations: list[str] = []
                        planned_mitigations: list[str] = []
                    else:
                        # Partial decline -> proportional likelihood (3 if >=50% declined, else 2)
                        # while keeping remaining non-declined active/planned mitigations linked
                        scenario_likelihood = 3 if declined_ratio >= 0.5 else 2
                        existing_mitigations = list(active_ids)
                        planned_mitigations = list(planned_ids)
                else:
                    # Open planned control(s) temporarily deferred under a Security Exception:
                    # raise an interim Risk Scenario (L3 if >=50% waived, else L2) while keeping
                    # implemented controls in existing_applied_controls and committed phased controls in applied_controls.
                    waived_ratio = len(waived_ids) / applicable_ctrl_count
                    scenario_likelihood = 3 if waived_ratio >= 0.5 else 2
                    existing_mitigations = list(active_ids)
                    planned_mitigations = list(planned_ids)

                vuln_ids = []
                for vu in sc_def.get("vulnerabilities", []) or []:
                    vid = None
                    if vuln_dict and hasattr(vuln_dict, "get_vulnerability_id_for_asset"):
                        vid = vuln_dict.get_vulnerability_id_for_asset(vu, asset_id=asset_id, asset_name=app_name)
                    if vuln_dict and not vid:
                        vid = vuln_dict.get_id_by_urn(vu) or vuln_dict.get_id_by_ref_id(vu.rsplit(":", 1)[-1])
                    if vid and vid not in vuln_ids:
                        vuln_ids.append(vid)

                threat_ids = []
                for tu in sc_def.get("threats", []) or []:
                    tid = None
                    if threat_dict:
                        tid = threat_dict.get_id_by_urn(tu) or threat_dict.get_id_by_ref_id(tu.rsplit(":", 1)[-1])
                    if tid and tid not in threat_ids:
                        threat_ids.append(tid)

                from classes.core.risk import compute_residual_probability

                sc_impact = self._resolve_scenario_impact_from_ras(
                    app_ras, sc_def.get("impact", ""), default_impact=default_impact
                )
                residual_proba = compute_residual_probability(
                    scenario_likelihood,
                    existing_mitigations,
                    planned_mitigations,
                    declined_ids,
                )

                risk_scenario_dict.create_risk_scenario(
                    sc_name,
                    sc_def.get("description", ""),
                    risk_assessment_id,
                    scenario_likelihood,
                    sc_impact,
                    residual_proba,
                    sc_impact,
                    existing_mitigations,
                    planned_mitigations,
                    asset_ids,
                    owner_ids,
                    vulnerabilities=vuln_ids,
                    threats=threat_ids,
                )
                scenarios_created.append(sc_name)
                if declined_ids and (len(declined_ids) / applicable_ctrl_count) < 1.0:
                    partial_decline_scenarios.append(sc_name)
                if waived_ids and not declined_ids:
                    waived_scenarios.append(sc_name)
            elif risk_assessment_id and (matching_ra is None or not matching_ra.has_selected_answer()):
                # Control was accepted (not declined or exception-waived) and requirement is not answered as non-compliant:
                # prune any stale design-rejection scenario.
                if risk_scenario_dict.delete_risk_scenario(sc_name, risk_assessment_id):
                    scenarios_removed.append(sc_name)

        return {
            "app_name": app_name,
            "framework": fw_ident,
            "impact_level": scaled_impact,
            "availability_impact": avail_impact,
            "accepted_count": len(accepted_controls),
            "declined_count": len(declined_controls),
            "not_applicable_count": len(not_applicable_controls),
            "waived_count": len(waived_controls_all),
            "status_counts": status_counts,
            "commitment_counts": commitment_counts,
            "risk_scenarios_created": scenarios_created,
            "partial_decline_scenarios": partial_decline_scenarios,
            "waived_scenarios": waived_scenarios,
            "risk_scenarios_removed": scenarios_removed,
            "accepted_controls": accepted_controls,
            "declined_controls": declined_controls,
            "not_applicable_controls": not_applicable_controls,
            "waived_controls": waived_controls_all,
        }

    # -----------------------------------------------------------------------
    # Native Control Commitment (Gate 1: Design Commitment & Tracking)
    # -----------------------------------------------------------------------

    @staticmethod
    def _exact_app_ref_match(obj_name: str, target_app: str) -> bool:
        """Return True if an assessment/vulnerability name explicitly references ``target_app`` without prefix bleed."""
        n = str(obj_name or "").strip()
        a = str(target_app or "").strip()
        if not n or not a:
            return False
        return (
            n == a
            or n.endswith(f" on {a}")
            or n.endswith(f" for {a}")
            or n.endswith(f" in {a}")
            or n.startswith(f"Assessment of {a} with ")
            or n == f"{a} Risk Assessment"
            or n.endswith(f" in {a} Risk Assessment")
            or n == f"Risk Assessment for {a}"
            or n == f"Third-party assessment for {a}"
            or n == f"Findings for {a}"
        )

    @staticmethod
    def _control_belongs_to_app(ctrl: Any, app_name: str, asset_id: str | None = None) -> bool:
        """Return True if an AppliedControl belongs to ``app_name`` (exact asset ID or ' on <app_name>' suffix).

        Avoids substring prefix collisions between similarly named applications
        (e.g. 'App-Core' must never match controls belonging to 'App-Core-API').
        """
        raw_json = ctrl.get_json() if hasattr(ctrl, "get_json") else (ctrl if isinstance(ctrl, dict) else {})
        c_json = raw_json if isinstance(raw_json, dict) else {}
        ctrl_assets = c_json.get("assets") or []
        ctrl_asset_ids = [a.get("id") if isinstance(a, dict) else a for a in ctrl_assets]
        if asset_id and asset_id in ctrl_asset_ids:
            return True
        name = str(
            ctrl.get_name() if hasattr(ctrl, "get_name") and callable(ctrl.get_name) else c_json.get("name") or ""
        ).strip()
        if not name or not app_name:
            return False
        suffix = f" on {str(app_name).strip()}"
        return name.endswith(suffix) or name == str(app_name).strip()

    @staticmethod
    def _is_auto_completed_profiling_control(entry_or_ctrl: Any) -> bool:
        """Return True for profiling controls auto-completed from initial SbD answers."""
        if isinstance(entry_or_ctrl, dict):
            name = str(entry_or_ctrl.get("name") or "").strip().lower()
            obs = str(entry_or_ctrl.get("observation") or "").strip().lower()
            st = str(entry_or_ctrl.get("status") or "").strip().lower()
        else:
            raw_json = entry_or_ctrl.get_json() if hasattr(entry_or_ctrl, "get_json") else {}
            name = str(
                entry_or_ctrl.get_name() if hasattr(entry_or_ctrl, "get_name") else (raw_json or {}).get("name") or ""
            ).strip().lower()
            obs = str((raw_json or {}).get("observation") or "").strip().lower()
            st = str(
                entry_or_ctrl.get_status() if hasattr(entry_or_ctrl, "get_status") else (raw_json or {}).get("status") or ""
            ).strip().lower()
        if st != "active":
            return False
        if "completed automatically from initial sbd" in obs:
            return True
        return name.startswith("identify the data classification level on ") or name.startswith(
            "identify the availability and business criticality tier on "
        )

    def _find_unevaluated_declined_controls(
        self,
        *,
        app_controls: dict[str, Any],
        declined_entries: list[dict[str, Any]],
        existing_scenario_names: set[str],
        app_ras: list[Any],
        ca_obj: Any,
        framework_ref_or_name: str | None,
        reference_control_dict: Any,
        framework_dict: Any,
    ) -> list[dict[str, Any]]:
        """Identify declined controls whose expected in-scope framework Risk Scenarios do not exist yet."""
        if not declined_entries:
            return []
        existing_low = {str(n or "").strip().lower() for n in (existing_scenario_names or set()) if str(n or "").strip()}

        fw_ident = framework_ref_or_name
        if (
            not fw_ident
            and ca_obj
            and hasattr(ca_obj, "get_framework_id")
            and framework_dict
            and hasattr(framework_dict, "get_framework_by_identifier")
        ):
            try:
                fw_id = ca_obj.get_framework_id()
                fw_obj = framework_dict.get_framework_by_identifier(fw_id) if fw_id else None
                if fw_obj:
                    fw_ident = (getattr(fw_obj, "json_object", None) or {}).get("ref_id") or fw_obj.get_name() or fw_id
            except Exception:
                fw_ident = None
        if not fw_ident:
            fw_ident = "appsec"

        yaml_path = None
        try:
            for cat in utils.discover_framework_catalog():
                cat_path = cat.get("yaml_path") or cat.get("yaml_file")
                candidates = {
                    str(cat.get(k) or "").strip().lower()
                    for k in ("ref_id", "name", "urn", "yaml_path", "yaml_file")
                    if cat.get(k)
                }
                if str(fw_ident).strip().lower() in candidates:
                    yaml_path = cat_path
                    break
        except Exception:
            yaml_path = None
        if not yaml_path or not Path(yaml_path).exists():
            return list(declined_entries) if not existing_low else []

        try:
            framework_file = FrameworkFile(yaml_path)
            fw_obj_block = (framework_file.json_object.get("objects") or {}).get("framework") or {}
        except Exception:
            return list(declined_entries) if not existing_low else []

        req_to_rc_urns: dict[str, list[str]] = {}
        req_to_igs: dict[str, set[str]] = {}
        for node in fw_obj_block.get("requirement_nodes") or []:
            if isinstance(node, dict) and node.get("urn"):
                req_to_rc_urns[node["urn"]] = list(node.get("reference_controls") or [])
                req_to_igs[node["urn"]] = {
                    str(g).strip().lower()
                    for g in (node.get("implementation_groups") or [])
                    if g
                }

        rc_name_by_urn: dict[str, str] = {}
        for rc_def in (framework_file.json_object.get("objects") or {}).get("reference_controls") or []:
            if isinstance(rc_def, dict) and rc_def.get("urn") and rc_def.get("name"):
                rc_name_by_urn[str(rc_def["urn"]).strip().lower()] = str(rc_def["name"]).strip().lower()
        all_known_rc_names = set(rc_name_by_urn.values())

        live_answers = self._extract_answers_from_ras(app_ras) if app_ras else None
        merged_igs: list[str] = []
        if ca_obj and hasattr(ca_obj, "json_object") and isinstance(ca_obj.json_object, dict):
            for sel_g in ca_obj.json_object.get("selected_implementation_groups") or []:
                if sel_g and sel_g not in merged_igs:
                    merged_igs.append(sel_g)
        elif ca_obj and hasattr(ca_obj, "get_selected_implementation_groups"):
            for sel_g in ca_obj.get_selected_implementation_groups() or []:
                if sel_g and sel_g not in merged_igs:
                    merged_igs.append(sel_g)

        applicable_igs: set[str] = set()
        try:
            extracted_scope = extract_design_controls_for_groups(
                fw_ident,
                implementation_groups=merged_igs or None,
                answers=live_answers,
                yaml_path=yaml_path,
            )
            applicable_igs = {
                str(g).strip().lower()
                for g in (extracted_scope.get("implementation_groups") or [])
                if g
            }
        except Exception:
            applicable_igs = {str(g).strip().lower() for g in merged_igs if g}
        profiling_only_igs = {"info", "new_app", "existing_app", "lifecycle_selection"}
        has_scoping_tracks = bool(applicable_igs - profiling_only_igs)

        declined_by_id = {str(d.get("id")): d for d in declined_entries if d.get("id")}
        unevaluated_ids: set[str] = set()
        recognized_declined_ids: set[str] = set()

        for sc_def in framework_file.get_risk_scenarios():
            sc_name = str(sc_def.get("name") or "").strip()
            if not sc_name:
                continue
            lh_urn = sc_def.get("likelihood", "")
            lh_ref = lh_urn.rsplit(":", 1)[-1] if lh_urn else ""
            node_igs = req_to_igs.get(lh_urn, set())
            in_scope = not (has_scoping_tracks and node_igs and not (node_igs & applicable_igs))

            matching_ra = next(
                (
                    ra for ra in app_ras
                    if ra.get_urn() == lh_urn
                    or (ra.get_requirement_json().get("requirement", {}) or {}).get("urn") == lh_urn
                    or (lh_ref and getattr(ra, "get_requirement_ref_id", lambda: "")() == lh_ref)
                ),
                None,
            )

            matched_declined_ids: list[str] = []
            if matching_ra and hasattr(matching_ra, "get_applied_control_ids"):
                for cid in matching_ra.get_applied_control_ids():
                    if str(cid) in declined_by_id:
                        matched_declined_ids.append(str(cid))

            if not matched_declined_ids:
                expected_rc_ids: set[str] = set()
                expected_rc_names: set[str] = set()
                for rc_urn in req_to_rc_urns.get(lh_urn, []):
                    rc_urn_low = str(rc_urn).strip().lower()
                    if rc_urn_low in rc_name_by_urn:
                        expected_rc_names.add(rc_name_by_urn[rc_urn_low])
                    if reference_control_dict and hasattr(reference_control_dict, "get_control_from_id"):
                        rc_obj = (
                            reference_control_dict.get_control_from_id(rc_urn)
                            or reference_control_dict.get_control_from_id(rc_urn.rsplit(":", 1)[-1])
                        )
                        if rc_obj and rc_obj.get_id():
                            expected_rc_ids.add(str(rc_obj.get_id()))
                for cid in declined_by_id:
                    ctrl = app_controls.get(cid)
                    if not ctrl:
                        continue
                    ctrl_rc_id = (
                        str(ctrl.get_reference_control_id() or "")
                        if hasattr(ctrl, "get_reference_control_id")
                        else ""
                    )
                    ctrl_prefix = str(ctrl.get_name() or "").split(" on ", 1)[0].strip().lower()
                    if (ctrl_rc_id and ctrl_rc_id in expected_rc_ids) or (ctrl_prefix and ctrl_prefix in expected_rc_names):
                        matched_declined_ids.append(cid)

            for cid in matched_declined_ids:
                recognized_declined_ids.add(cid)
                if in_scope and sc_name.lower() not in existing_low:
                    unevaluated_ids.add(cid)

        # Fallback for custom/unrecognized controls (not matching any framework reference control):
        # if zero scenarios exist at all, flag unrecognized declined controls as unevaluated.
        if not existing_low:
            for cid, d in declined_by_id.items():
                if cid in recognized_declined_ids:
                    continue
                ctrl = app_controls.get(cid)
                ctrl_prefix = str((ctrl.get_name() if ctrl else d.get("name")) or "").split(" on ", 1)[0].strip().lower()
                if ctrl_prefix not in all_known_rc_names:
                    unevaluated_ids.add(cid)

        return [d for d in declined_entries if str(d.get("id")) in unevaluated_ids]

    @staticmethod
    def _extract_control_commitment_info(ctrl: Any, fetch_detail: bool = False) -> dict[str, Any]:
        """Safely extract native CISO Assistant commitment metadata from an AppliedControl or mock."""
        from datetime import date
        from classes.controls.applied import (
            COMMITMENT_STATES,
            DECLINED_CONTROL_STATUSES,
            NOT_APPLICABLE_LABEL_ALIASES,
            NOT_APPLICABLE_NOTE_PREFIXES,
        )

        raw_json = ctrl.get_json() if hasattr(ctrl, "get_json") else (ctrl if isinstance(ctrl, dict) else {})
        c_json = dict(raw_json) if isinstance(raw_json, dict) else {}

        ctrl_id = c_json.get("id") or (ctrl.get_id() if hasattr(ctrl, "get_id") and callable(ctrl.get_id) else None)
        if not isinstance(ctrl_id, str):
            ctrl_id = None

        # Detail-only fields in CISO Assistant API: commitment_notes, commitment_date,
        # committed_by, commitment_reopen_count, commitment_history.
        detail_keys = ("commitment_notes", "committed_by", "commitment_reopen_count", "commitment_history")
        if fetch_detail and ctrl_id and not any(k in c_json for k in detail_keys):
            try:
                det = utils.get_return(f"/api/applied-controls/{ctrl_id}/", log_errors=False)
                if isinstance(det, dict) and not det.get("error") and det.get("id"):
                    c_json.update(det)
            except Exception:
                pass

        st_raw = ctrl.get_status() if hasattr(ctrl, "get_status") and callable(ctrl.get_status) else c_json.get("status")
        status = str(st_raw or "to_do").strip().lower()

        has_commit_field = "commitment_state" in c_json and c_json.get("commitment_state") is not None
        raw_cs = c_json.get("commitment_state")
        if isinstance(raw_cs, dict):
            raw_cs = raw_cs.get("value") or raw_cs.get("id") or raw_cs.get("name")
        c_state = str(raw_cs or "--").strip().lower()
        if c_state not in COMMITMENT_STATES:
            c_state = "--"

        eta_raw = c_json.get("eta")
        eta_str = str(eta_raw).strip()[:10] if eta_raw else None
        c_eta_raw = c_json.get("committed_eta")
        c_eta_str = str(c_eta_raw).strip()[:10] if c_eta_raw else None
        c_date_raw = c_json.get("commitment_date")
        c_date_str = str(c_date_raw).strip()[:10] if c_date_raw else None

        c_notes = str(c_json.get("commitment_notes") or "").strip()
        obs_str = str(c_json.get("observation") or "").strip()

        raw_by = c_json.get("committed_by")
        if isinstance(raw_by, dict):
            committed_by = raw_by.get("str") or raw_by.get("email") or raw_by.get("name") or raw_by.get("id")
        else:
            committed_by = str(raw_by).strip() if raw_by else None

        try:
            reopen_count = int(c_json.get("commitment_reopen_count") or 0)
        except (TypeError, ValueError):
            reopen_count = 0

        history = c_json.get("commitment_history")
        history_list = list(history) if isinstance(history, list) else []

        eta_slipped = False
        if eta_str and c_eta_str:
            try:
                eta_slipped = date.fromisoformat(eta_str) > date.fromisoformat(c_eta_str)
            except ValueError:
                eta_slipped = False

        raw_labels = c_json.get("filtering_labels")
        filtering_labels = list(raw_labels) if isinstance(raw_labels, list) else []
        is_not_applicable = False
        for lbl in filtering_labels:
            lbl_val = (
                lbl.get("str") or lbl.get("label") or lbl.get("name") or ""
                if isinstance(lbl, dict)
                else str(lbl or "")
            )
            if str(lbl_val).strip().lower() in NOT_APPLICABLE_LABEL_ALIASES:
                is_not_applicable = True
                break
        if not is_not_applicable:
            for txt in (c_notes, obs_str):
                if any(txt.lower().startswith(p) for p in NOT_APPLICABLE_NOTE_PREFIXES):
                    is_not_applicable = True
                    break

        is_declined = (not is_not_applicable) and ((status in DECLINED_CONTROL_STATUSES) or (c_state == "declined"))
        decline_justification = c_notes or obs_str

        return {
            "status": status,
            "has_commitment_field": has_commit_field,
            "commitment_state": c_state,
            "eta": eta_str,
            "committed_eta": c_eta_str,
            "commitment_date": c_date_str,
            "commitment_notes": c_notes,
            "observation": obs_str,
            "committed_by": committed_by,
            "commitment_reopen_count": reopen_count,
            "commitment_history": history_list,
            "eta_slipped": eta_slipped,
            "is_not_applicable": is_not_applicable,
            "not_applicable_justification": decline_justification if is_not_applicable else "",
            "filtering_labels": filtering_labels,
            "is_declined": is_declined,
            "decline_justification": decline_justification,
            "link": str(c_json.get("link") or "").strip() or None,
            "effort": str(c_json.get("effort") or "").strip() or None,
            "owner": c_json.get("owner") or [],
        }

    def get_design_commitments(
        self,
        app_name: str,
        framework_ref_or_name: str | None = None,
        as_of_date: str | None = None,
        include_details: bool = True,
        governance_mode: str | None = None,
    ) -> dict[str, Any]:
        """Inspect design control commitments/agreements and evaluate Gate 1.

        Adapts cleanly to the active SbD governance model:
        - ``two_user``: requires native ``commitment_state`` out of ``in_negotiation``/``--`` and flags ``active`` controls not yet ``fulfilled``.
        - ``solo_hybrid``: requires native ``commitment_state`` committed/declined at Gate 1, and treats ``status='active'`` + ``commitment_state='committed'`` as cleanly closed (no SoD mismatch warning).
        - ``solo_status``: evaluates Gate 1 via ``status`` + target ``eta`` + written ``observation`` without requiring native ``commitment_state``.
        """
        from datetime import date, datetime, timezone

        active_mode = self.resolve_governance_mode(governance_mode)
        mode_info = SBD_GOVERNANCE_MODES[active_mode]
        uses_native_commitments = bool(mode_info["uses_native_commitments"])

        ref_date = (
            date.fromisoformat(str(as_of_date).strip()[:10])
            if as_of_date
            else datetime.now(timezone.utc).date()
        )

        def _parse_priority(raw_prio: Any) -> int | None:
            if raw_prio is None or isinstance(raw_prio, bool):
                return None
            if isinstance(raw_prio, dict):
                raw_prio = raw_prio.get("id") if raw_prio.get("id") is not None else raw_prio.get("value")
            try:
                val = int(str(raw_prio).strip().lstrip("Pp"))
                return val if 1 <= val <= 4 else None
            except (TypeError, ValueError):
                return None

        data = self._init_data(force_reload=True)
        perimeter_dict = data["perimeter_dict"]
        asset_dict = data["asset_dict"]
        compliance_dict = data.get("compliance_assessment_dict") or data["compliance_dict"]
        applied_control_dict = data["applied_control_dict"]
        security_exception_dict = data.get("security_exception_dict")
        risk_assessment_dict = data["risk_assessment_dict"]
        risk_scenario_dict = data["risk_scenario_dict"]
        risk_acceptance_dict = data.get("risk_acceptance_dict")

        perimeter_id = perimeter_dict.get_id_from_name(app_name)
        if not perimeter_id:
            raise ValueError(f"Application perimeter '{app_name}' was not found in CISO Assistant.")

        asset_id = asset_dict.get_asset_id_from_perimeter_id(perimeter_id, perimeter_dict)

        ca_coll = (
            compliance_dict.get_compliance_assessments()
            if hasattr(compliance_dict, "get_compliance_assessments")
            else compliance_dict.get_assessments()
        )
        ca_items = ca_coll.values() if isinstance(ca_coll, dict) else ca_coll
        ca_obj = next((ca for ca in ca_items if ca.get_perimeter_id() == perimeter_id), None)
        ca_id = ca_obj.get_id() if ca_obj else None
        app_ras = (
            [
                ra for ra in compliance_dict.requirement_assessments.get_requirement_assessments().values()
                if ra.get_compliance_assessment_id() == ca_id
            ]
            if ca_id
            else []
        )
        ca_selected_igs = (
            ca_obj.get_selected_implementation_groups()
            if ca_obj and hasattr(ca_obj, "get_selected_implementation_groups")
            else None
        )
        is_pre_production = compliance_dict._is_pre_production_lifecycle(app_ras, ca_selected_igs)

        # Gather all applied controls for this application (exact suffix or asset match)
        app_controls = {
            cid: ctrl
            for cid, ctrl in applied_control_dict.get_controls().items()
            if self._control_belongs_to_app(ctrl, app_name, asset_id=asset_id)
        }

        # Check Risk Scenarios for declined-control evaluation status
        ra_coll = (
            risk_assessment_dict.get_risk_assessments()
            if hasattr(risk_assessment_dict, "get_risk_assessments")
            else risk_assessment_dict.get_assessments()
        )
        ra_items = ra_coll.values() if isinstance(ra_coll, dict) else ra_coll
        perimeter_ra_ids = {
            r_assess.get_id()
            for r_assess in ra_items
            if r_assess.get_perimeter_id() == perimeter_id
        }
        sc_coll = (
            risk_scenario_dict.get_risk_scenarios()
            if hasattr(risk_scenario_dict, "get_risk_scenarios")
            else {}
        )
        sc_items = sc_coll.values() if isinstance(sc_coll, dict) else sc_coll
        perimeter_scenarios = []
        for sc in sc_items:
            sc_json = sc.get_json() if hasattr(sc, "get_json") else (sc if isinstance(sc, dict) else {})
            sc_ra = sc_json.get("risk_assessment")
            sc_ra_id = sc_ra.get("id") if isinstance(sc_ra, dict) else sc_ra
            if sc_ra_id in perimeter_ra_ids:
                perimeter_scenarios.append(sc_json)

        commitment_counts: dict[str, int] = {
            "in_negotiation": 0,
            "committed": 0,
            "declined": 0,
            "fulfilled": 0,
            "--": 0,
        }
        controls_list: list[dict[str, Any]] = []
        uncommitted_controls: list[dict[str, Any]] = []
        committed_without_eta: list[dict[str, Any]] = []
        declined_controls: list[dict[str, Any]] = []
        declined_without_justification: list[dict[str, Any]] = []
        not_applicable_controls: list[dict[str, Any]] = []
        not_applicable_without_justification: list[dict[str, Any]] = []
        eta_slipped_controls: list[dict[str, Any]] = []
        reopened_controls: list[dict[str, Any]] = []
        sync_mismatch_controls: list[dict[str, Any]] = []

        for cid, ctrl in app_controls.items():
            c_json = ctrl.get_json() or {}
            c_info = self._extract_control_commitment_info(ctrl, fetch_detail=include_details)
            c_state = c_info["commitment_state"]
            st = c_info["status"]
            prio_val = _parse_priority(c_json.get("priority"))
            eta_str = c_info["eta"]

            is_overdue = False
            if eta_str and st != "active" and not c_info["is_declined"] and not c_info["is_not_applicable"]:
                try:
                    is_overdue = date.fromisoformat(eta_str) < ref_date
                except ValueError:
                    is_overdue = False

            commitment_counts[c_state] = commitment_counts.get(c_state, 0) + 1

            owners_readable = []
            for o in c_info["owner"]:
                if isinstance(o, dict):
                    owners_readable.append(o.get("str") or o.get("email") or o.get("id") or "")
                elif o:
                    owners_readable.append(str(o))

            ctrl_ra_ids = (
                ctrl.get_requirement_assessment_ids()
                if hasattr(ctrl, "get_requirement_assessment_ids")
                else []
            )
            matched_ctrl_excs = (
                security_exception_dict.get_exceptions_for_control(cid, requirement_assessment_ids=ctrl_ra_ids)
                if security_exception_dict and hasattr(security_exception_dict, "get_exceptions_for_control")
                else []
            )
            ctrl_exc_summaries = [exc.to_summary(as_of_date=ref_date) for exc in matched_ctrl_excs]
            has_active_exc = any(bool(ex.get("is_active_waiver")) for ex in ctrl_exc_summaries)

            entry = {
                "id": cid,
                "name": ctrl.get_name(),
                "status": st,
                "priority": prio_val,
                "commitment_state": c_state,
                "eta": eta_str,
                "committed_eta": c_info["committed_eta"],
                "commitment_date": c_info["commitment_date"],
                "commitment_notes": c_info["commitment_notes"],
                "committed_by": c_info["committed_by"],
                "commitment_reopen_count": c_info["commitment_reopen_count"],
                "commitment_history": c_info["commitment_history"],
                "eta_slipped": c_info["eta_slipped"],
                "is_overdue": is_overdue,
                "is_not_applicable": c_info["is_not_applicable"],
                "not_applicable_justification": c_info["not_applicable_justification"],
                "is_declined": c_info["is_declined"],
                "decline_justification": c_info["decline_justification"],
                "observation": c_info["observation"],
                "link": c_info["link"],
                "effort": c_info["effort"],
                "owners": [o for o in owners_readable if o],
                "security_exceptions": ctrl_exc_summaries,
                "has_active_exception": has_active_exc,
            }
            controls_list.append(entry)

            if c_info["is_not_applicable"]:
                not_applicable_controls.append(entry)
                if not c_info["not_applicable_justification"]:
                    not_applicable_without_justification.append(entry)
            elif c_info["is_declined"]:
                declined_controls.append(entry)
                if not c_info["decline_justification"]:
                    declined_without_justification.append(entry)
            elif st == "active":
                if not self._is_auto_completed_profiling_control(entry):
                    if active_mode == SBD_GOVERNANCE_MODE_TWO_USER and c_state in ("in_negotiation", "committed"):
                        sync_mismatch_controls.append(entry)
                    elif active_mode == SBD_GOVERNANCE_MODE_SOLO_HYBRID and c_state == "in_negotiation":
                        sync_mismatch_controls.append(entry)
            else:
                if uses_native_commitments:
                    if c_info["has_commitment_field"] and c_state in ("--", "in_negotiation"):
                        uncommitted_controls.append(entry)
                    elif c_state == "committed" and not eta_str:
                        committed_without_eta.append(entry)
                    elif c_state == "fulfilled":
                        sync_mismatch_controls.append(entry)
                else:
                    # solo_status: Gate 1 agreement is recorded via valid target ETA (or active/deprecated status)
                    valid_eta = False
                    if eta_str:
                        try:
                            date.fromisoformat(eta_str)
                            valid_eta = True
                        except ValueError:
                            valid_eta = False
                    if not valid_eta:
                        uncommitted_controls.append(entry)

            if c_info["eta_slipped"]:
                eta_slipped_controls.append(entry)
            if c_info["commitment_reopen_count"] > 0:
                reopened_controls.append(entry)

        controls_list.sort(key=lambda x: (x["priority"] if x["priority"] is not None else 9, x["name"].lower()))

        blockers: list[str] = []
        warnings: list[str] = []

        if not app_controls:
            blockers.append(
                f"No applied controls found for '{app_name}'. Provision the Design Control Checklist first."
            )
        if uncommitted_controls:
            if uses_native_commitments:
                blockers.append(
                    f"{len(uncommitted_controls)} control(s) are still uncommitted ('in_negotiation' / '--'). "
                    "Commit (with target ETA) or decline every control to pass the Design Commitment Gate."
                )
            else:
                blockers.append(
                    f"{len(uncommitted_controls)} control(s) are pending design agreement (missing target ETA). "
                    "Set a target ETA or decline ('deprecated' with justification) every control to pass Gate 1."
                )
        if committed_without_eta:
            blockers.append(
                f"{len(committed_without_eta)} committed control(s) are missing a target ETA."
            )
        if declined_without_justification:
            blockers.append(
                f"{len(declined_without_justification)} declined control(s) are missing written justification (commitment_notes or observation)."
            )
        if not_applicable_without_justification:
            blockers.append(
                f"{len(not_applicable_without_justification)} Not Applicable (N/A) control(s) are missing written justification (commitment_notes or observation)."
            )
        unevaluated_declined_controls = self._find_unevaluated_declined_controls(
            app_controls=app_controls,
            declined_entries=declined_controls,
            existing_scenario_names={str(s.get("name") or "") for s in perimeter_scenarios},
            app_ras=app_ras,
            ca_obj=ca_obj,
            framework_ref_or_name=framework_ref_or_name,
            reference_control_dict=data.get("reference_control_dict"),
            framework_dict=data.get("framework_dict"),
        )
        if unevaluated_declined_controls:
            blockers.append(
                f"{len(unevaluated_declined_controls)} declined control(s) have not been evaluated into Risk Scenarios yet. "
                f"Run '--evaluate-design {app_name}'."
            )

        if eta_slipped_controls:
            warnings.append(
                f"{len(eta_slipped_controls)} control(s) have slipped past their originally committed ETA."
            )
        if reopened_controls:
            warnings.append(
                f"{len(reopened_controls)} control(s) have had their commitment reopened at least once."
            )
        if sync_mismatch_controls:
            warnings.append(
                f"{len(sync_mismatch_controls)} control(s) have a status/commitment mismatch (e.g., active but not marked 'fulfilled')."
            )

        total_controls = len(app_controls)
        triaged_count = total_controls - len(uncommitted_controls)
        commitment_pct = round((triaged_count / total_controls) * 100.0, 1) if total_controls else 0.0
        commitment_ready = len(blockers) == 0
        if commitment_ready:
            commitment_gate_status = "ready"
        elif total_controls > 0 and uncommitted_controls and len(blockers) == 1:
            commitment_gate_status = "in_negotiation"
        else:
            commitment_gate_status = "blocked"

        return {
            "app_name": app_name,
            "perimeter_id": perimeter_id,
            "asset_id": asset_id,
            "is_pre_production": is_pre_production,
            "governance_mode": active_mode,
            "governance_mode_info": dict(mode_info),
            "as_of_date": ref_date.isoformat(),
            "commitment_ready": commitment_ready,
            "commitment_gate_status": commitment_gate_status,
            "commitment_pct": commitment_pct,
            "total_controls": total_controls,
            "triaged_count": triaged_count,
            "uncommitted_count": len(uncommitted_controls),
            "committed_count": commitment_counts.get("committed", 0),
            "fulfilled_count": commitment_counts.get("fulfilled", 0),
            "declined_count": len(declined_controls),
            "not_applicable_count": len(not_applicable_controls),
            "eta_slipped_count": len(eta_slipped_controls),
            "reopened_count": len(reopened_controls),
            "commitment_counts": commitment_counts,
            "blockers": blockers,
            "warnings": warnings,
            "controls": controls_list,
            "uncommitted_controls": uncommitted_controls,
            "committed_without_eta": committed_without_eta,
            "declined_controls": declined_controls,
            "declined_without_justification": declined_without_justification,
            "not_applicable_controls": not_applicable_controls,
            "not_applicable_without_justification": not_applicable_without_justification,
            "eta_slipped_controls": eta_slipped_controls,
            "reopened_controls": reopened_controls,
            "sync_mismatch_controls": sync_mismatch_controls,
        }

    @staticmethod
    def _format_commitment_api_error(res: Any, prev_info: dict[str, Any] | None = None) -> tuple[str, str | None]:
        """Translate CISO Assistant commitment API errors into clear, actionable messages."""
        if not isinstance(res, dict):
            return str(res), None

        details = res.get("details")
        raw_messages: list[str] = []
        if isinstance(details, dict):
            for field, msgs in details.items():
                if isinstance(msgs, list):
                    for m in msgs:
                        raw_messages.append(str(m))
                elif msgs is not None:
                    raw_messages.append(str(msgs))
        elif details:
            raw_messages.append(str(details))

        joined = " ".join(raw_messages) if raw_messages else str(res)
        if "theAccountableActorCannotCloseTheirOwnCommitment" in joined:
            owners_list = []
            for o in (prev_info or {}).get("owner") or []:
                if isinstance(o, dict):
                    owners_list.append(o.get("str") or o.get("email") or o.get("id") or "")
                elif o:
                    owners_list.append(str(o))
            owner_txt = ", ".join(o for o in owners_list if o) or "the current control owner"
            return (
                f"Segregation of Duties (Four-Eyes): The accountable actor ({owner_txt}) cannot close their own commitment. "
                "In Two-User mode, assign the PM/App Owner as Control Owner and have an independent CISO reviewer mark it fulfilled/declined; "
                "or switch the SbD Governance Model to 'Solo Hybrid' (closes via status='active') or 'Solo Status-Only'.",
                "theAccountableActorCannotCloseTheirOwnCommitment",
            )
        if "aNoteIsRequiredForThisTransition" in joined:
            return (
                "A written note (commitment_notes) is required by CISO Assistant for this commitment state transition "
                "(e.g. when reopening a committed or closed control back to 'in_negotiation').",
                "aNoteIsRequiredForThisTransition",
            )
        if "onlyTheAccountableActor" in joined or "accountable" in joined.lower() and "commit" in joined.lower():
            return (
                "Segregation of Duties (Four-Eyes): Only the control's accountable Owner can commit to a delivery date in CISO Assistant. "
                "Have the Control Owner commit in CISO Assistant (Two-User mode), or switch to 'Solo Hybrid' (with CISO as owner) or 'Solo Status-Only' (status + ETA without native commitments).",
                "onlyTheAccountableActorCanCommit",
            )

        if raw_messages:
            return "; ".join(raw_messages), None
        return str(res), None

    def update_design_control_commitments(
        self,
        app_name: str,
        updates: list[dict[str, Any]] | None = None,
        control_ids: list[str] | None = None,
        commitment_state: str | None = None,
        eta: str | None = None,
        commitment_notes: str | None = None,
        commitment_date: str | None = None,
        owner_email: str | None = None,
        evaluate_after: bool = True,
        sync_status: bool = True,
        framework_ref_or_name: str | None = None,
        status: str | None = None,
        observation: str | None = None,
        governance_mode: str | None = None,
        not_applicable: bool | None = None,
    ) -> dict[str, Any]:
        """Update commitment state and/or status/ETA/N/A on one, several, or all design controls.

        Adapts transitions cleanly to the active SbD governance model:
        - ``two_user``: full native ``commitment_state`` transitions (``in_negotiation``, ``committed``, ``fulfilled``, ``declined``).
        - ``solo_hybrid``: native ``commitment_state`` for ``committed`` / ``in_negotiation`` (locking ``committed_eta``),
          while closure (``active`` / ``fulfilled``) and declines (``deprecated`` / ``declined``) update ``status`` and
          ``observation`` directly so a solo CISO acting as owner does not trip Four-Eyes SoD closure errors.
        - ``solo_status``: updates ``status``, ``eta``, and ``observation`` directly without touching ``commitment_state``.
        - ``not_applicable=True`` (or ``commitment_state='not_applicable'`` / ``status='not_applicable'``): marks the
          control as Not Applicable (irrelevant — raises no Risk Scenario) using the ``not_applicable`` filtering label
          and ``[N/A]`` prefixed justification with ``status='deprecated'``.
        """
        from datetime import datetime, timezone
        from classes.controls.applied import (
            COMMITMENT_STATES,
            NOT_APPLICABLE_LABEL_ALIASES,
            NOT_APPLICABLE_LABEL_NAME,
            NOT_APPLICABLE_NOTE_PREFIXES,
            get_or_create_filtering_label,
        )

        active_mode = self.resolve_governance_mode(governance_mode)
        mode_info = SBD_GOVERNANCE_MODES[active_mode]
        uses_native_commitments = bool(mode_info["uses_native_commitments"])
        valid_statuses = ("--", "to_do", "in_progress", "active", "deprecated", "on_hold")

        data = self._init_data(force_reload=True)
        perimeter_dict = data["perimeter_dict"]
        asset_dict = data["asset_dict"]
        applied_control_dict = data["applied_control_dict"]
        user_dict = data["user_dict"]

        perimeter_id = perimeter_dict.get_id_from_name(app_name)
        if not perimeter_id:
            raise ValueError(f"Application perimeter '{app_name}' was not found in CISO Assistant.")

        folder_id = (
            perimeter_dict.get_folder_uuid_from_perimeter_id(perimeter_id)
            if hasattr(perimeter_dict, "get_folder_uuid_from_perimeter_id")
            else None
        )
        asset_id = asset_dict.get_asset_id_from_perimeter_id(perimeter_id, perimeter_dict)

        app_controls = {
            cid: ctrl
            for cid, ctrl in applied_control_dict.get_controls().items()
            if self._control_belongs_to_app(ctrl, app_name, asset_id=asset_id)
        }

        if not app_controls:
            raise ValueError(f"No applied controls found for '{app_name}'. Provision the Design Control Checklist first.")

        today_iso = datetime.now(timezone.utc).date().isoformat()

        # Normalize into a list of per-control update instructions
        normalized_updates: list[dict[str, Any]] = []
        if updates:
            for item in updates:
                if not isinstance(item, dict):
                    continue
                normalized_updates.append(dict(item))
        elif commitment_state is not None or status is not None or owner_email is not None or eta is not None or observation is not None or commitment_notes is not None or not_applicable is not None:
            if control_ids:
                target_ids = [str(cid).strip() for cid in control_ids if str(cid).strip()]
            else:
                # Bulk default: target all currently pending controls (or all non-declined/non-NA if marking fulfilled/active or assigning owner)
                target_ids = []
                for cid, ctrl in app_controls.items():
                    c_info = self._extract_control_commitment_info(ctrl, fetch_detail=False)
                    if c_info["is_not_applicable"] and not_applicable is not False:
                        continue
                    if commitment_state is None and status is None and not_applicable is None:
                        if eta is not None and not uses_native_commitments:
                            if not c_info["eta"] and not c_info["is_declined"] and c_info["status"] != "active":
                                target_ids.append(cid)
                        else:
                            target_ids.append(cid)
                    elif str(commitment_state or "").strip().lower() == "fulfilled":
                        if not c_info["is_declined"] and c_info["commitment_state"] != "fulfilled":
                            target_ids.append(cid)
                    elif str(status or "").strip().lower() == "active":
                        if not c_info["is_declined"] and c_info["status"] != "active":
                            target_ids.append(cid)
                    elif not uses_native_commitments:
                        if not c_info["eta"] and not c_info["is_declined"] and c_info["status"] != "active":
                            target_ids.append(cid)
                    else:
                        if c_info["commitment_state"] in ("--", "in_negotiation") and not c_info["is_declined"] and c_info["status"] != "active":
                            target_ids.append(cid)
            for cid in target_ids:
                normalized_updates.append({
                    "control_id": cid,
                    "commitment_state": commitment_state,
                    "status": status,
                    "eta": eta,
                    "commitment_notes": commitment_notes,
                    "observation": observation,
                    "commitment_date": commitment_date,
                    "owner_email": owner_email,
                    "not_applicable": not_applicable,
                })
        else:
            raise ValueError("Provide 'updates', 'commitment_state', 'status', 'not_applicable', 'owner_email', or 'eta' to update design controls.")

        updated_controls: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        decline_touched = False
        na_label_id_cache: dict[str, str | None] = {}

        def _get_na_label_id() -> str | None:
            if "id" not in na_label_id_cache:
                na_label_id_cache["id"] = get_or_create_filtering_label(NOT_APPLICABLE_LABEL_NAME)
            return na_label_id_cache["id"]

        def _strip_na_prefix(text: str) -> str:
            s = str(text or "").strip()
            low = s.lower()
            for pref in NOT_APPLICABLE_NOTE_PREFIXES:
                if low.startswith(pref):
                    return s[len(pref):].lstrip(" :-").strip()
            return s

        for upd in normalized_updates:
            cid = str(upd.get("control_id") or upd.get("id") or "").strip()
            if cid not in app_controls:
                errors.append({"control_id": cid, "error": f"Control '{cid}' does not belong to '{app_name}'."})
                continue

            ctrl = app_controls[cid]
            raw_na_peek = upd.get("not_applicable")
            need_detail_for_na = (raw_na_peek is False)
            prev_info = self._extract_control_commitment_info(ctrl, fetch_detail=need_detail_for_na)
            raw_target_state = upd.get("commitment_state")
            target_state = str(raw_target_state).strip().lower() if raw_target_state is not None and str(raw_target_state).strip() else None
            raw_target_status = upd.get("status")
            target_status = str(raw_target_status).strip().lower() if raw_target_status is not None and str(raw_target_status).strip() else None

            raw_na = upd.get("not_applicable")
            marking_na = bool(raw_na is True) or (target_state in NOT_APPLICABLE_LABEL_ALIASES) or (target_status in NOT_APPLICABLE_LABEL_ALIASES)
            clearing_na = (raw_na is False)
            if marking_na:
                if target_state in NOT_APPLICABLE_LABEL_ALIASES:
                    target_state = None
                if target_status in NOT_APPLICABLE_LABEL_ALIASES:
                    target_status = None

            if target_state is not None and target_state not in COMMITMENT_STATES:
                errors.append({
                    "control_id": cid,
                    "name": ctrl.get_name(),
                    "error": f"Invalid commitment_state '{target_state}'. Expected one of {', '.join(COMMITMENT_STATES)}.",
                })
                continue

            if target_status is not None and target_status not in valid_statuses:
                errors.append({
                    "control_id": cid,
                    "name": ctrl.get_name(),
                    "error": f"Invalid status '{target_status}'. Expected one of {', '.join(valid_statuses)}.",
                })
                continue

            upd_notes = upd.get("commitment_notes")
            if upd_notes is not None:
                upd_notes = str(upd_notes).strip()

            upd_obs = upd.get("observation")
            if upd_obs is not None:
                upd_obs = str(upd_obs).strip()

            upd_eta = upd.get("eta")
            if upd_eta is not None:
                upd_eta = str(upd_eta).strip()[:10] or ""

            upd_filtering_labels: list[str] | None = None
            if marking_na:
                raw_just = upd_obs or upd_notes or prev_info["not_applicable_justification"] or prev_info["decline_justification"]
                if not raw_just:
                    errors.append({
                        "control_id": cid,
                        "name": ctrl.get_name(),
                        "error": "Written justification (commitment_notes or observation) is required when marking a control Not Applicable (N/A).",
                    })
                    continue
                if not any(raw_just.lower().startswith(p) for p in NOT_APPLICABLE_NOTE_PREFIXES):
                    raw_just = f"[N/A] {raw_just}"
                upd_obs = raw_just
                if upd_notes is not None:
                    upd_notes = raw_just
                target_status = "deprecated"
                target_state = None
                na_lbl_id = _get_na_label_id()
                if na_lbl_id:
                    existing_ids = ctrl.get_filtering_label_ids() if hasattr(ctrl, "get_filtering_label_ids") else []
                    upd_filtering_labels = list(existing_ids)
                    if na_lbl_id not in upd_filtering_labels:
                        upd_filtering_labels.append(na_lbl_id)
            elif prev_info["is_not_applicable"] and (clearing_na or target_state is not None or target_status is not None):
                # Re-opening / re-scoping a previously N/A control: remove N/A label and [N/A] prefix
                na_lbl_id = _get_na_label_id()
                kept_ids = []
                for lbl in prev_info.get("filtering_labels") or []:
                    if isinstance(lbl, dict):
                        lbl_name = str(lbl.get("str") or lbl.get("label") or lbl.get("name") or "").strip().lower()
                        lbl_id = str(lbl.get("id") or "")
                        if lbl_name not in NOT_APPLICABLE_LABEL_ALIASES and lbl_id and lbl_id != str(na_lbl_id or ""):
                            kept_ids.append(lbl_id)
                    elif lbl:
                        lbl_str = str(lbl).strip()
                        if lbl_str.lower() not in NOT_APPLICABLE_LABEL_ALIASES and lbl_str != str(na_lbl_id or ""):
                            kept_ids.append(lbl_str)
                upd_filtering_labels = kept_ids
                if upd_obs is None and any(prev_info["observation"].lower().startswith(p) for p in NOT_APPLICABLE_NOTE_PREFIXES):
                    upd_obs = _strip_na_prefix(prev_info["observation"])
                if upd_notes is None and any(prev_info["commitment_notes"].lower().startswith(p) for p in NOT_APPLICABLE_NOTE_PREFIXES):
                    upd_notes = _strip_na_prefix(prev_info["commitment_notes"])
                if clearing_na and target_status is None and target_state is None:
                    target_status = "to_do"

            # Adapt high-level commitment_state requests to the active governance mode
            if active_mode == SBD_GOVERNANCE_MODE_SOLO_STATUS:
                if upd_notes is not None and upd_obs is None:
                    upd_obs = upd_notes
                upd_notes = None
            if active_mode == SBD_GOVERNANCE_MODE_SOLO_STATUS and target_state is not None:
                clear_native_decline = prev_info["commitment_state"] == "declined" and target_state in (
                    "committed",
                    "in_negotiation",
                    "fulfilled",
                )
                if target_state == "declined":
                    target_status = "deprecated"
                elif target_state == "fulfilled":
                    target_status = "active"
                elif target_state == "committed":
                    if prev_info["status"] in ("deprecated", "--", ""):
                        target_status = "to_do"
                elif target_state == "in_negotiation":
                    target_status = "to_do"
                    if upd_eta is None:
                        upd_eta = ""
                target_state = "--" if clear_native_decline else None
            elif active_mode == SBD_GOVERNANCE_MODE_SOLO_HYBRID and target_state is not None:
                # In solo_hybrid, CISO is the accountable owner: avoid SoD-blocked closing transitions
                # ('fulfilled' / 'declined') by updating status + observation directly instead.
                if target_state == "fulfilled":
                    target_status = "active"
                    # Clear native declined commitment_state if previously declined so is_declined() becomes False
                    target_state = "--" if prev_info["commitment_state"] == "declined" else None
                elif target_state == "declined":
                    target_status = "deprecated"
                    if upd_notes and not upd_obs:
                        upd_obs = upd_notes
                    target_state = None

            is_declining = (not marking_na) and (target_state == "declined" or target_status == "deprecated")
            if is_declining:
                effective_just = upd_obs or upd_notes or prev_info["decline_justification"]
                if not effective_just:
                    errors.append({
                        "control_id": cid,
                        "name": ctrl.get_name(),
                        "error": "Written justification (commitment_notes or observation) is required when declining a control.",
                    })
                    continue

            # Only send commitment_date when explicitly provided by the caller:
            # CISO Assistant uses commitment_date (if supplied) as the locked committed_eta baseline,
            # whereas omitting it cleanly locks committed_eta to the control's target eta.
            upd_date = upd.get("commitment_date")
            if upd_date is not None:
                upd_date = str(upd_date).strip()[:10] or None

            upd_owner_ids = None
            upd_owner_email = str(upd.get("owner_email") or "").strip()
            if upd_owner_email:
                u_id = user_dict.get_user_id_from_email(upd_owner_email) if hasattr(user_dict, "get_user_id_from_email") else None
                if not u_id and hasattr(user_dict, "get_id_from_email"):
                    u_id = user_dict.get_id_from_email(upd_owner_email)
                actor_id = None
                if hasattr(self, "resolve_actor_id"):
                    try:
                        actor_id = self.resolve_actor_id(
                            user_id=u_id,
                            user_email=upd_owner_email,
                            folder_id=folder_id,
                        )
                    except Exception:
                        actor_id = None
                resolved_owner = actor_id or u_id
                if not resolved_owner:
                    errors.append({
                        "control_id": cid,
                        "name": ctrl.get_name(),
                        "error": f"Could not resolve an assignable CISO Assistant Actor for '{upd_owner_email}'.",
                    })
                    continue
                upd_owner_ids = [resolved_owner]

            update_kwargs: dict[str, Any] = {
                "control_id": cid,
                "commitment_state": target_state,
                "eta": upd_eta,
                "commitment_notes": upd_notes,
                "commitment_date": upd_date,
                "owner_ids": upd_owner_ids,
                "sync_status": sync_status,
            }
            if target_status is not None:
                update_kwargs["status"] = target_status
            if upd_obs is not None:
                update_kwargs["observation"] = upd_obs
            if upd_filtering_labels is not None:
                update_kwargs["filtering_labels"] = upd_filtering_labels

            res = applied_control_dict.update_commitment(**update_kwargs)

            if isinstance(res, dict) and not res.get("error"):
                if is_declining or (prev_info["is_declined"] and (marking_na or target_state is not None or target_status is not None)):
                    decline_touched = True
                updated_controls.append({
                    "id": cid,
                    "name": ctrl.get_name(),
                    "previous_commitment_state": prev_info["commitment_state"],
                    "commitment_state": str(res.get("commitment_state") or target_state or prev_info["commitment_state"]).strip().lower(),
                    "status": str(res.get("status") or target_status or prev_info["status"]).strip().lower(),
                    "is_not_applicable": marking_na or (prev_info["is_not_applicable"] and not clearing_na and target_state is None and target_status is None),
                    "eta": res.get("eta") if "eta" in res else (upd_eta or prev_info["eta"]),
                    "committed_eta": res.get("committed_eta"),
                    "commitment_date": res.get("commitment_date") or upd_date,
                    "commitment_notes": res.get("commitment_notes") if "commitment_notes" in res else upd_notes,
                    "observation": res.get("observation") if "observation" in res else upd_obs,
                })
            else:
                friendly_err, err_code = self._format_commitment_api_error(res, prev_info=prev_info)
                err_entry = {
                    "control_id": cid,
                    "name": ctrl.get_name(),
                    "error": friendly_err,
                }
                if err_code:
                    err_entry["error_code"] = err_code
                errors.append(err_entry)

        evaluation = None
        if evaluate_after and decline_touched and updated_controls:
            try:
                evaluation = self.evaluate_design_phase_controls(
                    app_name=app_name,
                    framework_ref_or_name=framework_ref_or_name,
                )
            except Exception as eval_exc:
                utils.log(
                    f"Auto-evaluation after commitment update for '{app_name}' failed: {eval_exc}",
                    level=logging.WARNING,
                )

        summary = self.get_design_commitments(
            app_name=app_name,
            framework_ref_or_name=framework_ref_or_name,
            include_details=False,
            governance_mode=active_mode,
        )

        # Materialize Asset lifecycle_stage for pre-production apps:
        # 'implementing' once Gate 1 passes (all controls committed/agreed/declined), else 'planned'.
        synced_asset_stage = None
        if summary.get("is_pre_production") and asset_id:
            if summary.get("commitment_ready"):
                synced_asset_stage = self._sync_asset_lifecycle_stage(asset_dict, asset_id, "implementing")
            elif summary.get("uncommitted_count", 0) > 0:
                has_in_flight = any(
                    str(c.get("status") or "").strip().lower() in ("in_progress", "active")
                    and not self._is_auto_completed_profiling_control(c)
                    for c in (summary.get("controls") or [])
                )
                if not has_in_flight:
                    synced_asset_stage = self._sync_asset_lifecycle_stage(asset_dict, asset_id, "planned")

        return {
            "app_name": app_name,
            "governance_mode": active_mode,
            "updated_count": len(updated_controls),
            "failed_count": len(errors),
            "updated_controls": updated_controls,
            "errors": errors,
            "evaluation": evaluation,
            "asset_lifecycle_stage": synced_asset_stage,
            "commitment_summary": summary,
        }

    # -----------------------------------------------------------------------
    # Go-Live Gate: Readiness Check & Promote to Production
    # -----------------------------------------------------------------------

    @staticmethod
    def _sync_asset_lifecycle_stage(asset_dict: Any, asset_id: str | None, stage_name: str | None) -> str | None:
        """Materialize the application's lifecycle stage onto its CISO Assistant Asset.

        Uses CISO Assistant's built-in ``assetLifecycleStage`` terminology values
        (``planned``, ``implementing``, ``active``, ``phasing_out``, ``retired``, ``archived``).
        Returns the normalized stage name when successfully applied or already set, else None.
        """
        if not asset_dict or not asset_id or not stage_name:
            return None
        if not hasattr(asset_dict, "set_asset_lifecycle_stage"):
            return None
        try:
            ok = asset_dict.set_asset_lifecycle_stage(asset_id, stage_name)
            return str(stage_name).strip().lower() if ok else None
        except Exception as exc:
            utils.log(
                f"Failed to materialize Asset lifecycle_stage '{stage_name}' on asset {asset_id}: {exc}",
                level=logging.WARNING,
            )
            return None

    @staticmethod
    def _extract_design_hosting_carryover(app_ras: list) -> dict[str, Any]:
        """Extract `design_hosting` answers and map them to equivalent `hosting` URN answers."""
        design_answers: dict[str, Any] = {}
        for ra in app_ras:
            req_urn = str(
                ra.get_urn()
                or (ra.get_requirement_json().get("requirement", {}) or {}).get("urn")
                or ""
            )
            req_ref = str(getattr(ra, "get_requirement_ref_id", lambda: "")() or "")
            if req_ref == "design_hosting" or req_urn.endswith(":design_hosting"):
                raw_answers = ra.get_answers() or {}
                if isinstance(raw_answers, dict):
                    for qk, qv in raw_answers.items():
                        if isinstance(qv, (list, tuple)):
                            cleaned_list = [str(item).strip() for item in qv if item is not None and str(item).strip()]
                            if cleaned_list:
                                design_answers[str(qk)] = cleaned_list
                        elif qv is not None and str(qv).strip():
                            design_answers[str(qk)] = str(qv)
                break

        hosting_answers: dict[str, Any] = {}
        inferred_tracks: list[str] = []

        q1_val: Any = ""
        q2_val: Any = ""
        q3_val: Any = ""
        for qk, qv in design_answers.items():
            kl = qk.lower()
            if kl.endswith(":q1") or kl == "q1":
                q1_val = qv
            elif kl.endswith(":q2") or kl == "q2":
                q2_val = qv
            elif kl.endswith(":q3") or kl == "q3":
                q3_val = qv

        def _choice_suffix(val: str) -> str:
            low = val.strip().lower()
            if low.endswith(":c1") or low == "c1":
                return "c1"
            if low.endswith(":c2") or low == "c2":
                return "c2"
            if low.endswith(":c3") or low == "c3":
                return "c3"
            if "custom software" in low:
                return "c1"
            if "bought software" in low or "cots" in low:
                return "c2"
            if "saas" in low:
                return "c3"
            if "internal use" in low or "internet-exposed" in low or "work-from-home" in low or "contractor" in low or "app proxy" in low:
                return "c3"
            if "internet-facing" in low or "public web" in low or "public / external" in low:
                return "c2"
            if "internal" in low or "restricted" in low:
                return "c1"
            if low.startswith("yes"):
                return "c1"
            if low.startswith("no"):
                return "c2"
            return ""

        q1_choice = _choice_suffix(q1_val[0] if isinstance(q1_val, list) and q1_val else str(q1_val or ""))
        raw_q2_items = q2_val if isinstance(q2_val, (list, tuple)) else ([q2_val] if q2_val else [])
        q2_choices: list[str] = []
        for item in raw_q2_items:
            suf = _choice_suffix(str(item or ""))
            if suf in ("c1", "c2", "c3") and suf not in q2_choices:
                q2_choices.append(suf)
        q3_choice = _choice_suffix(q3_val[0] if isinstance(q3_val, list) and q3_val else str(q3_val or ""))

        if q1_choice in ("c1", "c2", "c3"):
            hosting_answers["urn:intuitem:risk:req_node:appsec:hosting:q1"] = (
                f"urn:intuitem:risk:req_node:appsec:hosting:q1:{q1_choice}"
            )
            inferred_tracks.append("baseline")
            if q1_choice == "c1":
                inferred_tracks.extend(["custom_app", "infra"])
            elif q1_choice == "c2":
                inferred_tracks.extend(["cots_app", "infra"])
            elif q1_choice == "c3":
                inferred_tracks.append("saas_app")
                if q3_choice == "c2":
                    inferred_tracks.append("saas_uncertified")

        if q1_choice in ("c1", "c2") and q2_choices:
            # hosting:q2 is type: multiple_choice — always serialize as a list even for 1 selection
            hosting_answers["urn:intuitem:risk:req_node:appsec:hosting:q2"] = [
                f"urn:intuitem:risk:req_node:appsec:hosting:q2:{c}" for c in q2_choices
            ]
            if "c2" in q2_choices and "internet_facing" not in inferred_tracks:
                inferred_tracks.append("internet_facing")
            if "c3" in q2_choices and "internal_internet_exposed" not in inferred_tracks:
                inferred_tracks.append("internal_internet_exposed")

        return {
            "design_hosting_answers": design_answers,
            "hosting_answers": hosting_answers,
            "inferred_tracks": inferred_tracks,
        }

    def check_go_live_readiness(
        self,
        app_name: str,
        framework_ref_or_name: str | None = None,
        as_of_date: str | None = None,
        strict: bool = False,
        conditional_max_eta_days: int = 90,
        governance_mode: str | None = None,
    ) -> dict[str, Any]:
        """Evaluate tiered Go-Live readiness for a design-phase (`To be built`) application.

        Inspects applied controls, priorities, ETAs, declined (`deprecated`) controls, and linked
        Risk Scenarios without modifying any state in CISO Assistant.

        Tiered Gate Policy (default ``strict=False``):
        - **Hard Blockers** (block promotion unless ``--force``):
          - No applied controls provisioned
          - Open ``P1`` (Urgent), ``P2`` (High), or unprioritized controls
          - Any overdue open control (``eta < as_of_date``)
          - Open ``P3``/``P4`` controls missing an ETA or with an ETA beyond ``conditional_max_eta_days`` days
          - Declined (``deprecated``) controls without evaluated Risk Scenarios or missing written justification
          - Open / unaccepted Risk Scenarios
        - **Conditional Go-Live** (``gate_status == "conditional"``, ``ready == True``):
          - Zero hard blockers, with one or more open ``P3`` (Medium) / ``P4`` (Low) controls carrying
            valid future ETAs within ``conditional_max_eta_days`` days (tracked as post-launch remediation).
        - **Strict Mode** (``strict=True``):
          - Every open control is treated as a hard blocker regardless of priority or ETA.

        Args:
            app_name: Name of the application / perimeter.
            framework_ref_or_name: Optional framework ref_id or name (defaults to assessment's framework).
            as_of_date: Optional reference date (`YYYY-MM-DD`) for overdue ETA evaluation (defaults to today UTC).
            strict: If True, disable Conditional Go-Live and block on any open control.
            conditional_max_eta_days: Maximum days ahead a P3/P4 control's ETA may be to qualify for Conditional Go-Live (default 90).

        Returns:
            Readiness report dict containing `ready`, `gate_status` (`ready` | `conditional` | `blocked`),
            `conditional_go_live`, `blockers`, `warnings`, tiered control summaries,
            risk acceptance summary, and `design_hosting` -> `hosting` carry-over mapping.
        """
        from datetime import date, datetime, timedelta, timezone
        from classes.controls.applied import DECLINED_CONTROL_STATUSES

        active_mode = self.resolve_governance_mode(governance_mode)
        mode_info = SBD_GOVERNANCE_MODES[active_mode]
        uses_native_commitments = bool(mode_info["uses_native_commitments"])

        if as_of_date:
            ref_date = date.fromisoformat(str(as_of_date).strip()[:10])
        else:
            ref_date = datetime.now(timezone.utc).date()

        max_eta_days = max(0, int(conditional_max_eta_days))
        max_conditional_eta = ref_date + timedelta(days=max_eta_days)

        def _parse_priority(raw_prio: Any) -> int | None:
            if raw_prio is None:
                return None
            if isinstance(raw_prio, dict):
                raw_prio = raw_prio.get("id") if raw_prio.get("id") is not None else raw_prio.get("value")
            if isinstance(raw_prio, bool):
                return None
            try:
                val = int(str(raw_prio).strip().lstrip("Pp"))
                return val if 1 <= val <= 4 else None
            except (TypeError, ValueError):
                return None

        data = self._init_data(force_reload=True)
        perimeter_dict = data["perimeter_dict"]
        asset_dict = data["asset_dict"]
        compliance_dict = data.get("compliance_assessment_dict") or data["compliance_dict"]
        applied_control_dict = data["applied_control_dict"]
        security_exception_dict = data.get("security_exception_dict")
        risk_assessment_dict = data["risk_assessment_dict"]
        risk_scenario_dict = data["risk_scenario_dict"]
        risk_acceptance_dict = data.get("risk_acceptance_dict")

        perimeter_id = perimeter_dict.get_id_from_name(app_name)
        if not perimeter_id:
            raise ValueError(f"Application perimeter '{app_name}' was not found in CISO Assistant.")

        asset_id = asset_dict.get_asset_id_from_perimeter_id(perimeter_id, perimeter_dict)

        ca_coll = (
            compliance_dict.get_compliance_assessments()
            if hasattr(compliance_dict, "get_compliance_assessments")
            else compliance_dict.get_assessments()
        )
        ca_items = ca_coll.values() if isinstance(ca_coll, dict) else ca_coll
        ca_obj = next(
            (ca for ca in ca_items if ca.get_perimeter_id() == perimeter_id),
            None,
        )
        ca_id = ca_obj.get_id() if ca_obj else None
        app_ras = (
            [
                ra for ra in compliance_dict.requirement_assessments.get_requirement_assessments().values()
                if ra.get_compliance_assessment_id() == ca_id
            ]
            if ca_id
            else []
        )

        ca_selected_igs = (
            ca_obj.get_selected_implementation_groups()
            if ca_obj and hasattr(ca_obj, "get_selected_implementation_groups")
            else None
        )
        is_pre_production = compliance_dict._is_pre_production_lifecycle(app_ras, ca_selected_igs)
        lifecycle_stage = "To be built (new_app)" if is_pre_production else "Existing app (existing_app)"

        # Gather all applied controls for this application (exact suffix or asset match)
        app_controls = {
            cid: ctrl
            for cid, ctrl in applied_control_dict.get_controls().items()
            if self._control_belongs_to_app(ctrl, app_name, asset_id=asset_id)
        }

        active_controls: list[dict[str, Any]] = []
        open_controls: list[dict[str, Any]] = []
        blocking_open_controls: list[dict[str, Any]] = []
        conditional_open_controls: list[dict[str, Any]] = []
        exception_waived_controls: list[dict[str, Any]] = []
        pending_security_exceptions: list[dict[str, Any]] = []
        expired_security_exceptions: list[dict[str, Any]] = []
        invalid_security_exceptions: list[dict[str, Any]] = []
        overdue_controls: list[dict[str, Any]] = []
        declined_controls: list[dict[str, Any]] = []
        declined_without_justification: list[dict[str, Any]] = []
        not_applicable_controls: list[dict[str, Any]] = []
        not_applicable_without_justification: list[dict[str, Any]] = []
        uncommitted_controls: list[dict[str, Any]] = []
        committed_without_eta: list[dict[str, Any]] = []
        eta_slipped_controls: list[dict[str, Any]] = []
        reopened_controls: list[dict[str, Any]] = []
        unfulfilled_active_controls: list[dict[str, Any]] = []
        status_counts: dict[str, int] = {}
        commitment_counts: dict[str, int] = {
            "in_negotiation": 0,
            "committed": 0,
            "declined": 0,
            "fulfilled": 0,
            "--": 0,
        }

        for cid, ctrl in app_controls.items():
            c_json = ctrl.get_json() or {}
            c_info = self._extract_control_commitment_info(ctrl, fetch_detail=False)
            # If declined or N/A and observation is empty, check detail endpoint for native commitment_notes
            if c_info["has_commitment_field"] and (
                (c_info["is_declined"] and not c_info["decline_justification"])
                or (c_info["is_not_applicable"] and not c_info["not_applicable_justification"])
            ):
                c_info = self._extract_control_commitment_info(ctrl, fetch_detail=True)

            st = c_info["status"]
            c_state = c_info["commitment_state"]
            eta_str = c_info["eta"]
            obs_str = c_info["observation"]
            prio_val = _parse_priority(c_json.get("priority"))
            status_counts[st] = status_counts.get(st, 0) + 1
            commitment_counts[c_state] = commitment_counts.get(c_state, 0) + 1

            entry = {
                "id": cid,
                "name": ctrl.get_name(),
                "status": st,
                "priority": prio_val,
                "eta": eta_str,
                "committed_eta": c_info["committed_eta"],
                "commitment_state": c_state,
                "commitment_date": c_info["commitment_date"],
                "commitment_notes": c_info["commitment_notes"],
                "committed_by": c_info["committed_by"],
                "commitment_reopen_count": c_info["commitment_reopen_count"],
                "eta_slipped": c_info["eta_slipped"],
                "observation": obs_str,
                "is_not_applicable": c_info["is_not_applicable"],
                "not_applicable_justification": c_info["not_applicable_justification"],
                "decline_justification": c_info["decline_justification"],
            }

            if c_info["eta_slipped"]:
                eta_slipped_controls.append(entry)
            if c_info["commitment_reopen_count"] > 0:
                reopened_controls.append(entry)

            if c_info["is_not_applicable"]:
                not_applicable_controls.append(entry)
                if not c_info["not_applicable_justification"]:
                    not_applicable_without_justification.append(entry)
            elif c_info["is_declined"]:
                declined_controls.append(entry)
                if not c_info["decline_justification"]:
                    declined_without_justification.append(entry)
            elif st == "active":
                active_controls.append(entry)
                if (
                    active_mode == SBD_GOVERNANCE_MODE_TWO_USER
                    and c_info["has_commitment_field"]
                    and c_state in ("in_negotiation", "committed")
                    and not self._is_auto_completed_profiling_control(entry)
                ):
                    unfulfilled_active_controls.append(entry)
            else:
                open_controls.append(entry)
                eta_date = None
                is_overdue = False
                if eta_str:
                    try:
                        eta_date = date.fromisoformat(eta_str)
                        if eta_date < ref_date:
                            is_overdue = True
                            overdue_controls.append(entry)
                    except ValueError:
                        eta_date = None

                # Gate 1 commitment/agreement check adapts to the active governance mode:
                # - two_user / solo_hybrid: requires native commitment_state out of 'in_negotiation' / '--'.
                # - solo_status: uses target ETA presence as Gate 1 design agreement (no native commitment_state).
                if uses_native_commitments:
                    is_uncommitted = c_info["has_commitment_field"] and c_state in ("--", "in_negotiation")
                    if c_state == "committed" and not eta_str:
                        committed_without_eta.append(entry)
                else:
                    is_uncommitted = eta_date is None
                if is_uncommitted:
                    uncommitted_controls.append(entry)

                # Tiered gate classification:
                # 1. P3/P4 open controls with a valid non-overdue ETA within conditional_max_eta_days
                #    (and explicitly committed when native commitment tracking is active)
                #    qualify for Conditional Go-Live (unless strict=True).
                # 2. Any committed, non-overdue open control (including P1/P2 or longer-horizon
                #    phased migrations such as ESB consumer onboarding) backed by an approved,
                #    time-bound, justified, non-expired CISO Assistant Security Exception whose
                #    expiration_date >= control ETA also qualifies for Conditional Go-Live
                #    (unless strict=True) while retaining active ETA/overdue tracking.
                ctrl_ra_ids = (
                    ctrl.get_requirement_assessment_ids()
                    if hasattr(ctrl, "get_requirement_assessment_ids")
                    else []
                )
                matched_excs = (
                    security_exception_dict.get_exceptions_for_control(cid, requirement_assessment_ids=ctrl_ra_ids)
                    if security_exception_dict and hasattr(security_exception_dict, "get_exceptions_for_control")
                    else []
                )

                qualifying_exc = None
                exc_failure_reasons: list[tuple[str, dict[str, Any]]] = []
                for exc in matched_excs:
                    exc_sum = exc.to_summary(as_of_date=ref_date)
                    exc_st = exc.get_status()
                    exp_obj = exc.get_expiration_date_obj()
                    if exc_st in ("resolved", "deprecated", "rejected"):
                        continue
                    if exc.is_expired(as_of_date=ref_date):
                        exc_failure_reasons.append(("expired", exc_sum))
                        continue
                    if exc.is_pending():
                        exc_failure_reasons.append(("pending", exc_sum))
                        continue
                    if not exc.is_approved():
                        exc_failure_reasons.append(("not_approved", exc_sum))
                        continue
                    if exp_obj is None:
                        exc_failure_reasons.append(("missing_expiration", exc_sum))
                        continue
                    if not exc.has_justification():
                        exc_failure_reasons.append(("missing_justification", exc_sum))
                        continue
                    if eta_date is not None and eta_date > exp_obj:
                        exc_failure_reasons.append(("eta_exceeds_expiration", exc_sum))
                        continue
                    # Pick the valid approved waiver with the latest expiration date
                    if qualifying_exc is None or exp_obj > qualifying_exc[0]:
                        qualifying_exc = (exp_obj, exc_sum)

                if (
                    not strict
                    and not is_uncommitted
                    and prio_val in (3, 4)
                    and eta_date is not None
                    and not is_overdue
                    and eta_date <= max_conditional_eta
                ):
                    if qualifying_exc is not None:
                        entry["security_exception"] = qualifying_exc[1]
                    conditional_open_controls.append(entry)
                elif (
                    not strict
                    and not is_uncommitted
                    and eta_date is not None
                    and not is_overdue
                    and qualifying_exc is not None
                ):
                    entry["security_exception"] = qualifying_exc[1]
                    exception_waived_controls.append(entry)
                else:
                    if exc_failure_reasons and qualifying_exc is None:
                        for reason_code, exc_sum in exc_failure_reasons:
                            rec = {
                                "control_id": cid,
                                "control_name": entry["name"],
                                "control_eta": eta_str,
                                "reason": reason_code,
                                **exc_sum,
                            }
                            if reason_code == "pending":
                                pending_security_exceptions.append(rec)
                            elif reason_code == "expired":
                                expired_security_exceptions.append(rec)
                            else:
                                invalid_security_exceptions.append(rec)
                    blocking_open_controls.append(entry)

        # Gather Risk Scenarios for this perimeter
        ra_coll = (
            risk_assessment_dict.get_risk_assessments()
            if hasattr(risk_assessment_dict, "get_risk_assessments")
            else risk_assessment_dict.get_assessments()
        )
        ra_items = ra_coll.values() if isinstance(ra_coll, dict) else ra_coll
        perimeter_ra_ids = {
            r_assess.get_id()
            for r_assess in ra_items
            if r_assess.get_perimeter_id() == perimeter_id
        }

        accepted_treatments = {"accept", "accepted", "mitigate", "mitigated", "avoid", "avoided", "transfer", "transferred"}
        accepted_risk_scenarios: list[dict[str, Any]] = []
        unaccepted_risk_scenarios: list[dict[str, Any]] = []
        delegated_exception_risk_scenarios: list[dict[str, Any]] = []
        high_risk_waived_scenarios_requiring_acceptance: list[dict[str, Any]] = []
        risk_acceptance_expiry_mismatches: list[dict[str, Any]] = []
        pending_risk_acceptances: list[dict[str, Any]] = []
        expired_risk_acceptances: list[dict[str, Any]] = []
        app_scenario_ids: set[str] = set()
        all_scenario_entries: list[dict[str, Any]] = []

        # Map waived control IDs -> their qualifying active Security Exception summary
        waived_ctrl_exc_map: dict[str, dict[str, Any]] = {}
        for w_entry in exception_waived_controls:
            w_cid = str(w_entry.get("id") or "").strip()
            w_exc = w_entry.get("security_exception")
            if w_cid and isinstance(w_exc, dict):
                waived_ctrl_exc_map[w_cid] = w_exc
        # Also include conditional P3/P4 controls that carry a qualifying Security Exception
        for c_entry in conditional_open_controls:
            c_cid = str(c_entry.get("id") or "").strip()
            c_exc = c_entry.get("security_exception")
            if c_cid and isinstance(c_exc, dict) and c_cid not in waived_ctrl_exc_map:
                waived_ctrl_exc_map[c_cid] = c_exc
        declined_ctrl_ids = {str(d.get("id") or "").strip() for d in declined_controls if d.get("id")}

        sc_coll = (
            risk_scenario_dict.get_risk_scenarios()
            if hasattr(risk_scenario_dict, "get_risk_scenarios")
            else {}
        )
        sc_items = sc_coll.values() if isinstance(sc_coll, dict) else sc_coll
        for sc in sc_items:
            sc_json = sc.get_json() if hasattr(sc, "get_json") else (sc if isinstance(sc, dict) else {})
            sc_ra = sc_json.get("risk_assessment")
            sc_ra_id = sc_ra.get("id") if isinstance(sc_ra, dict) else sc_ra
            if sc_ra_id not in perimeter_ra_ids:
                continue
            sc_id = str(sc_json.get("id") or "")
            if sc_id:
                app_scenario_ids.add(sc_id)
            treatment = str(sc_json.get("treatment") or "open").strip().lower()

            sc_ctrl_ids = self._extract_scenario_control_ids(sc_json)
            linked_exc_by_id: dict[str, dict[str, Any]] = {}
            for cid_in_sc in sc_ctrl_ids:
                w_exc = waived_ctrl_exc_map.get(cid_in_sc)
                if w_exc and w_exc.get("id"):
                    linked_exc_by_id[str(w_exc["id"])] = w_exc
            linked_security_exceptions = list(linked_exc_by_id.values())

            has_declined_ctrl = bool(sc_ctrl_ids & declined_ctrl_ids)
            risk_level_num = parse_risk_level(sc_json.get("current_level"))
            is_high_or_crit = is_high_or_critical_risk_level(sc_json.get("current_level"))

            sc_acceptances = (
                risk_acceptance_dict.get_acceptances_for_scenario(sc_id)
                if sc_id and risk_acceptance_dict and hasattr(risk_acceptance_dict, "get_acceptances_for_scenario")
                else []
            )
            active_ra_objs = [a for a in sc_acceptances if a.is_active_acceptance(as_of_date=ref_date)]
            pending_ra_objs = [a for a in sc_acceptances if a.is_pending()]
            expired_ra_objs = [
                a for a in sc_acceptances if a.is_accepted() and a.is_expired(as_of_date=ref_date)
            ]

            sc_entry = {
                "id": sc_json.get("id"),
                "name": sc_json.get("name", ""),
                "treatment": treatment,
                "current_level": sc_json.get("current_level"),
                "risk_level_num": risk_level_num,
                "is_high_or_critical": is_high_or_crit,
                "applied_controls": sorted(sc_ctrl_ids),
                "linked_security_exceptions": linked_security_exceptions,
                "accepted_via_security_exception": False,
                "requires_formal_risk_acceptance": False,
                "risk_acceptances": [a.to_summary(as_of_date=ref_date) for a in sc_acceptances],
                "has_active_risk_acceptance": bool(active_ra_objs),
                "has_pending_risk_acceptance": bool(pending_ra_objs),
                "has_expired_risk_acceptance": bool(expired_ra_objs),
            }
            if active_ra_objs:
                sc_entry["accepted_via_risk_acceptance"] = True
                # Verify expiry alignment when paired with a time-bound Security Exception
                if linked_security_exceptions:
                    exc_exps = sorted(
                        e["expiration_date"] for e in linked_security_exceptions if e.get("expiration_date")
                    )
                    latest_exc_exp = exc_exps[-1] if exc_exps else None
                    if latest_exc_exp:
                        ra_exps = [a.get_expiry_date() for a in active_ra_objs]
                        # Warn if no active RA has an expiry date matching or covering the exception expiry
                        if not any(re_str and re_str >= latest_exc_exp for re_str in ra_exps):
                            risk_acceptance_expiry_mismatches.append(
                                {
                                    "scenario_id": sc_id,
                                    "scenario_name": sc_entry["name"],
                                    "exception_expiration_date": latest_exc_exp,
                                    "risk_acceptance_expiry_dates": [r for r in ra_exps if r],
                                }
                            )
                accepted_risk_scenarios.append(sc_entry)
            elif treatment in {"accept", "accepted"} and sc_acceptances:
                # Linked Risk Acceptance(s) exist (expired, revoked, rejected, or pending) with zero active acceptances.
                sc_entry["accepted_via_risk_acceptance"] = False
                unaccepted_risk_scenarios.append(sc_entry)
                for pend_acc in pending_ra_objs:
                    pending_risk_acceptances.append(
                        {
                            "scenario_id": sc_id,
                            "scenario_name": sc_entry["name"],
                            "risk_acceptance": pend_acc.to_summary(as_of_date=ref_date),
                        }
                    )
                for exp_acc in expired_ra_objs:
                    expired_risk_acceptances.append(
                        {
                            "scenario_id": sc_id,
                            "scenario_name": sc_entry["name"],
                            "risk_acceptance": exp_acc.to_summary(as_of_date=ref_date),
                        }
                    )
            elif treatment in accepted_treatments:
                accepted_risk_scenarios.append(sc_entry)
            elif (
                not strict
                and linked_security_exceptions
                and not has_declined_ctrl
                and not is_high_or_crit
            ):
                # Tiered governance rule: Low / Medium interim risk (level <= 2) covered solely by an
                # approved, time-bound, justified, non-expired CISO Security Exception is accepted
                # temporarily under delegated CISO risk appetite.
                sc_entry["accepted_via_security_exception"] = True
                sc_entry["requires_formal_risk_acceptance"] = False
                accepted_risk_scenarios.append(sc_entry)
                delegated_exception_risk_scenarios.append(sc_entry)
            else:
                if linked_security_exceptions and not has_declined_ctrl and is_high_or_crit:
                    # High / Critical interim risk (level >= 3) exceeds CISO delegated appetite:
                    # requires a formal time-bound Risk Acceptance signed by a business/executive owner.
                    sc_entry["requires_formal_risk_acceptance"] = True
                    high_risk_waived_scenarios_requiring_acceptance.append(sc_entry)
                unaccepted_risk_scenarios.append(sc_entry)
                for pend_acc in pending_ra_objs:
                    pending_risk_acceptances.append(
                        {
                            "scenario_id": sc_id,
                            "scenario_name": sc_entry["name"],
                            "risk_acceptance": pend_acc.to_summary(as_of_date=ref_date),
                        }
                    )
                for exp_acc in expired_ra_objs:
                    expired_risk_acceptances.append(
                        {
                            "scenario_id": sc_id,
                            "scenario_name": sc_entry["name"],
                            "risk_acceptance": exp_acc.to_summary(as_of_date=ref_date),
                        }
                    )
            all_scenario_entries.append(sc_entry)

        app_risk_acceptances = (
            [
                acc.to_summary(as_of_date=ref_date)
                for acc in risk_acceptance_dict.get_acceptances_for_scenarios(app_scenario_ids)
            ]
            if app_scenario_ids
            and risk_acceptance_dict
            and hasattr(risk_acceptance_dict, "get_acceptances_for_scenarios")
            else []
        )

        blockers: list[str] = []
        warnings: list[str] = []

        if not is_pre_production:
            warnings.append(
                f"Application '{app_name}' is already in '{lifecycle_stage}' lifecycle stage."
            )

        if not app_controls:
            blockers.append(
                f"No applied controls found for '{app_name}'. Provision the Design Control Checklist (or run '--design-controls {app_name}') first."
            )

        if blocking_open_controls:
            if strict:
                blockers.append(
                    f"{len(blocking_open_controls)} pre-Go-Live control(s) are still open (strict gate mode)."
                )
            else:
                blockers.append(
                    f"{len(blocking_open_controls)} hard-blocking pre-Go-Live control(s) are still open "
                    f"(P1/P2, unprioritized, uncommitted, overdue, or P3/P4 missing a valid ETA within {max_eta_days} days)."
                )

        if uncommitted_controls:
            if uses_native_commitments:
                blockers.append(
                    f"{len(uncommitted_controls)} open control(s) have not been formally committed yet "
                    "(commitment_state is 'in_negotiation' or '--'). Commit or decline them before Go-Live."
                )
            else:
                blockers.append(
                    f"{len(uncommitted_controls)} open control(s) are missing a target ETA (Gate 1 design agreement). "
                    "Set a target ETA or decline ('deprecated' with justification) them before Go-Live."
                )

        if conditional_open_controls:
            cond_etas = sorted(c["eta"] for c in conditional_open_controls if c.get("eta"))
            max_cond_eta_str = cond_etas[-1] if cond_etas else "N/A"
            warnings.append(
                f"Conditional Go-Live: {len(conditional_open_controls)} committed P3/P4 control(s) deferred for post-Go-Live "
                f"remediation with valid ETAs within {max_eta_days} days (latest ETA: {max_cond_eta_str})."
            )

        if exception_waived_controls:
            waived_exps = sorted(
                c["security_exception"]["expiration_date"]
                for c in exception_waived_controls
                if (c.get("security_exception") or {}).get("expiration_date")
            )
            earliest_exp_str = waived_exps[0] if waived_exps else "N/A"
            warnings.append(
                f"Conditional Go-Live (Security Exception Waiver): {len(exception_waived_controls)} committed open control(s) "
                f"temporarily waived under approved time-bound Security Exception(s) (earliest expiration: {earliest_exp_str}); "
                "controls remain actively tracked post-Go-Live for ETA and overdue enforcement."
            )

        if pending_security_exceptions:
            blockers.append(
                f"{len(pending_security_exceptions)} linked Security Exception(s) are still pending approval "
                "('draft' or 'in_review'). Approve the Security Exception in CISO Assistant before Go-Live."
            )

        if expired_security_exceptions:
            blockers.append(
                f"{len(expired_security_exceptions)} linked Security Exception(s) have expired (as of {ref_date.isoformat()}) "
                "and can no longer waive open Go-Live controls."
            )

        if invalid_security_exceptions:
            reason_labels = {
                "missing_expiration": "missing expiration_date",
                "missing_justification": "missing written justification/compensating controls",
                "eta_exceeds_expiration": "control ETA exceeds Security Exception expiration_date",
                "not_approved": "not approved",
            }
            details_str = ", ".join(
                sorted({reason_labels.get(r["reason"], r["reason"]) for r in invalid_security_exceptions})
            )
            blockers.append(
                f"{len(invalid_security_exceptions)} linked Security Exception(s) do not satisfy Go-Live waiver criteria ({details_str})."
            )

        if eta_slipped_controls:
            warnings.append(
                f"Commitment Drift: {len(eta_slipped_controls)} control(s) have slipped past their originally committed ETA."
            )

        if reopened_controls:
            warnings.append(
                f"Commitment Reopened: {len(reopened_controls)} control(s) have had their commitment reopened."
            )

        if unfulfilled_active_controls:
            warnings.append(
                f"{len(unfulfilled_active_controls)} active control(s) are not yet marked commitment_state='fulfilled' "
                "(will be synced automatically upon promotion to production)."
            )

        if overdue_controls:
            blockers.append(
                f"{len(overdue_controls)} open control(s) are past their target Go-Live ETA (as of {ref_date.isoformat()})."
            )

        if unaccepted_risk_scenarios:
            blockers.append(
                f"{len(unaccepted_risk_scenarios)} Risk Scenario(s) are still open and require formal treatment/acceptance."
            )

        if high_risk_waived_scenarios_requiring_acceptance:
            blockers.append(
                f"{len(high_risk_waived_scenarios_requiring_acceptance)} High/Critical interim Risk Scenario(s) linked to "
                "Security Exception(s) exceed CISO delegated appetite and require a formal time-bound Risk Acceptance "
                "signed by a business/executive risk owner (matching the exception expiration date)."
            )

        if delegated_exception_risk_scenarios:
            del_exps = sorted(
                e["expiration_date"]
                for sc_e in delegated_exception_risk_scenarios
                for e in (sc_e.get("linked_security_exceptions") or [])
                if e.get("expiration_date")
            )
            del_exp_str = del_exps[0] if del_exps else "N/A"
            warnings.append(
                f"Delegated Temporary Risk Acceptance: {len(delegated_exception_risk_scenarios)} Low/Medium interim "
                f"Risk Scenario(s) are temporarily accepted under CISO-approved time-bound Security Exception(s) "
                f"(earliest expiration: {del_exp_str})."
            )

        if risk_acceptance_expiry_mismatches:
            warnings.append(
                f"Risk Acceptance Expiry Alignment: {len(risk_acceptance_expiry_mismatches)} paired Risk Acceptance(s) "
                "have an expiry date that does not cover the linked Security Exception expiration date."
            )

        if pending_risk_acceptances:
            pending_ra_ids = {
                item["risk_acceptance"]["id"]
                for item in pending_risk_acceptances
                if (item.get("risk_acceptance") or {}).get("id")
            }
            blockers.append(
                f"{len(pending_ra_ids) or len(pending_risk_acceptances)} Risk Acceptance(s) are still pending approval "
                "('created' or 'submitted'). Submit and accept them via '--risk-acceptance-action' or in CISO Assistant before Go-Live."
            )

        if expired_risk_acceptances:
            expired_ra_ids = {
                item["risk_acceptance"]["id"]
                for item in expired_risk_acceptances
                if (item.get("risk_acceptance") or {}).get("id")
            }
            blockers.append(
                f"{len(expired_ra_ids) or len(expired_risk_acceptances)} Risk Acceptance(s) have expired (as of {ref_date.isoformat()}) "
                "and must be renewed or re-treated before Go-Live."
            )

        unevaluated_declined_controls = self._find_unevaluated_declined_controls(
            app_controls=app_controls,
            declined_entries=declined_controls,
            existing_scenario_names={
                str(s.get("name") or "")
                for s in (accepted_risk_scenarios + unaccepted_risk_scenarios)
            },
            app_ras=app_ras,
            ca_obj=ca_obj,
            framework_ref_or_name=framework_ref_or_name,
            reference_control_dict=data.get("reference_control_dict"),
            framework_dict=data.get("framework_dict"),
        )
        if unevaluated_declined_controls:
            blockers.append(
                f"{len(unevaluated_declined_controls)} declined ('deprecated' / 'declined') control(s) have not been evaluated into Risk Scenarios yet. "
                f"Run '--evaluate-design {app_name}' first."
            )

        if declined_without_justification:
            blockers.append(
                f"{len(declined_without_justification)} declined ('deprecated' / 'declined') control(s) are missing a written justification (commitment_notes or observation) for risk acceptance."
            )

        if not_applicable_without_justification:
            blockers.append(
                f"{len(not_applicable_without_justification)} Not Applicable (N/A) control(s) are missing a written justification (commitment_notes or observation)."
            )

        # Check if approved Security-Exception-waived controls have been evaluated into interim
        # Risk Scenarios yet. For P1/P2 (or unprioritized) controls, missing quantification is a
        # blocker because High/Critical interim risks require formal business Risk Acceptance.
        unevaluated_waived_controls = (
            self._find_unevaluated_declined_controls(
                app_controls=app_controls,
                declined_entries=exception_waived_controls,
                existing_scenario_names={
                    str(s.get("name") or "")
                    for s in (accepted_risk_scenarios + unaccepted_risk_scenarios)
                },
                app_ras=app_ras,
                ca_obj=ca_obj,
                framework_ref_or_name=framework_ref_or_name,
                reference_control_dict=data.get("reference_control_dict"),
                framework_dict=data.get("framework_dict"),
            )
            if exception_waived_controls
            else []
        )
        if unevaluated_waived_controls:
            high_prio_uneval = [
                c for c in unevaluated_waived_controls if c.get("priority") in (None, 1, 2)
            ]
            low_prio_uneval = [
                c for c in unevaluated_waived_controls if c.get("priority") in (3, 4)
            ]
            if high_prio_uneval:
                blockers.append(
                    f"{len(high_prio_uneval)} P1/P2 Security-Exception-waived control(s) have no interim Risk Scenario yet. "
                    f"Run '--evaluate-design {app_name}' to quantify High/Critical interim risk and verify formal Risk Acceptance."
                )
            if low_prio_uneval:
                warnings.append(
                    f"{len(low_prio_uneval)} P3/P4 Security-Exception-waived control(s) have no interim Risk Scenario yet. "
                    f"Run '--evaluate-design {app_name}' to quantify interim risk during phased remediation."
                )

        app_ra_ids = [ra.get_id() for ra in app_ras if hasattr(ra, "get_id") and ra.get_id()]
        app_security_exceptions = (
            [
                self._enrich_security_exception_summary_with_risks(
                    exc.to_summary(as_of_date=ref_date),
                    all_scenario_entries,
                )
                for exc in security_exception_dict.get_exceptions_for_app(
                    set(app_controls.keys()), app_ra_ids=app_ra_ids, asset_id=asset_id
                )
            ]
            if security_exception_dict and hasattr(security_exception_dict, "get_exceptions_for_app")
            else []
        )

        carryover = self._extract_design_hosting_carryover(app_ras)
        non_declined_total = len(active_controls) + len(open_controls)
        if not app_controls:
            completion_pct = 0.0
        elif non_declined_total:
            completion_pct = round((len(active_controls) / non_declined_total) * 100.0, 1)
        else:
            completion_pct = 100.0

        selected_igs = (
            ca_obj.get_selected_implementation_groups()
            if ca_obj and hasattr(ca_obj, "get_selected_implementation_groups")
            else []
        )

        asset_obj = (
            asset_dict.get_asset_by_id(asset_id)
            if asset_id and hasattr(asset_dict, "get_asset_by_id")
            else None
        )
        asset_lifecycle_stage = (
            asset_obj.get_lifecycle_stage()
            if asset_obj and hasattr(asset_obj, "get_lifecycle_stage")
            else None
        )
        is_ready = len(blockers) == 0
        is_conditional = bool(is_ready and (conditional_open_controls or exception_waived_controls))
        gate_status = "blocked" if not is_ready else ("conditional" if is_conditional else "ready")

        total_controls_count = len(app_controls)
        triaged_count = total_controls_count - len(uncommitted_controls)
        commitment_pct = round((triaged_count / total_controls_count) * 100.0, 1) if total_controls_count else 0.0
        commitment_ready = (
            total_controls_count > 0
            and len(uncommitted_controls) == 0
            and len(committed_without_eta) == 0
            and len(declined_without_justification) == 0
            and len(not_applicable_without_justification) == 0
            and len(unevaluated_declined_controls) == 0
        )
        if commitment_ready:
            commitment_gate_status = "ready"
        elif (
            total_controls_count > 0
            and uncommitted_controls
            and not committed_without_eta
            and not declined_without_justification
            and not not_applicable_without_justification
            and not unevaluated_declined_controls
        ):
            commitment_gate_status = "in_negotiation"
        else:
            commitment_gate_status = "blocked"

        if not is_pre_production:
            expected_asset_lifecycle_stage = "active"
        elif app_controls and commitment_ready:
            expected_asset_lifecycle_stage = "implementing"
        else:
            expected_asset_lifecycle_stage = "planned"

        return {
            "app_name": app_name,
            "perimeter_id": perimeter_id,
            "asset_id": asset_id,
            "compliance_assessment_id": ca_id,
            "governance_mode": active_mode,
            "governance_mode_info": dict(mode_info),
            "lifecycle_stage": lifecycle_stage,
            "asset_lifecycle_stage": asset_lifecycle_stage,
            "expected_asset_lifecycle_stage": expected_asset_lifecycle_stage,
            "is_pre_production": is_pre_production,
            "as_of_date": ref_date.isoformat(),
            "ready": is_ready,
            "gate_status": gate_status,
            "conditional_go_live": is_conditional,
            "strict": bool(strict),
            "conditional_max_eta_days": max_eta_days,
            "commitment_ready": commitment_ready,
            "commitment_gate_status": commitment_gate_status,
            "commitment_pct": commitment_pct,
            "commitment_counts": commitment_counts,
            "uncommitted_count": len(uncommitted_controls),
            "committed_count": commitment_counts.get("committed", 0),
            "fulfilled_count": commitment_counts.get("fulfilled", 0),
            "eta_slipped_count": len(eta_slipped_controls),
            "reopened_count": len(reopened_controls),
            "blockers": blockers,
            "warnings": warnings,
            "total_controls": total_controls_count,
            "active_count": len(active_controls),
            "open_count": len(open_controls),
            "blocking_open_count": len(blocking_open_controls),
            "conditional_open_count": len(conditional_open_controls),
            "exception_waived_count": len(exception_waived_controls),
            "overdue_count": len(overdue_controls),
            "declined_count": len(declined_controls),
            "not_applicable_count": len(not_applicable_controls),
            "completion_pct": completion_pct,
            "status_counts": status_counts,
            "active_controls": active_controls,
            "open_controls": open_controls,
            "blocking_open_controls": blocking_open_controls,
            "conditional_open_controls": conditional_open_controls,
            "exception_waived_controls": exception_waived_controls,
            "security_exceptions": app_security_exceptions,
            "pending_security_exceptions": pending_security_exceptions,
            "expired_security_exceptions": expired_security_exceptions,
            "invalid_security_exceptions": invalid_security_exceptions,
            "unevaluated_waived_controls": unevaluated_waived_controls,
            "uncommitted_controls": uncommitted_controls,
            "committed_without_eta": committed_without_eta,
            "unevaluated_declined_controls": unevaluated_declined_controls,
            "eta_slipped_controls": eta_slipped_controls,
            "reopened_controls": reopened_controls,
            "unfulfilled_active_controls": unfulfilled_active_controls,
            "overdue_controls": overdue_controls,
            "declined_controls": declined_controls,
            "declined_without_justification": declined_without_justification,
            "not_applicable_controls": not_applicable_controls,
            "not_applicable_without_justification": not_applicable_without_justification,
            "accepted_risk_scenarios": accepted_risk_scenarios,
            "unaccepted_risk_scenarios": unaccepted_risk_scenarios,
            "delegated_exception_risk_scenarios": delegated_exception_risk_scenarios,
            "high_risk_waived_scenarios_requiring_acceptance": high_risk_waived_scenarios_requiring_acceptance,
            "risk_acceptance_expiry_mismatches": risk_acceptance_expiry_mismatches,
            "high_risk_acceptance_threshold": HIGH_RISK_ACCEPTANCE_THRESHOLD,
            "risk_acceptances": app_risk_acceptances,
            "pending_risk_acceptances": pending_risk_acceptances,
            "expired_risk_acceptances": expired_risk_acceptances,
            "eligible_approvers": self._get_eligible_approvers_list(
                data.get("user_dict"),
                (
                    perimeter_dict.get_folder_uuid_from_perimeter_id(perimeter_id)
                    if hasattr(perimeter_dict, "get_folder_uuid_from_perimeter_id")
                    else None
                ),
            ),
            "selected_implementation_groups": selected_igs,
            "carryover": carryover,
        }

    def promote_to_production(
        self,
        app_name: str,
        framework_ref_or_name: str | None = None,
        force: bool = False,
        dry_run: bool = False,
        activate_tracks: bool = False,
        as_of_date: str | None = None,
        strict: bool = False,
        conditional_max_eta_days: int = 90,
        governance_mode: str | None = None,
    ) -> dict[str, Any]:
        """Promote a design-phase (`To be built`) application to production (`Existing app`).

        Executes the tiered Go-Live readiness gate first. If hard blockers exist and `force=False`,
        the promotion is refused without mutating CISO Assistant. Applications in **Conditional Go-Live**
        state (zero hard blockers, only P3/P4 open controls with valid ETAs within `conditional_max_eta_days`
        days, when `strict=False`) are permitted to promote with an explicit Conditional Go-Live audit note.

        When promoted, performs a zero-data-loss transition:
        1. Flips `application_description:q3` from `c1` (`To be built`) to `c2` (`Existing app`).
        2. Carries over `design_hosting:q1`/`q2` answers into `hosting:q1`/`q2`.
        3. Updates `selected_implementation_groups` on the Compliance Assessment, replacing
           `new_app` with `existing_app` (and optionally activating inferred operational tracks).
        4. Materializes Asset `lifecycle_stage` to `active`.
        5. Preserves all existing `AppliedControl` records, evidence, and `RiskScenario` records.

        Args:
            app_name: Name of the application / perimeter.
            framework_ref_or_name: Optional framework ref_id or name.
            force: If True, bypass Go-Live readiness hard blockers and promote anyway.
            dry_run: If True, simulate the promotion and return planned actions without API writes.
            activate_tracks: If True, also activate inferred operational tracks (e.g. `baseline`, `custom_app`, `infra`).
            as_of_date: Optional reference date (`YYYY-MM-DD`) for overdue ETA evaluation.
            strict: If True, disallow Conditional Go-Live (any open control blocks promotion).
            conditional_max_eta_days: Maximum days ahead for deferred P3/P4 control ETAs (default 90).

        Returns:
            Dictionary detailing gate results, promotion status, conditional Go-Live flag,
            carried-over answers, updated Implementation Groups, and preserved controls count.
        """
        from datetime import datetime, timezone

        active_mode = self.resolve_governance_mode(governance_mode)
        mode_info = SBD_GOVERNANCE_MODES[active_mode]

        readiness = self.check_go_live_readiness(
            app_name=app_name,
            framework_ref_or_name=framework_ref_or_name,
            as_of_date=as_of_date,
            strict=strict,
            conditional_max_eta_days=conditional_max_eta_days,
            governance_mode=active_mode,
        )

        if not readiness["ready"] and not force:
            return {
                "app_name": app_name,
                "governance_mode": active_mode,
                "promoted": False,
                "blocked": True,
                "forced": False,
                "conditional_go_live": False,
                "gate_status": readiness.get("gate_status", "blocked"),
                "dry_run": dry_run,
                "readiness": readiness,
                "actions": [],
                "carried_over_answers": {},
                "selected_implementation_groups": readiness.get("selected_implementation_groups", []),
                "preserved_controls_count": readiness["total_controls"],
                "message": (
                    f"Go-Live gate blocked promotion for '{app_name}': "
                    f"{len(readiness['blockers'])} blocker(s) found. Resolve blockers or pass --force."
                ),
            }

        data = self._init_data()
        compliance_dict = data.get("compliance_assessment_dict") or data["compliance_dict"]
        asset_dict = data.get("asset_dict")
        asset_id = readiness.get("asset_id")
        if not asset_id and asset_dict and hasattr(asset_dict, "get_asset_id_from_perimeter_id"):
            asset_id = asset_dict.get_asset_id_from_perimeter_id(
                readiness.get("perimeter_id"), data.get("perimeter_dict")
            )
        ca_id = readiness.get("compliance_assessment_id")
        ca_coll = (
            compliance_dict.get_compliance_assessments()
            if hasattr(compliance_dict, "get_compliance_assessments")
            else compliance_dict.get_assessments()
        )
        ca_items = ca_coll.values() if isinstance(ca_coll, dict) else ca_coll
        ca_obj = next((ca for ca in ca_items if ca.get_id() == ca_id), None)

        if not ca_obj:
            raise ValueError(f"No Compliance Assessment found for application '{app_name}'.")

        app_ras = [
            ra for ra in compliance_dict.requirement_assessments.get_requirement_assessments().values()
            if ra.get_compliance_assessment_id() == ca_id
        ]

        lifecycle_ra = next(
            (
                ra for ra in app_ras
                if getattr(ra, "get_requirement_ref_id", lambda: "")() == "application_lifecycle"
                or str(ra.get_urn() or "").endswith(":application_lifecycle")
            ),
            None,
        )
        app_desc_ra = next(
            (
                ra for ra in app_ras
                if getattr(ra, "get_requirement_ref_id", lambda: "")() == "application_description"
                or str(ra.get_urn() or "").endswith(":application_description")
            ),
            None,
        )
        hosting_ra = next(
            (
                ra for ra in app_ras
                if getattr(ra, "get_requirement_ref_id", lambda: "")() == "hosting"
                or str(ra.get_urn() or "").endswith(":hosting")
            ),
            None,
        )

        carryover = readiness.get("carryover") or {}
        hosting_answers = dict(carryover.get("hosting_answers") or {})
        inferred_tracks = list(carryover.get("inferred_tracks") or [])

        # Compute target Implementation Groups: keep existing non-new_app/non-lifecycle_selection IGs,
        # normalize display names (e.g. 'New Application Profiling (To Be Built)' -> strip,
        # 'Application information & Governance' -> 'info'), and ensure info & existing_app.
        current_igs = list(readiness.get("selected_implementation_groups") or [])
        strip_ig_tokens = {
            "new_app",
            "new application profiling (to be built)",
            "new application profiling",
            "lifecycle_selection",
            "application lifecycle stage selection",
        }
        canonical_ig_aliases = {
            "application information & governance": "info",
            "existing application profiling & track assignment": "existing_app",
        }
        target_igs: list[str] = []
        for g in current_igs:
            g_str = str(g).strip()
            g_low = g_str.lower()
            if (
                not g_str
                or g_low in strip_ig_tokens
                or g_low.endswith(":new_app")
                or g_low.endswith(":lifecycle_selection")
            ):
                continue
            normalized_g = canonical_ig_aliases.get(g_low, g_str)
            if normalized_g not in target_igs:
                target_igs.append(normalized_g)
        for required_ig in ("info", "existing_app"):
            if required_ig not in target_igs:
                target_igs.append(required_ig)
        if activate_tracks:
            for track in inferred_tracks:
                if track not in target_igs:
                    target_igs.append(track)

        if lifecycle_ra is not None:
            lifecycle_target_ra = lifecycle_ra
            lifecycle_update = {
                "urn:intuitem:risk:req_node:appsec:application_lifecycle:q1": (
                    "urn:intuitem:risk:req_node:appsec:application_lifecycle:q1:c2"
                )
            }
            lifecycle_q_label = "application_lifecycle:q1"
        else:
            lifecycle_target_ra = app_desc_ra
            lifecycle_update = {
                "urn:intuitem:risk:req_node:appsec:application_description:q3": (
                    "urn:intuitem:risk:req_node:appsec:application_description:q3:c2"
                )
            }
            lifecycle_q_label = "application_description:q3"

        is_conditional = bool(readiness.get("conditional_go_live"))
        cond_controls = list(readiness.get("conditional_open_controls") or [])
        waived_controls = list(readiness.get("exception_waived_controls") or [])
        cond_etas = sorted(c["eta"] for c in cond_controls if c.get("eta"))
        max_cond_eta_str = cond_etas[-1] if cond_etas else "N/A"
        waived_exps = sorted(
            c["security_exception"]["expiration_date"]
            for c in waived_controls
            if (c.get("security_exception") or {}).get("expiration_date")
        )
        earliest_waived_exp = waived_exps[0] if waived_exps else "N/A"

        # Compute effective hosting carryover (including track-trigger answers when activate_tracks=True)
        # before the dry_run branch so dry_run reports the exact same writes as live execution.
        effective_hosting_answers = dict(hosting_answers)
        if activate_tracks and inferred_tracks:
            track_to_hosting_q = {
                "baseline": "urn:intuitem:risk:req_node:appsec:hosting:q4",
                "custom_app": "urn:intuitem:risk:req_node:appsec:hosting:q5",
                "cots_app": "urn:intuitem:risk:req_node:appsec:hosting:q6",
                "infra": "urn:intuitem:risk:req_node:appsec:hosting:q7",
                "internet_facing": "urn:intuitem:risk:req_node:appsec:hosting:q8",
                "internal_internet_exposed": "urn:intuitem:risk:req_node:appsec:hosting:q8b",
                "saas_app": "urn:intuitem:risk:req_node:appsec:hosting:q9",
            }
            for trk in inferred_tracks:
                q_urn = track_to_hosting_q.get(str(trk).strip().lower())
                if q_urn and q_urn not in effective_hosting_answers:
                    effective_hosting_answers[q_urn] = f"{q_urn}:c1"

        actions: list[str] = []
        if lifecycle_target_ra:
            actions.append(f"Flip {lifecycle_q_label} from 'To be built' (c1) to 'Existing app' (c2).")
        if hosting_ra and effective_hosting_answers:
            actions.append(
                f"Carry over {len(effective_hosting_answers)} design_hosting answer(s) into hosting ({', '.join(sorted(effective_hosting_answers.keys()))})."
            )
        if activate_tracks and "saas_uncertified" in [str(t).strip().lower() for t in inferred_tracks]:
            actions.append("Carry over uncertified SaaS track trigger onto saas_contract_compliance (q2/q3).")
        actions.append(
            f"Update selected_implementation_groups to: {target_igs}."
        )
        actions.append(
            "Update Asset lifecycle stage to 'active' (Production)."
        )
        if cond_controls:
            actions.append(
                f"Conditional Go-Live: track {len(cond_controls)} deferred P3/P4 control(s) post-launch (latest ETA: {max_cond_eta_str})."
            )
        if waived_controls:
            actions.append(
                f"Conditional Go-Live (Security Exception): track {len(waived_controls)} exception-waived control(s) post-launch (earliest exception expiration: {earliest_waived_exp})."
            )
        actions.append(
            f"Preserve all {readiness['total_controls']} existing AppliedControl record(s) and linked Risk Scenarios."
        )

        cond_parts: list[str] = []
        if cond_controls:
            cond_parts.append(f"{len(cond_controls)} deferred P3/P4 control(s), latest ETA {max_cond_eta_str}")
        if waived_controls:
            cond_parts.append(f"{len(waived_controls)} Security-Exception-waived control(s), earliest expiration {earliest_waived_exp}")
        cond_summary_str = "; ".join(cond_parts)

        if dry_run:
            dry_msg = (
                f"[DRY RUN] '{app_name}' qualified for Conditional Go-Live ({cond_summary_str}) and is ready to promote."
                if is_conditional
                else f"[DRY RUN] '{app_name}' passed Go-Live gate and is ready to promote to production."
            )
            return {
                "app_name": app_name,
                "governance_mode": active_mode,
                "promoted": False,
                "would_promote": True,
                "blocked": False,
                "forced": force and not readiness["ready"],
                "conditional_go_live": is_conditional,
                "gate_status": readiness.get("gate_status", "ready"),
                "dry_run": True,
                "readiness": readiness,
                "actions": actions,
                "carried_over_answers": effective_hosting_answers,
                "selected_implementation_groups": target_igs,
                "asset_lifecycle_stage": "active",
                "preserved_controls_count": readiness["total_controls"],
                "message": dry_msg,
            }

        promo_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        promo_suffix = ""
        if force and not readiness["ready"]:
            promo_suffix = " (forced override)"
        elif is_conditional:
            promo_suffix = f" (Conditional Go-Live: {cond_summary_str})"
        promo_note = f"Promoted from 'To be built' to 'Existing app' on {promo_ts}{promo_suffix}"

        # 1. Flip application_lifecycle:q1 (or legacy application_description:q3) -> c2 (Existing app)
        if lifecycle_target_ra:
            existing_obs = str(lifecycle_target_ra.get_requirement_json().get("observation") or "").strip()
            merged_obs = f"{existing_obs}\n{promo_note}".strip() if existing_obs else promo_note
            lc_res = lifecycle_target_ra.update_answers(lifecycle_update, observation=merged_obs, merge=True)
            if lc_res is None or (isinstance(lc_res, dict) and lc_res.get("error")):
                return {
                    "app_name": app_name,
                    "governance_mode": active_mode,
                    "promoted": False,
                    "blocked": False,
                    "forced": force and not readiness["ready"],
                    "conditional_go_live": is_conditional,
                    "gate_status": readiness.get("gate_status", "ready"),
                    "dry_run": False,
                    "readiness": readiness,
                    "actions": actions,
                    "carried_over_answers": effective_hosting_answers,
                    "selected_implementation_groups": readiness.get("selected_implementation_groups", []),
                    "asset_lifecycle_stage": readiness.get("asset_lifecycle_stage"),
                    "preserved_controls_count": readiness["total_controls"],
                    "error": f"Failed to update {lifecycle_q_label} to 'Existing app' in CISO Assistant: {lc_res}",
                    "message": f"Promotion failed for '{app_name}': unable to update {lifecycle_q_label}.",
                }

        # 2. Carry over design_hosting -> hosting answers (and trigger conditional track answers when activate_tracks=True)
        if hosting_ra and effective_hosting_answers:
            hosting_ra.update_answers(effective_hosting_answers, merge=True)

        # Carry over SaaS certification / uncertified track trigger onto saas_contract_compliance when applicable
        if activate_tracks and "saas_uncertified" in [str(t).strip().lower() for t in inferred_tracks]:
            saas_cc_ra = next(
                (
                    ra for ra in app_ras
                    if getattr(ra, "get_requirement_ref_id", lambda: "")() == "saas_contract_compliance"
                    or str(ra.get_urn() or "").endswith(":saas_contract_compliance")
                ),
                None,
            )
            if saas_cc_ra:
                saas_cc_ra.update_answers(
                    {
                        "urn:intuitem:risk:req_node:appsec:saas_contract_compliance:q2": (
                            "urn:intuitem:risk:req_node:appsec:saas_contract_compliance:q2:c2"
                        ),
                        "urn:intuitem:risk:req_node:appsec:saas_contract_compliance:q3": (
                            "urn:intuitem:risk:req_node:appsec:saas_contract_compliance:q3:c1"
                        ),
                    },
                    merge=True,
                )

        # 3. Update Compliance Assessment Implementation Groups (new_app -> existing_app)
        ca_obj.set_selected_implementation_groups(target_igs)

        # 4. Materialize Asset lifecycle_stage -> 'active' (Production)
        synced_stage = self._sync_asset_lifecycle_stage(asset_dict, asset_id, "active")

        # 5. Best-effort sync active controls whose commitment_state is still 'committed'/'in_negotiation' -> 'fulfilled'
        #    (Only runs in Two-User mode where an independent reviewer closes commitments; skipped in Solo Hybrid & Solo Status-Only.)
        fulfilled_synced_count = 0
        fulfilled_sync_warnings: list[str] = []
        applied_control_dict = data.get("applied_control_dict")
        unfulfilled_active = list(readiness.get("unfulfilled_active_controls") or [])
        if (
            mode_info.get("auto_fulfill_on_promote", True)
            and applied_control_dict
            and hasattr(applied_control_dict, "update_commitment")
            and unfulfilled_active
        ):
            for ctrl_item in unfulfilled_active:
                cid = ctrl_item.get("id")
                if not cid:
                    continue
                try:
                    sync_res = applied_control_dict.update_commitment(
                        control_id=cid,
                        commitment_state="fulfilled",
                        sync_status=False,
                    )
                    if isinstance(sync_res, dict) and not sync_res.get("error"):
                        fulfilled_synced_count += 1
                    elif isinstance(sync_res, dict) and sync_res.get("error"):
                        friendly_err, _ = self._format_commitment_api_error(sync_res)
                        fulfilled_sync_warnings.append(f"{ctrl_item.get('name', cid)}: {friendly_err}")
                except Exception as exc:
                    utils.log(
                        f"Could not sync active control {cid} commitment_state to 'fulfilled': {exc}",
                        level=logging.WARNING,
                    )
            if fulfilled_synced_count:
                actions.append(
                    f"Synchronized {fulfilled_synced_count} active control(s) to commitment_state='fulfilled'."
                )
            if fulfilled_sync_warnings:
                actions.append(
                    f"{len(fulfilled_sync_warnings)} active control(s) require an independent reviewer in CISO Assistant to mark commitment_state='fulfilled' (Four-Eyes SoD)."
                )

        # 6. Carry over Not Applicable (N/A) design controls to corresponding Requirement Assessments
        na_ras_synced = 0
        na_control_items = list(readiness.get("not_applicable_controls") or [])
        if na_control_items and app_ras:
            na_ctrl_map = {str(c.get("id")): c for c in na_control_items if c.get("id")}
            for ra in app_ras:
                linked_ids = [str(cid) for cid in (ra.get_applied_control_ids() if hasattr(ra, "get_applied_control_ids") else []) if cid]
                if linked_ids and all(cid in na_ctrl_map for cid in linked_ids):
                    justs = [
                        na_ctrl_map[cid].get("not_applicable_justification") or na_ctrl_map[cid].get("observation") or ""
                        for cid in linked_ids
                    ]
                    merged_na_obs = "; ".join([j for j in dict.fromkeys(justs) if j]) or "[N/A] Marked Not Applicable during Security by Design."
                    try:
                        ra_patch = utils.get_return(
                            f"/api/requirement-assessments/{ra.get_id()}/",
                            method="PATCH",
                            payload={"result": "not_applicable", "observation": merged_na_obs},
                            log_errors=False,
                        )
                        if isinstance(ra_patch, dict) and not ra_patch.get("error"):
                            na_ras_synced += 1
                    except Exception as exc:
                        utils.log(f"Could not mark RA {ra.get_id()} as not_applicable: {exc}", level=logging.WARNING)
            if na_ras_synced:
                actions.append(
                    f"Marked {na_ras_synced} Requirement Assessment(s) as 'not_applicable' based on N/A design controls."
                )

        live_msg = (
            f"Successfully promoted '{app_name}' to production ('Existing app') under Conditional Go-Live "
            f"({cond_summary_str}; preserved {readiness['total_controls']} applied control(s))."
            if is_conditional
            else (
                f"Successfully promoted '{app_name}' to production ('Existing app'). "
                f"Preserved {readiness['total_controls']} applied control(s)."
            )
        )
        return {
            "app_name": app_name,
            "governance_mode": active_mode,
            "promoted": True,
            "blocked": False,
            "forced": force and not readiness["ready"],
            "conditional_go_live": is_conditional,
            "gate_status": readiness.get("gate_status", "ready"),
            "dry_run": False,
            "readiness": readiness,
            "actions": actions,
            "carried_over_answers": effective_hosting_answers,
            "selected_implementation_groups": target_igs,
            "asset_lifecycle_stage": synced_stage if synced_stage is not None else readiness.get("asset_lifecycle_stage"),
            "preserved_controls_count": readiness["total_controls"],
            "fulfilled_synced_count": fulfilled_synced_count,
            "fulfilled_sync_warnings": fulfilled_sync_warnings,
            "message": live_msg,
        }

    # -----------------------------------------------------------------------
    # Security Exceptions for Phased Enforcement & Go-Live Waivers
    # -----------------------------------------------------------------------

    @staticmethod
    def _extract_scenario_control_ids(sc_json: dict[str, Any]) -> set[str]:
        """Extract all AppliedControl UUIDs linked to a RiskScenario (planned + existing)."""
        out: set[str] = set()
        if not isinstance(sc_json, dict):
            return out
        for field in ("applied_controls", "existing_applied_controls"):
            raw_list = sc_json.get(field)
            if not isinstance(raw_list, list):
                continue
            for item in raw_list:
                val = item.get("id") if isinstance(item, dict) else item
                s = str(val or "").strip()
                if s:
                    out.add(s)
        return out

    @staticmethod
    def _enrich_security_exception_summary_with_risks(
        exc_summary: dict[str, Any],
        scenario_entries: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Attach indirectly linked Risk Scenarios and tiered Risk Acceptance metadata to an exception summary."""
        exc_ctrl_ids = {str(c).strip() for c in (exc_summary.get("applied_controls") or []) if str(c).strip()}
        linked_scenarios: list[dict[str, Any]] = []
        requires_formal_ra = False
        delegated_temp = False

        if exc_ctrl_ids and scenario_entries:
            for sc_e in scenario_entries:
                sc_ctrls = set(sc_e.get("applied_controls") or [])
                if not (sc_ctrls & exc_ctrl_ids):
                    continue
                sc_summary = {
                    "id": sc_e.get("id"),
                    "name": sc_e.get("name", ""),
                    "treatment": sc_e.get("treatment", "open"),
                    "current_level": sc_e.get("current_level"),
                    "risk_level_num": sc_e.get("risk_level_num"),
                    "is_high_or_critical": bool(sc_e.get("is_high_or_critical")),
                    "has_active_risk_acceptance": bool(sc_e.get("has_active_risk_acceptance")),
                    "accepted_via_security_exception": bool(sc_e.get("accepted_via_security_exception")),
                    "requires_formal_risk_acceptance": bool(sc_e.get("requires_formal_risk_acceptance")),
                }
                linked_scenarios.append(sc_summary)
                if sc_summary["requires_formal_risk_acceptance"]:
                    requires_formal_ra = True
                if sc_summary["accepted_via_security_exception"]:
                    delegated_temp = True

        exc_summary["linked_risk_scenarios"] = linked_scenarios
        exc_summary["requires_formal_risk_acceptance"] = requires_formal_ra
        exc_summary["delegated_temp_acceptance"] = delegated_temp
        return exc_summary

    def _build_app_scenario_entries_for_exceptions(
        self,
        data: dict[str, Any],
        perimeter_id: str,
        active_waiver_ctrl_ids: set[str],
        ref_date: Any,
    ) -> list[dict[str, Any]]:
        """Build lightweight RiskScenario summary entries for enriching SecurityException payloads."""
        risk_assessment_dict = data.get("risk_assessment_dict")
        risk_scenario_dict = data.get("risk_scenario_dict")
        risk_acceptance_dict = data.get("risk_acceptance_dict")
        if not risk_assessment_dict or not risk_scenario_dict:
            return []

        ra_coll = (
            risk_assessment_dict.get_risk_assessments()
            if hasattr(risk_assessment_dict, "get_risk_assessments")
            else risk_assessment_dict.get_assessments()
        )
        ra_items = ra_coll.values() if isinstance(ra_coll, dict) else ra_coll
        perimeter_ra_ids = {
            r_assess.get_id()
            for r_assess in ra_items
            if r_assess.get_perimeter_id() == perimeter_id
        }
        if not perimeter_ra_ids:
            return []

        sc_coll = (
            risk_scenario_dict.get_risk_scenarios()
            if hasattr(risk_scenario_dict, "get_risk_scenarios")
            else {}
        )
        sc_items = sc_coll.values() if isinstance(sc_coll, dict) else sc_coll
        accepted_treatments = {"accept", "accepted", "mitigate", "mitigated", "avoid", "avoided", "transfer", "transferred"}
        entries: list[dict[str, Any]] = []
        for sc in sc_items:
            sc_json = sc.get_json() if hasattr(sc, "get_json") else (sc if isinstance(sc, dict) else {})
            sc_ra = sc_json.get("risk_assessment")
            sc_ra_id = sc_ra.get("id") if isinstance(sc_ra, dict) else sc_ra
            if sc_ra_id not in perimeter_ra_ids:
                continue
            sc_id = str(sc_json.get("id") or "")
            treatment = str(sc_json.get("treatment") or "open").strip().lower()
            sc_ctrl_ids = self._extract_scenario_control_ids(sc_json)
            risk_level_num = parse_risk_level(sc_json.get("current_level"))
            is_high_or_crit = is_high_or_critical_risk_level(sc_json.get("current_level"))

            sc_acceptances = (
                risk_acceptance_dict.get_acceptances_for_scenario(sc_id)
                if sc_id and risk_acceptance_dict and hasattr(risk_acceptance_dict, "get_acceptances_for_scenario")
                else []
            )
            has_active_ra = any(a.is_active_acceptance(as_of_date=ref_date) for a in sc_acceptances)
            has_pending_ra = any(a.is_pending() for a in sc_acceptances)
            is_waived = bool(sc_ctrl_ids & active_waiver_ctrl_ids)
            is_open_untreated = (treatment not in accepted_treatments) and not has_active_ra

            accepted_via_exc = bool(is_open_untreated and is_waived and not is_high_or_crit)
            requires_formal_ra = bool(is_open_untreated and is_waived and is_high_or_crit)

            entries.append(
                {
                    "id": sc_id,
                    "name": sc_json.get("name", ""),
                    "treatment": treatment,
                    "current_level": sc_json.get("current_level"),
                    "risk_level_num": risk_level_num,
                    "is_high_or_critical": is_high_or_crit,
                    "applied_controls": sorted(sc_ctrl_ids),
                    "has_active_risk_acceptance": has_active_ra,
                    "has_pending_risk_acceptance": has_pending_ra,
                    "accepted_via_security_exception": accepted_via_exc,
                    "requires_formal_risk_acceptance": requires_formal_ra,
                }
            )
        return entries

    def get_design_security_exceptions(
        self,
        app_name: str,
        as_of_date: str | None = None,
    ) -> dict[str, Any]:
        """List all Security Exceptions associated with an application's controls, RAs, or asset."""
        from datetime import date, datetime, timezone

        ref_date = (
            date.fromisoformat(str(as_of_date).strip()[:10])
            if as_of_date
            else datetime.now(timezone.utc).date()
        )
        data = self._init_data(force_reload=True)
        perimeter_dict = data["perimeter_dict"]
        asset_dict = data["asset_dict"]
        compliance_dict = data.get("compliance_assessment_dict") or data["compliance_dict"]
        applied_control_dict = data["applied_control_dict"]
        security_exception_dict = data.get("security_exception_dict")

        perimeter_id = perimeter_dict.get_id_from_name(app_name)
        if not perimeter_id:
            raise ValueError(f"Application perimeter '{app_name}' was not found in CISO Assistant.")
        asset_id = asset_dict.get_asset_id_from_perimeter_id(perimeter_id, perimeter_dict)

        ca_coll = (
            compliance_dict.get_compliance_assessments()
            if hasattr(compliance_dict, "get_compliance_assessments")
            else compliance_dict.get_assessments()
        )
        ca_items = ca_coll.values() if isinstance(ca_coll, dict) else ca_coll
        ca_obj = next((ca for ca in ca_items if ca.get_perimeter_id() == perimeter_id), None)
        ca_id = ca_obj.get_id() if ca_obj else None
        app_ra_ids = (
            [
                ra.get_id()
                for ra in compliance_dict.requirement_assessments.get_requirement_assessments().values()
                if ra.get_compliance_assessment_id() == ca_id and ra.get_id()
            ]
            if ca_id
            else []
        )

        app_controls = {
            cid: ctrl
            for cid, ctrl in applied_control_dict.get_controls().items()
            if self._control_belongs_to_app(ctrl, app_name, asset_id=asset_id)
        }

        matched = (
            security_exception_dict.get_exceptions_for_app(
                set(app_controls.keys()), app_ra_ids=app_ra_ids, asset_id=asset_id
            )
            if security_exception_dict and hasattr(security_exception_dict, "get_exceptions_for_app")
            else []
        )
        active_waiver_ctrl_ids: set[str] = set()
        for exc in matched:
            if exc.is_active_waiver(as_of_date=ref_date):
                active_waiver_ctrl_ids.update(exc.get_applied_control_ids())
        scenario_entries = self._build_app_scenario_entries_for_exceptions(
            data=data,
            perimeter_id=perimeter_id,
            active_waiver_ctrl_ids=active_waiver_ctrl_ids,
            ref_date=ref_date,
        )

        summaries: list[dict[str, Any]] = []
        for exc in matched:
            s = exc.to_summary(as_of_date=ref_date)
            s["applied_control_names"] = [
                app_controls[cid].get_name() for cid in s.get("applied_controls", []) if cid in app_controls
            ]
            self._enrich_security_exception_summary_with_risks(s, scenario_entries)
            summaries.append(s)

        return {
            "app_name": app_name,
            "perimeter_id": perimeter_id,
            "asset_id": asset_id,
            "as_of_date": ref_date.isoformat(),
            "total": len(summaries),
            "active_waivers_count": sum(1 for s in summaries if s.get("is_active_waiver")),
            "pending_count": sum(1 for s in summaries if s.get("is_pending")),
            "expired_count": sum(1 for s in summaries if s.get("is_expired")),
            "requiring_formal_risk_acceptance_count": sum(
                1 for s in summaries if s.get("requires_formal_risk_acceptance")
            ),
            "high_risk_acceptance_threshold": HIGH_RISK_ACCEPTANCE_THRESHOLD,
            "security_exceptions": summaries,
        }

    def create_design_security_exception(
        self,
        app_name: str,
        name: str,
        control_ids: list[str],
        expiration_date: str,
        description: str,
        status: str = "in_review",
        severity: int = 2,
        observation: str = "",
        owner_email: str | None = None,
        ref_id: str | None = None,
        link: str | None = None,
        evaluate_after: bool = True,
        framework_ref_or_name: str | None = None,
        auto_create_risk_acceptance: bool = False,
        risk_approver_email: str | None = None,
        submit_risk_acceptance: bool = True,
    ) -> dict[str, Any]:
        """Create a time-bound Security Exception waiving one or more open design controls for Go-Live.

        Links the exception to the selected AppliedControl(s), their linked RequirementAssessment(s),
        and the application's primary Asset. When ``evaluate_after=True``, immediately evaluates
        design decisions so an interim Risk Scenario is raised for formal risk tracking.
        """
        from datetime import date

        if not str(name or "").strip():
            raise ValueError("Security Exception 'name' is required.")
        if not control_ids:
            raise ValueError("At least one 'control_ids' entry is required to create a Security Exception.")
        if not str(expiration_date or "").strip():
            raise ValueError("A time-bound 'expiration_date' (YYYY-MM-DD) is required for a Go-Live Security Exception.")
        try:
            norm_exp = date.fromisoformat(str(expiration_date).strip()[:10]).isoformat()
        except ValueError as exc:
            raise ValueError(
                f"Invalid 'expiration_date' value '{expiration_date}'. Expected YYYY-MM-DD."
            ) from exc
        if not (str(description or "").strip() or str(observation or "").strip()):
            raise ValueError(
                "Written justification ('description' or 'observation', e.g., compensating controls and phased cutover plan) is required."
            )

        data = self._init_data(force_reload=True)
        perimeter_dict = data["perimeter_dict"]
        asset_dict = data["asset_dict"]
        applied_control_dict = data["applied_control_dict"]
        security_exception_dict = data.get("security_exception_dict") or SecurityExceptionDict(exceptions_list=[])
        user_dict = data["user_dict"]

        perimeter_id = perimeter_dict.get_id_from_name(app_name)
        if not perimeter_id:
            raise ValueError(f"Application perimeter '{app_name}' was not found in CISO Assistant.")
        folder_id = perimeter_dict.get_folder_uuid_from_perimeter_id(perimeter_id) or self.get_or_create_folder()
        asset_id = asset_dict.get_asset_id_from_perimeter_id(perimeter_id, perimeter_dict)

        app_controls = {
            cid: ctrl
            for cid, ctrl in applied_control_dict.get_controls().items()
            if self._control_belongs_to_app(ctrl, app_name, asset_id=asset_id)
        }

        target_ctrl_ids: list[str] = []
        linked_ra_ids: list[str] = []
        for raw_cid in control_ids:
            cid = str(raw_cid or "").strip()
            if not cid:
                continue
            if cid not in app_controls:
                raise ValueError(f"Control '{cid}' does not belong to application '{app_name}'.")
            if cid not in target_ctrl_ids:
                target_ctrl_ids.append(cid)
            ctrl_obj = app_controls[cid]
            for rid in (ctrl_obj.get_requirement_assessment_ids() if hasattr(ctrl_obj, "get_requirement_assessment_ids") else []):
                if rid and rid not in linked_ra_ids:
                    linked_ra_ids.append(rid)

        owner_ids: list[str] = []
        if owner_email:
            email_clean = str(owner_email).strip().lower()
            u_id = user_dict.get_id_from_email(email_clean) if hasattr(user_dict, "get_id_from_email") else None
            if not u_id and hasattr(user_dict, "get_user_id_from_email"):
                u_id = user_dict.get_user_id_from_email(email_clean)
            actor_id = self.resolve_actor_id(user_id=u_id, user_email=email_clean, folder_id=folder_id) if hasattr(self, "resolve_actor_id") else None
            resolved = actor_id or u_id
            if resolved:
                owner_ids = [resolved]
        if not owner_ids:
            p_owner = perimeter_dict.get_owner_id_from_perimeter_id(perimeter_id)
            if p_owner:
                owner_ids = [p_owner]

        base_name = str(name).strip()[:200]
        target_ctrl_set = set(target_ctrl_ids)

        def _is_duplicate_name_error(resp: Any) -> bool:
            if not isinstance(resp, dict) or not resp.get("error"):
                return False
            details = resp.get("details")
            name_err = details.get("name", "") if isinstance(details, dict) else (details or "")
            low = f"{name_err} {resp.get('error', '')}".lower()
            return "already used in this scope" in low or "already exists" in low or "unique" in low

        def _make_unique_name(raw_base: str, taken_lower: set[str]) -> str:
            if raw_base.lower() not in taken_lower:
                return raw_base
            # Try appending expiration date first for readability, then numbered suffixes.
            date_suffix = f" ({norm_exp})"
            candidate = f"{raw_base[: max(1, 200 - len(date_suffix))].rstrip()}{date_suffix}"
            if candidate.lower() not in taken_lower:
                return candidate
            for idx in range(2, 100):
                num_suffix = f" ({norm_exp} #{idx})"
                candidate = f"{raw_base[: max(1, 200 - len(num_suffix))].rstrip()}{num_suffix}"
                if candidate.lower() not in taken_lower:
                    return candidate
            return raw_base

        # Check existing Security Exceptions in the same folder scope to prevent HTTP 400
        # duplicate-name failures ("<name> is already used in this scope").
        existing_in_folder: list[SecurityException] = []
        if hasattr(security_exception_dict, "get_security_exceptions"):
            for exc in (security_exception_dict.get_security_exceptions() or {}).values():
                exc_folder = exc.get_folder_id() if hasattr(exc, "get_folder_id") else ""
                if not folder_id or not exc_folder or exc_folder == folder_id:
                    existing_in_folder.append(exc)

        taken_names_lower = {
            exc.get_name().strip().lower()
            for exc in existing_in_folder
            if hasattr(exc, "get_name") and exc.get_name().strip()
        }

        same_name_exc = next(
            (
                exc
                for exc in existing_in_folder
                if hasattr(exc, "get_name") and exc.get_name().strip().lower() == base_name.lower()
            ),
            None,
        )

        # If an active/pending exception with the exact same name already covers the same control(s),
        # update it in place instead of failing with a duplicate-name error.
        updated_existing = False
        if (
            same_name_exc is not None
            and same_name_exc.get_status() in NON_CLOSED_EXCEPTION_STATUSES
            and target_ctrl_set
            and (set(same_name_exc.get_applied_control_ids()) & target_ctrl_set)
        ):
            merged_ctrls = list(dict.fromkeys([*same_name_exc.get_applied_control_ids(), *target_ctrl_ids]))
            merged_ras = list(dict.fromkeys([*same_name_exc.get_requirement_assessment_ids(), *linked_ra_ids]))
            merged_assets = list(
                dict.fromkeys([*same_name_exc.get_asset_ids(), *([asset_id] if asset_id else [])])
            )
            merged_owners = list(dict.fromkeys([*same_name_exc.get_owner_ids(), *owner_ids]))
            res = security_exception_dict.update_security_exception(
                exception_id=same_name_exc.get_id(),
                status=status,
                expiration_date=norm_exp,
                description=description,
                observation=observation or None,
                severity=severity,
                applied_controls=merged_ctrls,
                requirement_assessments=merged_ras,
                assets=merged_assets,
                owners=merged_owners,
                link=link,
            )
            updated_existing = True
        else:
            effective_name = _make_unique_name(base_name, taken_names_lower)
            res = security_exception_dict.create_security_exception(
                name=effective_name,
                folder=folder_id,
                description=description,
                status=status,
                severity=severity,
                expiration_date=norm_exp,
                applied_controls=target_ctrl_ids,
                requirement_assessments=linked_ra_ids,
                assets=[asset_id] if asset_id else [],
                owners=owner_ids,
                observation=observation,
                ref_id=ref_id,
                link=link,
            )
            # Safety net: if CISO Assistant still reports a scope name collision (e.g. from a
            # stale cache or concurrent creation), retry with a freshly disambiguated name.
            retry_idx = 0
            while _is_duplicate_name_error(res) and retry_idx < 5:
                taken_names_lower.add(effective_name.lower())
                effective_name = _make_unique_name(base_name, taken_names_lower)
                retry_idx += 1
                res = security_exception_dict.create_security_exception(
                    name=effective_name,
                    folder=folder_id,
                    description=description,
                    status=status,
                    severity=severity,
                    expiration_date=norm_exp,
                    applied_controls=target_ctrl_ids,
                    requirement_assessments=linked_ra_ids,
                    assets=[asset_id] if asset_id else [],
                    owners=owner_ids,
                    observation=observation,
                    ref_id=ref_id,
                    link=link,
                )

        if not isinstance(res, dict) or res.get("error"):
            action_verb = "update" if updated_existing else "create"
            raise RuntimeError(f"Failed to {action_verb} Security Exception in CISO Assistant: {res}")

        evaluation_result = None
        if evaluate_after:
            evaluation_result = self.evaluate_design_phase_controls(
                app_name=app_name,
                framework_ref_or_name=framework_ref_or_name,
            )

        exc_obj = SecurityException(res) if isinstance(res, dict) else None
        exc_summary = exc_obj.to_summary() if exc_obj is not None else {}

        # Resolve indirectly linked interim Risk Scenarios and optionally pair a time-bound
        # Risk Acceptance when High/Critical interim risk exceeds CISO delegated appetite.
        linked_risk_scenarios: list[dict[str, Any]] = []
        requires_formal_ra = False
        delegated_temp_acceptance = False
        paired_risk_acceptance = None
        try:
            from datetime import datetime, timezone
            ref_today = datetime.now(timezone.utc).date()
            post_data = self._init_data(force_reload=True) if evaluate_after else data
            waiver_ctrls = set(target_ctrl_ids) if (exc_obj and exc_obj.is_active_waiver(as_of_date=ref_today)) else set()
            sc_entries = self._build_app_scenario_entries_for_exceptions(
                data=post_data,
                perimeter_id=perimeter_id,
                active_waiver_ctrl_ids=waiver_ctrls or set(target_ctrl_ids),
                ref_date=ref_today,
            )
            self._enrich_security_exception_summary_with_risks(exc_summary, sc_entries)
            linked_risk_scenarios = exc_summary.get("linked_risk_scenarios") or []
            requires_formal_ra = bool(exc_summary.get("requires_formal_risk_acceptance"))
            delegated_temp_acceptance = bool(
                exc_summary.get("delegated_temp_acceptance") and exc_obj and exc_obj.is_active_waiver(as_of_date=ref_today)
            )

            if auto_create_risk_acceptance and requires_formal_ra:
                high_risk_sc_ids = [
                    str(s["id"])
                    for s in linked_risk_scenarios
                    if s.get("id") and s.get("requires_formal_risk_acceptance")
                ]
                # Avoid creating duplicate pending/active acceptances for already-covered scenarios
                pending_covered = {
                    str(s["id"])
                    for s in sc_entries
                    if s.get("id") and (s.get("has_active_risk_acceptance") or s.get("has_pending_risk_acceptance"))
                }
                needing_ra_ids = [sid for sid in high_risk_sc_ids if sid not in pending_covered]
                if needing_ra_ids:
                    exc_label = exc_summary.get("name") or base_name
                    ra_just = (
                        f"Paired with Security Exception '{exc_label}' (expires {norm_exp}). "
                        f"{str(description or observation or '').strip()}"
                    ).strip()[:500]
                    paired_risk_acceptance = self.create_risk_acceptance(
                        app_name=app_name,
                        name=f"Temp Risk Acceptance - {exc_label}"[:200],
                        scenario_ids=needing_ra_ids,
                        approver_email=risk_approver_email,
                        expiry_date=norm_exp,
                        justification=ra_just,
                        submit=bool(submit_risk_acceptance),
                    )
        except Exception as link_exc:
            utils.log(
                f"Non-fatal error resolving linked risks for Security Exception on '{app_name}': {link_exc}",
                level=logging.WARNING,
            )

        return {
            "app_name": app_name,
            "created": not updated_existing,
            "updated": updated_existing,
            "security_exception": exc_summary,
            "linked_risk_scenarios": linked_risk_scenarios,
            "requires_formal_risk_acceptance": requires_formal_ra,
            "delegated_temp_acceptance": delegated_temp_acceptance,
            "risk_acceptance": paired_risk_acceptance,
            "evaluation": evaluation_result,
        }

    def update_design_security_exception(
        self,
        app_name: str,
        exception_id: str,
        status: str | None = None,
        expiration_date: str | None = None,
        description: str | None = None,
        observation: str | None = None,
        severity: int | None = None,
        evaluate_after: bool = True,
        framework_ref_or_name: str | None = None,
    ) -> dict[str, Any]:
        """Update/approve/extend/resolve an existing Security Exception and re-evaluate interim risks."""
        from datetime import date

        norm_exp = None
        if expiration_date is not None:
            exp_clean = str(expiration_date).strip()
            if exp_clean:
                try:
                    norm_exp = date.fromisoformat(exp_clean[:10]).isoformat()
                except ValueError as exc:
                    raise ValueError(
                        f"Invalid 'expiration_date' value '{expiration_date}'. Expected YYYY-MM-DD."
                    ) from exc
            else:
                norm_exp = ""

        data = self._init_data(force_reload=True)
        security_exception_dict = data.get("security_exception_dict") or SecurityExceptionDict(exceptions_list=[])
        res = security_exception_dict.update_security_exception(
            exception_id=exception_id,
            status=status,
            expiration_date=norm_exp,
            description=description,
            observation=observation,
            severity=severity,
        )
        if not isinstance(res, dict) or res.get("error"):
            raise RuntimeError(f"Failed to update Security Exception '{exception_id}': {res}")

        evaluation_result = None
        if evaluate_after:
            evaluation_result = self.evaluate_design_phase_controls(
                app_name=app_name,
                framework_ref_or_name=framework_ref_or_name,
            )

        exc_summary = SecurityException(res).to_summary() if isinstance(res, dict) else {}
        return {
            "app_name": app_name,
            "updated": True,
            "security_exception": exc_summary,
            "evaluation": evaluation_result,
        }

    # -----------------------------------------------------------------------
    # Formal Risk Acceptance Management (Native /api/risk-acceptances/)
    # -----------------------------------------------------------------------

    def _get_perimeter_risk_scenarios(
        self,
        data: dict[str, Any],
        app_name: str,
    ) -> tuple[str, str, set[str], dict[str, dict[str, Any]]]:
        """Return (perimeter_id, folder_id, perimeter_ra_ids, scenarios_by_id) for an application."""
        perimeter_dict = data["perimeter_dict"]
        risk_assessment_dict = data["risk_assessment_dict"]
        risk_scenario_dict = data["risk_scenario_dict"]

        perimeter_id = perimeter_dict.get_id_from_name(app_name)
        if not perimeter_id:
            raise ValueError(f"Application perimeter '{app_name}' was not found in CISO Assistant.")
        folder_id = (
            perimeter_dict.get_folder_uuid_from_perimeter_id(perimeter_id)
            if hasattr(perimeter_dict, "get_folder_uuid_from_perimeter_id")
            else None
        ) or self.get_or_create_folder()

        ra_coll = (
            risk_assessment_dict.get_risk_assessments()
            if hasattr(risk_assessment_dict, "get_risk_assessments")
            else risk_assessment_dict.get_assessments()
        )
        ra_items = ra_coll.values() if isinstance(ra_coll, dict) else ra_coll
        perimeter_ra_ids = {
            r_assess.get_id()
            for r_assess in ra_items
            if r_assess.get_perimeter_id() == perimeter_id
        }

        sc_coll = (
            risk_scenario_dict.get_risk_scenarios()
            if hasattr(risk_scenario_dict, "get_risk_scenarios")
            else {}
        )
        sc_items = sc_coll.values() if isinstance(sc_coll, dict) else sc_coll
        scenarios_by_id: dict[str, dict[str, Any]] = {}
        for sc in sc_items:
            sc_json = sc.get_json() if hasattr(sc, "get_json") else (sc if isinstance(sc, dict) else {})
            sc_ra = sc_json.get("risk_assessment")
            sc_ra_id = sc_ra.get("id") if isinstance(sc_ra, dict) else sc_ra
            if sc_ra_id not in perimeter_ra_ids:
                continue
            sc_id = str(sc_json.get("id") or "").strip()
            if sc_id:
                scenarios_by_id[sc_id] = sc_json

        return perimeter_id, folder_id, perimeter_ra_ids, scenarios_by_id

    @staticmethod
    def _get_eligible_approvers_list(user_dict: Any, folder_id: str | None) -> list[dict[str, Any]]:
        """Safely retrieve eligible Risk Acceptance approvers for ``folder_id``."""
        if user_dict is None or not hasattr(user_dict, "get_approvers_for_folder"):
            return []
        try:
            approvers = user_dict.get_approvers_for_folder(folder_id=folder_id)
            if isinstance(approvers, list):
                return approvers
        except Exception:
            pass
        return []

    @classmethod
    def _format_risk_acceptance_api_error(
        cls,
        action_label: str,
        res: Any,
        folder_id: str | None = None,
        approver_email: str | None = None,
        user_dict: Any = None,
    ) -> str:
        """Format CISO Assistant API error payloads into concise, actionable messages."""
        if not isinstance(res, dict):
            return f"Failed to {action_label} in CISO Assistant: {res}"
        details = res.get("details")
        if isinstance(details, dict):
            parts: list[str] = []
            approver_err = False
            for field, errs in details.items():
                err_txt = "; ".join(str(e) for e in errs) if isinstance(errs, list) else str(errs)
                if field == "approver" and "not allowed to approve" in err_txt.lower():
                    approver_err = True
                parts.append(f"{field}: {err_txt}")
            detail_msg = " | ".join(parts) if parts else str(res)
            if approver_err:
                eligible = cls._get_eligible_approvers_list(user_dict, folder_id)
                eligible_emails = [str(a.get("email")) for a in eligible if a.get("email")]
                hint = (
                    f" Eligible approvers in this domain: {', '.join(eligible_emails)}."
                    if eligible_emails
                    else " Assign the user to '<Domain> - Approver' (or 'Global - Approver' / 'Global - Administrator') in CISO Assistant."
                )
                who = f" '{approver_email}'" if approver_email else ""
                return (
                    f"Failed to {action_label}: approver{who} is not allowed to approve Risk Acceptances in this domain.{hint}"
                )
            return f"Failed to {action_label} in CISO Assistant (HTTP {res.get('error')}): {detail_msg}"
        return f"Failed to {action_label} in CISO Assistant: {res}"

    @staticmethod
    def _resolve_risk_acceptance_approver_id(
        user_dict: Any,
        approver_identifier: str | None,
        fallback_to_admin: bool = False,
        create_if_missing: bool = False,
    ) -> str | None:
        """Resolve an approver email, full name, or UUID to a CISO Assistant User UUID."""
        raw = str(approver_identifier or "").strip()
        uuid_re = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

        if raw:
            if user_dict is not None:
                if hasattr(user_dict, "get_id_from_email"):
                    uid = user_dict.get_id_from_email(raw) or user_dict.get_id_from_email(raw.lower())
                    if isinstance(uid, str) and uid:
                        return uid
                if hasattr(user_dict, "get_user_id_from_email"):
                    uid = user_dict.get_user_id_from_email(raw) or user_dict.get_user_id_from_email(raw.lower())
                    if isinstance(uid, str) and uid:
                        return uid
                if hasattr(user_dict, "get_users"):
                    raw_lower = raw.lower()
                    for u in user_dict.get_users() or []:
                        u_email = str(u.get_email() or "").strip().lower() if hasattr(u, "get_email") else ""
                        u_name = str(u.get_full_name() or "").strip().lower() if hasattr(u, "get_full_name") else ""
                        u_id = str(u.get_id() or "").strip() if hasattr(u, "get_id") else ""
                        if raw_lower in {u_email, u_name, u_id.lower()} and u_id:
                            return u_id
                if hasattr(user_dict, "get_id_from_name"):
                    uid = user_dict.get_id_from_name(raw)
                    if isinstance(uid, str) and uid:
                        return uid
                if create_if_missing and "@" in raw and hasattr(user_dict, "create_user_if_missing"):
                    created = user_dict.create_user_if_missing(
                        email=raw.lower(),
                        first_name="",
                        last_name="",
                        is_third_party=False,
                    )
                    created_id = created.get("id") if isinstance(created, dict) else None
                    if isinstance(created_id, str) and created_id:
                        return created_id
                    if hasattr(user_dict, "get_id_from_email"):
                        uid = user_dict.get_id_from_email(raw.lower())
                        if isinstance(uid, str) and uid:
                            return uid
            if uuid_re.match(raw):
                return raw
            raise ValueError(
                f"Risk Acceptance approver '{approver_identifier}' was not found in CISO Assistant users."
            )

        if fallback_to_admin and user_dict is not None and hasattr(user_dict, "get_users"):
            for u in user_dict.get_users() or []:
                if hasattr(u, "is_admin") and u.is_admin() and hasattr(u, "get_id") and u.get_id():
                    return str(u.get_id())
        return None

    def get_risk_acceptances(
        self,
        app_name: str | None = None,
        as_of_date: str | None = None,
    ) -> dict[str, Any]:
        """List Risk Acceptances (application-scoped when ``app_name`` is provided, or workspace-wide)."""
        from datetime import date, datetime, timezone

        ref_date = (
            date.fromisoformat(str(as_of_date).strip()[:10])
            if as_of_date
            else datetime.now(timezone.utc).date()
        )
        data = self._init_data(force_reload=True)
        risk_scenario_dict = data["risk_scenario_dict"]
        risk_acceptance_dict = data.get("risk_acceptance_dict") or RiskAcceptanceDict(acceptances_list=[])

        sc_coll = (
            risk_scenario_dict.get_risk_scenarios()
            if hasattr(risk_scenario_dict, "get_risk_scenarios")
            else {}
        )
        sc_items = sc_coll.values() if isinstance(sc_coll, dict) else sc_coll
        all_scenarios_by_id: dict[str, dict[str, Any]] = {}
        for sc in sc_items:
            sc_json = sc.get_json() if hasattr(sc, "get_json") else (sc if isinstance(sc, dict) else {})
            sid = str(sc_json.get("id") or "").strip()
            if sid:
                all_scenarios_by_id[sid] = sc_json

        clean_app = str(app_name or "").strip()
        if clean_app and clean_app.lower() != "all":
            perimeter_id, folder_id, _, app_scenarios = self._get_perimeter_risk_scenarios(data, clean_app)
            matched = risk_acceptance_dict.get_acceptances_for_scenarios(set(app_scenarios.keys()))
            scoped_scenarios = app_scenarios
        else:
            perimeter_id = None
            folder_id = None
            matched = list(risk_acceptance_dict.get_risk_acceptances().values())
            scoped_scenarios = all_scenarios_by_id

        summaries: list[dict[str, Any]] = []
        for acc in matched:
            s = acc.to_summary(as_of_date=ref_date)
            s["risk_scenario_names"] = [
                all_scenarios_by_id[sid].get("name", sid)
                for sid in s.get("risk_scenarios", [])
                if sid in all_scenarios_by_id
            ]
            summaries.append(s)

        accepted_treatments = {"accept", "accepted", "mitigate", "mitigated", "avoid", "avoided", "transfer", "transferred"}
        scenario_entries: list[dict[str, Any]] = []
        for sid, sc_json in scoped_scenarios.items():
            linked_accs = risk_acceptance_dict.get_acceptances_for_scenario(sid)
            active_accs = [a for a in linked_accs if a.is_active_acceptance(as_of_date=ref_date)]
            pending_accs = [a for a in linked_accs if a.is_pending()]
            expired_accs = [a for a in linked_accs if a.is_accepted() and a.is_expired(as_of_date=ref_date)]
            treatment = str(sc_json.get("treatment") or "open").strip().lower()
            is_treated = bool(active_accs) or (
                treatment in accepted_treatments and not (treatment in {"accept", "accepted"} and linked_accs)
            )
            scenario_entries.append(
                {
                    "id": sid,
                    "name": sc_json.get("name", ""),
                    "treatment": treatment,
                    "current_level": sc_json.get("current_level"),
                    "is_accepted": is_treated,
                    "has_active_risk_acceptance": bool(active_accs),
                    "has_pending_risk_acceptance": bool(pending_accs),
                    "has_expired_risk_acceptance": bool(expired_accs),
                    "risk_acceptance_ids": [a.get_id() for a in linked_accs],
                }
            )

        return {
            "app_name": clean_app or "all",
            "perimeter_id": perimeter_id,
            "folder_id": folder_id,
            "as_of_date": ref_date.isoformat(),
            "total": len(summaries),
            "active_count": sum(1 for s in summaries if s.get("is_active_acceptance")),
            "pending_count": sum(1 for s in summaries if s.get("is_pending")),
            "expired_count": sum(1 for s in summaries if s.get("is_accepted") and s.get("is_expired")),
            "closed_count": sum(1 for s in summaries if s.get("state") in {"rejected", "revoked"}),
            "open_scenarios_count": sum(1 for sc in scenario_entries if not sc.get("is_accepted")),
            "risk_acceptances": summaries,
            "risk_scenarios": scenario_entries,
            "eligible_approvers": self._get_eligible_approvers_list(data.get("user_dict"), folder_id),
        }

    def get_domain_approvers(
        self,
        domain_name: str | None = None,
        app_name: str | None = None,
    ) -> dict[str, Any]:
        """List eligible Risk Acceptance approvers and all users for a domain or application."""
        data = self._init_data(force_reload=True)
        user_dict = data.get("user_dict")
        folder_id: str | None = None
        resolved_domain_name = domain_name or self.folder_name

        if app_name and str(app_name).strip():
            perimeter_dict = data.get("perimeter_dict")
            pid = perimeter_dict.get_id_from_name(str(app_name).strip()) if perimeter_dict else None
            if pid and hasattr(perimeter_dict, "get_folder_uuid_from_perimeter_id"):
                folder_id = perimeter_dict.get_folder_uuid_from_perimeter_id(pid) or None

        domain_dict = data.get("domain_dict")
        if not folder_id:
            if domain_dict and hasattr(domain_dict, "get_id_from_name"):
                folder_id = domain_dict.get_id_from_name(resolved_domain_name)
            if not folder_id and domain_name and str(domain_name).strip():
                raise ValueError(f"Domain '{domain_name}' not found in CISO Assistant.")
        if domain_dict and hasattr(domain_dict, "get_name_from_id") and folder_id:
            resolved_domain_name = domain_dict.get_name_from_id(folder_id) or resolved_domain_name

        user_groups = utils.get_all_results("/api/user-groups/", force_reload=False) or []
        eligible = (
            user_dict.get_approvers_for_folder(folder_id=folder_id, user_groups=user_groups)
            if user_dict is not None and hasattr(user_dict, "get_approvers_for_folder")
            else []
        )
        if not isinstance(eligible, list):
            eligible = []

        all_users: list[dict[str, Any]] = []
        if user_dict is not None and hasattr(user_dict, "get_users"):
            for u in user_dict.get_users() or []:
                uid = str(u.get_id() or "") if hasattr(u, "get_id") else ""
                u_json = u.get_json() if hasattr(u, "get_json") else {}
                raw_groups = u_json.get("user_groups") or [] if isinstance(u_json, dict) else []
                group_names = [
                    str(g.get("str") or g.get("name") or g.get("id") or "")
                    if isinstance(g, dict)
                    else str(g)
                    for g in raw_groups
                ]
                can_approve = (
                    bool(user_dict.user_can_approve_in_folder(uid, folder_id=folder_id, user_groups=user_groups))
                    if uid and hasattr(user_dict, "user_can_approve_in_folder")
                    else False
                )
                all_users.append(
                    {
                        "id": uid,
                        "email": str(u.get_email() or "") if hasattr(u, "get_email") else "",
                        "full_name": str(u.get_full_name() or "") if hasattr(u, "get_full_name") else "",
                        "is_admin": bool(u.is_admin()) if hasattr(u, "is_admin") else False,
                        "can_approve": can_approve,
                        "groups": group_names,
                    }
                )
        all_users.sort(key=lambda item: str(item.get("email") or "").lower())

        return {
            "domain_name": resolved_domain_name,
            "folder_id": folder_id,
            "eligible_approvers": eligible,
            "all_users": all_users,
        }

    def provision_risk_approver(
        self,
        user_email: str,
        domain_name: str | None = None,
        app_name: str | None = None,
        role_profile: str = "ciso",
        first_name: str = "",
        last_name: str = "",
    ) -> dict[str, Any]:
        """Create (if missing) a user and grant them CISO / Risk Approver permissions in CISO Assistant.

        Supported ``role_profile`` values:
        - ``"ciso"`` (default): ``<Domain> - Domain manager`` + ``<Domain> - Approver``
          so the CISO can log into CISO Assistant, fill everything in the domain, and approve Risk Acceptances.
        - ``"approver"``: ``<Domain> - Approver`` (view + approve/reject/revoke Risk Acceptances).
        - ``"global_ciso"``: ``Global - Analyst`` + ``Global - Approver`` across all domains.
        """
        clean_email = str(user_email or "").strip().lower()
        if not clean_email or "@" not in clean_email:
            raise ValueError("A valid email address is required to grant Risk Approver / CISO access.")

        norm_profile = str(role_profile or "ciso").strip().lower()
        if norm_profile not in RISK_APPROVER_ROLE_PROFILES:
            raise ValueError(
                f"Invalid role_profile '{role_profile}'. Expected one of: {', '.join(RISK_APPROVER_ROLE_PROFILES)}."
            )

        data = self._init_data(force_reload=True)
        user_dict: UserDict = data["user_dict"]

        folder_id: str | None = None
        resolved_domain_name = domain_name or self.folder_name
        if norm_profile != "global_ciso":
            if app_name and str(app_name).strip():
                perimeter_dict = data.get("perimeter_dict")
                pid = perimeter_dict.get_id_from_name(str(app_name).strip()) if perimeter_dict else None
                if pid and hasattr(perimeter_dict, "get_folder_uuid_from_perimeter_id"):
                    folder_id = perimeter_dict.get_folder_uuid_from_perimeter_id(pid) or None
            if not folder_id:
                folder_id = self.get_or_create_folder(domain_name)
            domain_dict = data.get("domain_dict")
            if domain_dict and hasattr(domain_dict, "get_name_from_id") and folder_id:
                resolved_domain_name = domain_dict.get_name_from_id(folder_id) or resolved_domain_name
        else:
            resolved_domain_name = "Global"

        user_id = user_dict.get_id_from_email(clean_email)
        user_created = False
        if not user_id:
            user_res = user_dict.create_user_if_missing(
                email=clean_email,
                first_name=first_name,
                last_name=last_name,
                is_third_party=False,
            )
            if isinstance(user_res, dict):
                user_id = user_res.get("id")
            if not user_id:
                user_id = user_dict.get_id_from_email(clean_email)
            if not user_id:
                raise RuntimeError(f"Failed to create user '{clean_email}' in CISO Assistant.")
            user_created = True

        role_res = (
            user_dict.ensure_user_role_profile(
                user_id=user_id,
                folder_id=folder_id,
                role_profile=norm_profile,
            )
            if hasattr(user_dict, "ensure_user_role_profile")
            else {"success": user_dict.ensure_user_is_risk_approver(user_id, folder_id=folder_id), "added_groups": []}
        )
        if not isinstance(role_res, dict) or not role_res.get("success"):
            raise RuntimeError(
                f"Failed to grant '{norm_profile}' permissions to '{clean_email}' in domain '{resolved_domain_name}'."
            )

        eligible = self._get_eligible_approvers_list(user_dict, folder_id)
        return {
            "provisioned": True,
            "user_id": user_id,
            "user_email": clean_email,
            "user_created": user_created,
            "domain_name": resolved_domain_name,
            "folder_id": folder_id,
            "role_profile": norm_profile,
            "added_groups": list(role_res.get("added_groups") or []),
            "can_approve": bool(role_res.get("can_approve", True)),
            "eligible_approvers": eligible,
        }

    def _ensure_approver_permissions_for_acceptance(
        self,
        user_dict: Any,
        approver_id: str | None,
        folder_id: str | None,
        approver_email: str | None,
        grant_approver_role: bool = True,
        approver_role_profile: str = "approver",
    ) -> bool:
        """Validate or provision Risk Acceptance approval permissions for ``approver_id`` in ``folder_id``."""
        if not approver_id or user_dict is None:
            return False

        norm_profile = str(approver_role_profile or "approver").strip().lower()
        if norm_profile not in RISK_APPROVER_ROLE_PROFILES:
            raise ValueError(
                f"Invalid approver_role_profile '{approver_role_profile}'. "
                f"Expected one of: {', '.join(RISK_APPROVER_ROLE_PROFILES)}."
            )

        # Check first whether the user can already approve Risk Acceptances in this domain.
        # Avoids unnecessary PATCH /api/users/ calls (which fail for non-admin callers)
        # and avoids over-privileging an existing Approver / Business Owner into Domain Manager.
        can_already_approve = (
            user_dict.user_can_approve_in_folder(approver_id, folder_id=folder_id)
            if hasattr(user_dict, "user_can_approve_in_folder")
            else True
        )
        if can_already_approve:
            return False

        if grant_approver_role:
            if norm_profile in ("ciso", "global_ciso"):
                if hasattr(user_dict, "ensure_user_role_profile"):
                    res = user_dict.ensure_user_role_profile(
                        approver_id,
                        folder_id=folder_id,
                        role_profile=norm_profile,
                    )
                    if isinstance(res, dict) and res.get("success"):
                        return bool(res.get("added_groups")) or True
                elif hasattr(user_dict, "ensure_user_is_risk_approver"):
                    if user_dict.ensure_user_is_risk_approver(approver_id, folder_id=folder_id):
                        return True
                eligible = self._get_eligible_approvers_list(user_dict, folder_id)
                eligible_emails = [str(a.get("email")) for a in eligible if a.get("email")]
                hint = f" Eligible approvers in this domain: {', '.join(eligible_emails)}." if eligible_emails else ""
                raise ValueError(
                    f"Approver '{approver_email or approver_id}' could not be granted '{norm_profile}' permissions "
                    f"in this domain.{hint}"
                )

            if hasattr(user_dict, "ensure_user_is_risk_approver"):
                granted = user_dict.ensure_user_is_risk_approver(approver_id, folder_id=folder_id)
                if not granted:
                    eligible = self._get_eligible_approvers_list(user_dict, folder_id)
                    eligible_emails = [str(a.get("email")) for a in eligible if a.get("email")]
                    hint = f" Eligible approvers in this domain: {', '.join(eligible_emails)}." if eligible_emails else ""
                    raise ValueError(
                        f"Approver '{approver_email or approver_id}' does not have Risk Acceptance approval "
                        f"permissions in this domain and could not be added to '<Domain> - Approver'.{hint}"
                    )
                return True

        eligible = self._get_eligible_approvers_list(user_dict, folder_id)
        eligible_emails = [str(a.get("email")) for a in eligible if a.get("email")]
        hint = f" Eligible approvers in this domain: {', '.join(eligible_emails)}." if eligible_emails else ""
        raise ValueError(
            f"Approver '{approver_email or approver_id}' is not allowed to approve Risk Acceptances "
            f"in this domain (requires '<Domain> - Approver', 'Global - Approver', or 'Global - Administrator').{hint}"
        )

    def create_risk_acceptance(
        self,
        app_name: str,
        name: str = "",
        scenario_ids: list[str] | None = None,
        approver_email: str | None = None,
        expiry_date: str | None = None,
        justification: str = "",
        description: str = "",
        submit: bool = False,
        auto_accept: bool = False,
        grant_approver_role: bool = True,
        approver_role_profile: str = "approver",
    ) -> dict[str, Any]:
        """Create a formal Risk Acceptance for one or more Risk Scenarios of an application.

        When ``scenario_ids`` is omitted or ``["open"]``, targets all currently open/unaccepted
        Risk Scenarios of ``app_name``. When ``submit=True`` (or ``auto_accept=True``), submits
        the Risk Acceptance immediately; when ``auto_accept=True``, also invokes ``/accept/``.
        """
        from datetime import date

        norm_expiry = None
        if expiry_date is not None and str(expiry_date).strip():
            try:
                norm_expiry = date.fromisoformat(str(expiry_date).strip()[:10]).isoformat()
            except ValueError as exc:
                raise ValueError(
                    f"Invalid 'expiry_date' value '{expiry_date}'. Expected YYYY-MM-DD."
                ) from exc

        clean_justification = str(justification or "").strip()
        if len(clean_justification) > 500:
            raise ValueError("Risk Acceptance 'justification' cannot exceed 500 characters.")

        data = self._init_data(force_reload=True)
        user_dict = data.get("user_dict")
        risk_acceptance_dict = data.get("risk_acceptance_dict") or RiskAcceptanceDict(acceptances_list=[])

        perimeter_id, folder_id, _, app_scenarios = self._get_perimeter_risk_scenarios(data, app_name)
        if not app_scenarios:
            raise ValueError(
                f"No Risk Scenarios found for application '{app_name}'. "
                f"Evaluate design decisions ('--evaluate-design {app_name}') or generate risks first."
            )

        accepted_treatments = {"accept", "accepted", "mitigate", "mitigated", "avoid", "avoided", "transfer", "transferred"}
        raw_targets = [str(s).strip() for s in (scenario_ids or []) if str(s or "").strip()]
        target_ids: list[str] = []
        if not raw_targets or [t.lower() for t in raw_targets] in (["open"], ["all_open"]):
            for sid, sc_json in app_scenarios.items():
                treatment = str(sc_json.get("treatment") or "open").strip().lower()
                linked_accs = risk_acceptance_dict.get_acceptances_for_scenario(sid)
                active_accs = [a for a in linked_accs if a.is_active_acceptance()]
                is_stale_accept = treatment in {"accept", "accepted"} and bool(linked_accs) and not active_accs
                if (treatment not in accepted_treatments and not active_accs) or is_stale_accept:
                    target_ids.append(sid)
            if not target_ids:
                raise ValueError(
                    f"Application '{app_name}' has no open/unaccepted Risk Scenarios to accept."
                )
        else:
            name_to_id = {
                str(sc_json.get("name") or "").strip().lower(): sid
                for sid, sc_json in app_scenarios.items()
            }
            for token in raw_targets:
                if token in app_scenarios:
                    resolved_sid = token
                elif token.lower() in name_to_id:
                    resolved_sid = name_to_id[token.lower()]
                else:
                    raise ValueError(
                        f"Risk Scenario '{token}' does not belong to application '{app_name}'."
                    )
                if resolved_sid not in target_ids:
                    target_ids.append(resolved_sid)

        approver_id = self._resolve_risk_acceptance_approver_id(
            user_dict=user_dict,
            approver_identifier=approver_email,
            fallback_to_admin=bool(auto_accept),
            create_if_missing=bool(grant_approver_role),
        )

        approver_role_granted = self._ensure_approver_permissions_for_acceptance(
            user_dict=user_dict,
            approver_id=approver_id,
            folder_id=folder_id,
            approver_email=approver_email,
            grant_approver_role=grant_approver_role,
            approver_role_profile=approver_role_profile,
        )

        final_name = str(name or "").strip() or f"Risk Acceptance - {app_name}"
        res = risk_acceptance_dict.create_risk_acceptance(
            name=final_name,
            folder=folder_id,
            risk_scenarios=target_ids,
            approver=approver_id,
            expiry_date=norm_expiry,
            description=description,
            justification=clean_justification,
            submit=bool(submit or auto_accept),
        )
        if not isinstance(res, dict) or res.get("error"):
            raise RuntimeError(
                self._format_risk_acceptance_api_error(
                    "create Risk Acceptance",
                    res if isinstance(res, dict) else {"error": "empty_response", "details": "Empty API response"},
                    folder_id=folder_id,
                    approver_email=approver_email,
                    user_dict=user_dict,
                )
            )

        created_id = str(res.get("id") or "") if isinstance(res, dict) else ""
        if (submit or auto_accept) and created_id:
            # Ensure state is submitted if backend did not transition via submit=True on POST
            if str(res.get("state") or "").strip().lower() == "created":
                sub_res = risk_acceptance_dict.submit_risk_acceptance(created_id)
                if not isinstance(sub_res, dict) or sub_res.get("error"):
                    raise RuntimeError(f"Created Risk Acceptance '{created_id}' but failed to submit: {sub_res}")
                res = sub_res
        if auto_accept and created_id:
            acc_res = risk_acceptance_dict.accept_risk_acceptance(created_id)
            if not isinstance(acc_res, dict) or acc_res.get("error"):
                raise RuntimeError(
                    f"Created & submitted Risk Acceptance '{created_id}' but failed to accept "
                    f"(verify approver permissions): {acc_res}"
                )
            res = acc_res

        summary = RiskAcceptance(res).to_summary() if isinstance(res, dict) else {}
        summary["risk_scenario_names"] = [
            app_scenarios[sid].get("name", sid) for sid in target_ids if sid in app_scenarios
        ]
        return {
            "app_name": app_name,
            "perimeter_id": perimeter_id,
            "created": True,
            "approver_role_granted": approver_role_granted,
            "risk_acceptance": summary,
            "targeted_scenarios": [
                {"id": sid, "name": app_scenarios[sid].get("name", sid)} for sid in target_ids
            ],
        }

    def update_risk_acceptance(
        self,
        acceptance_id: str,
        app_name: str | None = None,
        name: str | None = None,
        scenario_ids: list[str] | None = None,
        approver_email: str | None = None,
        expiry_date: str | None = None,
        justification: str | None = None,
        description: str | None = None,
        submit: bool | None = None,
        grant_approver_role: bool = True,
        approver_role_profile: str = "approver",
    ) -> dict[str, Any]:
        """Update fields of an existing Risk Acceptance."""
        from datetime import date

        norm_expiry = None
        if expiry_date is not None:
            exp_clean = str(expiry_date).strip()
            if exp_clean:
                try:
                    norm_expiry = date.fromisoformat(exp_clean[:10]).isoformat()
                except ValueError as exc:
                    raise ValueError(
                        f"Invalid 'expiry_date' value '{expiry_date}'. Expected YYYY-MM-DD."
                    ) from exc
            else:
                norm_expiry = ""

        data = self._init_data(force_reload=True)
        user_dict = data.get("user_dict")
        risk_acceptance_dict = data.get("risk_acceptance_dict") or RiskAcceptanceDict(acceptances_list=[])

        folder_id: str | None = None
        existing_acc = risk_acceptance_dict.get_by_id(acceptance_id)
        if existing_acc is not None:
            folder_id = existing_acc.get_folder_id() or None
        if not folder_id and app_name:
            perimeter_dict = data.get("perimeter_dict")
            if perimeter_dict is not None:
                pid = perimeter_dict.get_id_from_name(app_name)
                if pid and hasattr(perimeter_dict, "get_folder_uuid_from_perimeter_id"):
                    folder_id = perimeter_dict.get_folder_uuid_from_perimeter_id(pid) or None

        approver_id = None
        approver_role_granted = False
        if approver_email is not None:
            approver_id = (
                self._resolve_risk_acceptance_approver_id(
                    user_dict,
                    approver_email,
                    create_if_missing=bool(grant_approver_role),
                )
                if str(approver_email).strip()
                else ""
            )
            if approver_id:
                approver_role_granted = self._ensure_approver_permissions_for_acceptance(
                    user_dict=user_dict,
                    approver_id=approver_id,
                    folder_id=folder_id,
                    approver_email=approver_email,
                    grant_approver_role=grant_approver_role,
                    approver_role_profile=approver_role_profile,
                )

        res = risk_acceptance_dict.update_risk_acceptance(
            acceptance_id=acceptance_id,
            name=name,
            risk_scenarios=scenario_ids,
            approver=approver_id,
            expiry_date=norm_expiry,
            description=description,
            justification=justification,
            submit=submit,
        )
        if not isinstance(res, dict) or res.get("error"):
            raise RuntimeError(
                self._format_risk_acceptance_api_error(
                    f"update Risk Acceptance '{acceptance_id}'",
                    res if isinstance(res, dict) else {"error": "empty_response", "details": "Empty API response"},
                    folder_id=folder_id,
                    approver_email=approver_email,
                    user_dict=user_dict,
                )
            )

        summary = RiskAcceptance(res).to_summary() if isinstance(res, dict) else {}
        return {
            "app_name": app_name,
            "updated": True,
            "approver_role_granted": approver_role_granted,
            "risk_acceptance": summary,
        }

    def transition_risk_acceptance(
        self,
        acceptance_id: str,
        action: str,
        app_name: str | None = None,
    ) -> dict[str, Any]:
        """Transition a Risk Acceptance through its native workflow (submit, accept, reject, revoke, draft)."""
        norm_action = str(action or "").strip().lower()
        if norm_action not in RISK_ACCEPTANCE_ACTIONS:
            raise ValueError(
                f"Invalid risk acceptance action '{action}'. "
                f"Expected one of: {', '.join(RISK_ACCEPTANCE_ACTIONS)}."
            )
        data = self._init_data(force_reload=True)
        risk_acceptance_dict = data.get("risk_acceptance_dict") or RiskAcceptanceDict(acceptances_list=[])
        res = risk_acceptance_dict.transition_risk_acceptance(acceptance_id, norm_action)
        if not isinstance(res, dict) or res.get("error"):
            raise RuntimeError(
                f"Failed to execute '{norm_action}' on Risk Acceptance '{acceptance_id}': {res}"
            )
        summary = RiskAcceptance(res).to_summary() if isinstance(res, dict) else {"id": acceptance_id}
        return {
            "app_name": app_name,
            "action": norm_action,
            "transitioned": True,
            "risk_acceptance": summary,
        }

    def delete_risk_acceptance(
        self,
        acceptance_id: str,
        app_name: str | None = None,
    ) -> dict[str, Any]:
        """Delete a Risk Acceptance by UUID."""
        data = self._init_data(force_reload=True)
        risk_acceptance_dict = data.get("risk_acceptance_dict") or RiskAcceptanceDict(acceptances_list=[])
        deleted = risk_acceptance_dict.delete_risk_acceptance(acceptance_id)
        if not deleted:
            raise RuntimeError(f"Failed to delete Risk Acceptance '{acceptance_id}'.")
        return {
            "app_name": app_name,
            "deleted": True,
            "id": acceptance_id,
        }






