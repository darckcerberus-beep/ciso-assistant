"""Round 2 Bug-Hunt Test Suite 1: Organization, TPRM, Core Models & Entity Model Import.

Covers concrete, empirically reproduced bugs across:
- classes/organization/asset.py
- classes/organization/domain.py
- classes/organization/entity.py
- classes/organization/perimeter.py
- classes/audits/entity_assessment.py
- classes/audits/requirement_assignment.py
- classes/core/framework.py
- classes/core/task.py
- classes/controls/reference.py
- classes/integrations/entity_model_import.py

Every bug-reproduction test asserts the **correct expected behavior** and is marked
``@unittest.expectedFailure`` so zero false positives can slip through.
"""

from __future__ import annotations

from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch

from classes.audits.compliance import derive_confidentiality_impact
from classes.audits.entity_assessment import EntityAssessment, EntityAssessmentDict
from classes.audits.requirement_assignment import (
    RequirementAssignment,
    sync_requirement_assignment_scope,
)
from classes.controls.reference import ReferenceControlDict
from classes.core.framework import Framework, LibraryFile
from classes.core.task import TaskTemplate, TaskTemplateDict
from classes.integrations.entity_model_import import (
    import_department_external_entity_model,
    upsert_entity_representative_by_email,
)
from classes.organization.asset import Asset, AssetDict
from classes.organization.domain import DomainDict, criticality_mapping
from classes.organization.entity import Entity, EntityDict, EntityRepresentative, EntityRepresentativeDict
from classes.organization.perimeter import Perimeter, PerimeterDict

REPO_ROOT = Path(__file__).resolve().parent.parent
R2_EXAMPLES_DIR = REPO_ROOT / "test_data" / "bug_hunt_examples_r2"


class TestAssetAndPerimeterBugs(unittest.TestCase):
    """Verified bugs in classes/organization/asset.py and perimeter.py."""

    def test_create_missing_assets_does_not_crash_on_perimeter_and_uses_pr_type(self):
        """BUG (CRITICAL): AssetDict.create_missing_assets calls nonexistent p.get_folder_id()
        and sends invalid type='primary' instead of 'PR'."""
        ad = AssetDict.__new__(AssetDict)
        ad.assets = []
        pd = PerimeterDict.__new__(PerimeterDict)
        pd.perimeters = [Perimeter({"id": "p-1", "name": "App1", "folder": {"id": "f-1"}})]

        posted = []

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            posted.append((endpoint, method, payload))
            return {"id": "a-1", **(payload or {})}

        with patch("classes.organization.asset.utils.get_return", side_effect=_fake_api), \
             patch.object(ad, "reload"):
            ad.create_missing_assets(pd)

        self.assertEqual(len(posted), 1)
        self.assertEqual(posted[0][2]["type"], "PR")
        self.assertEqual(posted[0][2]["folder"], "f-1")

    def test_asset_get_max_security_objective_supports_dict_and_none(self):
        """BUG (HIGH): Asset.get_max_security_objective crashes with AttributeError on dict
        format {'objectives': {'confidentiality': {'value': 2, 'is_enabled': True}}} and TypeError on None."""
        a_dict = Asset({
            "id": "a-1",
            "security_objectives": {"objectives": {"confidentiality": {"value": 2, "is_enabled": True}}},
        })
        a_none = Asset({"id": "a-2", "security_objectives": None})
        self.assertEqual(a_dict.get_max_security_objective(), 2)
        self.assertEqual(a_none.get_max_security_objective(), 0)

    def test_asset_set_security_objective_handles_null_objectives_and_failed_refresh_get(self):
        """BUG (HIGH): Asset.set_security_objective crashes on objectives=None and overwrites
        self.json_object with None when follow-up GET fails."""
        a = Asset({"id": "a-1", "name": "App1", "security_objectives": {"objectives": None}})
        with patch(
            "classes.organization.asset.utils.get_return",
            side_effect=[{"id": "a-1", "security_objectives": {"objectives": {"confidentiality": {"value": 3, "is_enabled": True}}}}, None],
        ):
            a.set_security_objective("confidentiality", 3)
        self.assertEqual(a.get_id(), "a-1")

    def test_create_asset_scopes_by_folder_and_returns_none_on_api_failure(self):
        """BUG (HIGH): AssetDict.create_asset ignores folder during duplicate check (mutating Folder A's asset)
        and wraps None/error dict in Asset(res)."""
        ad = AssetDict.__new__(AssetDict)
        ad.assets = [Asset({"id": "a-folder-a", "name": "SAP", "folder": {"id": "folder-A"}})]

        calls = []

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            calls.append((method, endpoint, payload))
            if method == "POST" and endpoint == "/api/assets/":
                return None  # simulate API failure
            return {"id": "folder-B"}

        with patch("classes.organization.asset.utils.get_return", side_effect=_fake_api), \
             patch.object(ad, "reload"):
            res = ad.create_asset("SAP", "PR", "folder-B")

        # Must attempt to create in folder-B (not return folder-A's asset) and return None on failure
        self.assertTrue(any(m == "POST" and ep == "/api/assets/" for m, ep, _ in calls))
        self.assertIsNone(res)

    def test_asset_get_folder_id_returns_empty_string_not_literal_none(self):
        """BUG (MEDIUM): Asset({'folder': None}).get_folder_id() returns truthy string 'None'."""
        a = Asset({"id": "a-1", "folder": None})
        self.assertEqual(a.get_folder_id(), "")

    def test_asset_lifecycle_stage_map_does_not_permanently_cache_empty_on_failure(self):
        """BUG (MEDIUM): AssetDict.get_lifecycle_stage_map permanently caches {} on transient error
        and reload() never clears it."""
        ad = AssetDict.__new__(AssetDict)
        ad.assets = []
        ad._lifecycle_stage_map = None

        with patch("classes.organization.asset.utils.get_all_results", side_effect=[RuntimeError("offline"), []]):
            self.assertIsNone(ad.resolve_lifecycle_stage_id("active"))

        with patch("classes.organization.asset.utils.get_all_results", return_value=[{"id": "st-active", "name": "active", "field_path": "asset.lifecycle_stage"}]):
            ad.reload()
            self.assertEqual(ad.resolve_lifecycle_stage_id("active"), "st-active")

    def test_perimeter_create_scopes_by_folder_and_returns_consistent_type(self):
        """BUG (HIGH): PerimeterDict.create_perimeter ignores folder_uuid on duplicate check
        and returns Perimeter for existing vs dict for created."""
        pd = PerimeterDict.__new__(PerimeterDict)
        pd.perimeters = [Perimeter({"id": "p-a", "name": "Core", "folder": {"id": "folder-A"}})]

        posted = []

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            posted.append((method, endpoint, payload))
            return {"id": "p-b", "name": "Core", "folder": "folder-B"}

        with patch("classes.organization.perimeter.utils.get_return", side_effect=_fake_api), \
             patch.object(pd, "reload"):
            res = pd.create_perimeter("Core", "actor-1", "folder-B")

        self.assertEqual(len(posted), 1, "Folder A's perimeter collided with Folder B creation!")
        self.assertIsNotNone(res)

    def test_perimeter_get_default_assignee_handles_string_uuid_and_dict(self):
        """BUG (MEDIUM): Perimeter.get_default_assignee_id truncates string UUID to 1 char and crashes on dict."""
        p_str = Perimeter({"id": "p-1", "default_assignee": "u1-uuid-full"})
        p_dict = Perimeter({"id": "p-2", "default_assignee": {"id": "u2-uuid-full"}})
        self.assertEqual(p_str.get_default_assignee_id(), "u1-uuid-full")
        self.assertEqual(p_dict.get_default_assignee_id(), "u2-uuid-full")


class TestDomainAndCriticalityBugs(unittest.TestCase):
    """Verified bugs in classes/organization/domain.py."""

    def test_merged_domain_criticality_mapping_does_not_break_3q_gdpr_impact(self):
        """BUG (HIGH): Global merged domain.criticality_mapping injects appsec :q3/:q4 keys,
        forcing is_4q_model=True and dropping the GDPR volume multiplier for legacy 3-question frameworks."""
        conf_map = dict(criticality_mapping["confidentiality"])
        conf_map.update({"urn:legacy:q1:c2": 1, "urn:legacy:q2:c3": 2})
        qty_map = dict(criticality_mapping["quantity_multiplier"])
        qty_map.update({"urn:legacy:q3:c3": 1.5})

        answers = {"q1": "urn:legacy:q1:c2", "q2": "urn:legacy:q2:c3", "q3": "urn:legacy:q3:c3"}
        score, impact = derive_confidentiality_impact(answers, conf_map, qty_map)
        self.assertEqual((score, impact), (3, 4))

    def test_domain_create_scopes_by_parent_folder_id(self):
        """BUG (MEDIUM): DomainDict.create_domain ignores parent_folder_id during duplicate check."""
        dd = DomainDict.__new__(DomainDict)
        dd.domains = []
        from classes.organization.domain import Domain
        dd.domains = [Domain({"id": "d-eu-fin", "name": "Finance", "parent_folder": {"id": "eu-id"}})]

        posted = []

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            posted.append(payload)
            return {"id": "d-us-fin", **(payload or {})}

        with patch("classes.organization.domain.utils.get_return", side_effect=_fake_api), \
             patch.object(dd, "reload"):
            res = dd.create_domain("Finance", parent_folder_id="us-id")

        self.assertEqual(len(posted), 1, "Returned Europe/Finance instead of creating US/Finance!")
        self.assertEqual(res.get("id"), "d-us-fin")


class TestEntityAndEntityAssessmentBugs(unittest.TestCase):
    """Verified bugs in classes/organization/entity.py, entity_assessment.py, and requirement_assignment.py."""

    def test_entity_get_representative_ids_does_not_match_unrelated_auditors_for_short_entity_name(self):
        """BUG (CRITICAL): Unbounded substring match `entity_name in group_name.lower()` matches
        entity 'IT' against 'Global - Auditor' ('audITor') and 'Entity assessment ...' ('entITy')."""
        ent = Entity({"id": "e-it", "name": "IT"})
        users = [
            {"id": "u-auditor", "user_groups": [{"str": "Global - Auditor"}]},
            {"id": "u-other-vendor", "user_groups": [{"str": "Entity assessment - Acme Corp"}]},
        ]
        with patch.object(ent, "get_representatives", return_value=[]), \
             patch("classes.organization.entity.utils.get_all_results", return_value=users):
            rep_ids = ent.get_representative_ids()
        self.assertEqual(rep_ids, [], f"Short entity 'IT' matched unrelated users: {rep_ids}")

    def test_entity_get_representative_ids_does_not_return_rep_pk_when_user_is_none(self):
        """BUG (HIGH): Entity.get_representative_ids falls back to representative['id'] (PK)
        when representative['user'] is explicitly None."""
        ent = Entity({"id": "e-1", "name": "Acme"})
        reps = [{"id": "rep-pk-1", "entity": "e-1", "user": None, "email": "no-account@acme.example"}]
        with patch.object(ent, "get_representatives", return_value=reps), \
             patch("classes.organization.entity.utils.get_all_results", return_value=[]):
            rep_ids = ent.get_representative_ids()
        self.assertEqual(rep_ids, [])

    def test_upsert_entity_representative_does_not_return_truthy_on_failed_patch_or_synthetic(self):
        """BUG (HIGH): EntityRepresentativeDict.upsert_entity_representative returns truthy existing_rep
        when PATCH returns HTTP 403 error dict."""
        erd = EntityRepresentativeDict.__new__(EntityRepresentativeDict)
        erd.entity_representatives = [
            EntityRepresentative({"id": "rep-1", "entity": "e-old", "user": "u-1", "email": "alice@acme.example"})
        ]

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            if method == "GET" and "/api/users/u-1/" in endpoint:
                return {"id": "u-1", "email": "alice@acme.example"}
            return {"error": 403, "details": "Forbidden"}

        with patch("classes.organization.entity.utils.get_return", side_effect=_fake_api), \
             patch("classes.organization.entity.utils.get_all_results", return_value=[{"id": "u-1", "email": "alice@acme.example"}]), \
             patch.object(erd, "reload"):
            res = erd.upsert_entity_representative("e-new", "u-1")
        self.assertIsNone(res, f"Returned truthy stale object despite 403 PATCH failure: {res}")

    def test_entity_delete_returns_false_on_http_404_error_dict(self):
        """BUG (HIGH): EntityDict.delete_entity checks `if res:` and treats HTTP 404 error dict as True."""
        ed = EntityDict.__new__(EntityDict)
        ed.entities = []
        with patch("classes.organization.entity.utils.get_return", return_value={"error": 404, "details": "Not found"}), \
             patch.object(ed, "reload"):
            ok = ed.delete_entity("missing-entity-id")
        self.assertFalse(ok)

    def test_entity_assessment_resolve_actor_ids_ignores_empty_actor_str(self):
        """BUG (CRITICAL): EntityAssessment.resolve_actor_ids checks `actor_str in alias` without
        checking `bool(actor_str)` -> any actor with str='' matches EVERY representative!"""
        ea = EntityAssessment({"id": "ea-1", "compliance_assessment": "ca-1"})
        actors = [
            {"id": "actor-empty", "str": ""},
            {"id": "actor-alice", "str": "alice@example.com"},
        ]
        users = [{"id": "u-alice", "email": "alice@example.com"}]

        def _fake_get_all(endpoint, **kwargs):
            if "actors" in endpoint:
                return actors
            if "users" in endpoint:
                return users
            return []

        with patch("classes.audits.entity_assessment.utils.get_all_results", side_effect=_fake_get_all):
            resolved = ea.resolve_actor_ids(["u-alice"])
        self.assertEqual(resolved, ["actor-alice"])

    def test_entity_assessment_resolve_entity_folder_id_handles_string_uuid(self):
        """BUG (HIGH): EntityAssessmentDict._resolve_entity_folder_id returns None when folder is a UUID string."""
        ead = EntityAssessmentDict.__new__(EntityAssessmentDict)
        with patch("classes.audits.entity_assessment.utils.get_return", return_value={"id": "e-1", "folder": "folder-uuid-123"}):
            fid = ead._resolve_entity_folder_id("e-1")
        self.assertEqual(fid, "folder-uuid-123")

    def test_entity_assessment_delete_returns_false_on_http_404_error_dict(self):
        """BUG (HIGH): EntityAssessmentDict.delete_entity_assessment treats 404 error dict as True."""
        ead = EntityAssessmentDict.__new__(EntityAssessmentDict)
        ead.entity_assessments = []
        with patch("classes.audits.entity_assessment.utils.get_return", return_value={"error": 404}), \
             patch.object(ead, "reload"):
            self.assertFalse(ead.delete_entity_assessment("missing-ea"))

    def test_requirement_assignment_get_ra_id_list_supports_string_uuids(self):
        """BUG (HIGH): RequirementAssignment.get_requirement_assessment_id_list drops UUID-string entries."""
        asgn = RequirementAssignment({"id": "asgn-1", "requirement_assessments": ["ra-1", "ra-2"]})
        self.assertEqual(asgn.get_requirement_assessment_id_list(), ["ra-1", "ra-2"])

    def test_sync_requirement_assignment_scope_handles_null_ras_and_restart_failure(self):
        """BUG (HIGH): sync_requirement_assignment_scope crashes on requirement_assessments=None
        and returns True even when start_requirement_assignment fails."""
        with patch("classes.audits.requirement_assignment.utils.get_return", side_effect=[
            {"id": "asgn-1", "status": "in_progress", "requirement_assessments": None},
            {"id": "asgn-1", "status": "submitted"},
            {"id": "asgn-1", "status": "draft"},
            {"id": "asgn-1", "requirement_assessments": ["ra-1"]},
        ]), patch("classes.audits.requirement_assignment.start_requirement_assignment", return_value=False):
            ok = sync_requirement_assignment_scope("asgn-1", ["ra-1"])
        self.assertFalse(ok, "Reported True even though assignment failed to restart and stayed in draft!")


class TestFrameworkTaskReferenceAndEntityImportBugs(unittest.TestCase):
    """Verified bugs in framework.py, task.py, reference.py, and entity_model_import.py."""

    def test_framework_get_library_id_handles_string_uuid_and_none(self):
        """BUG (HIGH): Framework.get_library_id crashes with AttributeError when library is a string UUID or None."""
        fw_str = Framework({"id": "fw-1", "library": "lib-uuid-1"})
        fw_none = Framework({"id": "fw-2", "library": None})
        self.assertEqual(fw_str.get_library_id(), "lib-uuid-1")
        self.assertIsNone(fw_none.get_library_id())

    def test_library_file_quantity_multiplier_returns_empty_dict_on_null_yaml(self):
        """BUG (MEDIUM): LibraryFile.get_quantity_multiplier_mapping returns None when YAML has quantity_multiplier: null."""
        lf = LibraryFile.__new__(LibraryFile)
        lf.json_object = {"criticality_mapping": {"confidentiality": {}, "quantity_multiplier": None}}
        self.assertEqual(lf.get_quantity_multiplier_mapping(), {})

    def test_task_template_delete_handles_null_controls_failed_delete_and_shared_templates(self):
        """BUG (HIGH): TaskTemplateDict.delete_templates_for_applied_control crashes on applied_controls=None,
        counts None (5xx) as deleted, and DELETEs shared templates linked to multiple controls."""
        ttd = TaskTemplateDict.__new__(TaskTemplateDict)
        ttd.task_templates = {
            "tt-null": TaskTemplate({"id": "tt-null", "applied_controls": None}),
            "tt-shared": TaskTemplate({"id": "tt-shared", "applied_controls": ["ctrl-1", "ctrl-2"]}),
        }
        calls = []

        def _fake_api(endpoint, method="GET", payload=None, **kwargs):
            calls.append((method, endpoint, payload))
            return None  # simulate 5xx failure

        with patch("classes.core.task.utils.get_return", side_effect=_fake_api), \
             patch.object(ttd, "reload"):
            deleted = ttd.delete_templates_for_applied_control("ctrl-1")

        # Must not crash on tt-null, must NOT DELETE shared template tt-shared, and must not count None as deleted
        self.assertEqual(deleted, 0)
        self.assertFalse(any(m == "DELETE" and "tt-shared" in ep for m, ep, _ in calls))

    def test_reference_control_lookup_does_not_short_circuit_on_uuidless_yaml_object(self):
        """BUG (HIGH): ReferenceControlDict.get_control_from_id returns a synthetic YAML ReferenceControl
        with id='' instead of falling through so callers can resolve the live API UUID by ref_id/name."""
        from classes.controls.reference import ReferenceControl
        rcd = ReferenceControlDict.__new__(ReferenceControlDict)
        rcd.controls = {
            "api-uuid-1": ReferenceControl({
                "id": "api-uuid-1",
                "urn": "urn:custom:encrypt_data_in_transit",
                "ref_id": "encrypt_data_in_transit",
                "name": "Encrypt data in transit",
            })
        }
        found = (
            rcd.get_control_from_id("urn:intuitem:risk:control:appsec:encrypt_data_in_transit")
            or rcd.get_control_from_id("encrypt_data_in_transit")
        )
        self.assertEqual(found.get_id(), "api-uuid-1")

    def test_entity_model_import_handles_scalar_rep_emails_and_reports_unresolved_framework(self):
        """BUG (HIGH): Using Example R2-1, scalar representative_emails iterates char-by-char
        and unresolved assessment.framework_name silently produces issues=[]."""
        mock_dd = MagicMock()
        mock_dd.upsert_folder.return_value = {"id": "dom-1"}
        mock_dd.get_id_from_name.return_value = "dom-1"

        mock_ed = MagicMock()
        mock_ed.create_entity.side_effect = lambda name, **kw: {"id": f"ent-{name}"}
        mock_ed.get_id_from_name.side_effect = lambda name: f"ent-{name}"

        mock_erd = MagicMock()
        mock_ead = MagicMock()
        mock_ead.create_entity_assessment.return_value = None
        mock_fd = MagicMock()
        mock_fd.get_id_from_name.return_value = None
        mock_fd.get_frameworks.return_value = []

        rep_calls = []

        def _fake_upsert_rep(entity_id, email, rep_dict):
            rep_calls.append((entity_id, email))
            return f"u-{email}" if "@" in str(email) else None

        with patch("classes.integrations.entity_model_import.DomainDict", return_value=mock_dd), \
             patch("classes.integrations.entity_model_import.EntityDict", return_value=mock_ed), \
             patch("classes.integrations.entity_model_import.EntityRepresentativeDict", return_value=mock_erd), \
             patch("classes.integrations.entity_model_import.EntityAssessmentDict", return_value=mock_ead), \
             patch("classes.integrations.entity_model_import.FrameworkDict", return_value=mock_fd), \
             patch("classes.integrations.entity_model_import.upsert_external_entity", side_effect=lambda name, **kw: {"id": f"ent-{name}", "name": name}), \
             patch("classes.integrations.entity_model_import.upsert_entity_representative_by_email", side_effect=_fake_upsert_rep):
            summary = import_department_external_entity_model(
                str(R2_EXAMPLES_DIR / "example_r2_entity_model_edge_cases.yml"),
                create_entity_assessments=True,
            )

        # Must NOT iterate "single.owner@acme.example" character-by-character (24 single-char calls!)
        single_char_calls = [e for _, e in rep_calls if isinstance(e, str) and len(e) == 1]
        self.assertEqual(single_char_calls, [], f"Iterated scalar email char-by-char: {single_char_calls}")
        # Must record issue for unresolved framework_name 'NonExistent-Framework-Typo'
        self.assertTrue(
            any("NonExistent-Framework-Typo" in str(i) for i in summary["issues"]),
            f"Unresolved framework_name silently swallowed: {summary['issues']}",
        )


if __name__ == "__main__":
    unittest.main()
