"""Round 2 Bug-Hunt Test Suite 4: Web Security, RBAC, CSRF, XSS, CLI & Integrations.

Covers concrete, empirically reproduced Round 2 bugs across:
- web/app.py & web/templates/index.html
- main.py
- classes/integrations/backup.py
- classes/integrations/framework_loader.py
- classes/integrations/answers_import.py
- classes/integrations/recyf_domain_manager.py

Every bug-reproduction test asserts the **correct expected behavior** and is marked
``@unittest.expectedFailure`` so zero false positives can slip through.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from classes import utils
from classes.examples_manager import ExamplesManager
from classes.integrations.answers_import import _resolve_choice_value, _resolve_question_urn
from classes.integrations.backup import BackupManager
from classes.integrations.framework_loader import FrameworkLoader
from classes.integrations.recyf_domain_manager import ReCyFDomainManager
import main as main_cli

try:
    from web.app import HAS_FLASK, BackgroundTaskManager, create_app
except ImportError:
    HAS_FLASK = False
    BackgroundTaskManager = None
    create_app = None

REPO_ROOT = Path(__file__).resolve().parent.parent
INDEX_HTML = REPO_ROOT / "web" / "templates" / "index.html"
WEB_APP_PY = REPO_ROOT / "web" / "app.py"


@unittest.skipUnless(HAS_FLASK, "Flask is not installed")
class TestWebSecurityRbacCsrfAndApiBugsR2(unittest.TestCase):
    """Verified Round 2 Web UI security, RBAC, CSRF, validation, and concurrency bugs."""

    @unittest.expectedFailure
    def test_non_admin_is_blocked_from_destructive_and_global_endpoints(self):
        """BUG (CRITICAL): _ADMIN_ONLY_ENDPOINTS omits /api/remove, /api/pipeline, /api/model-import,
        /api/provision/all, /api/domains, and /api/risk-approvers -> non-admin gets 200 OK."""
        mock_mgr = MagicMock()
        app = create_app(test_config={"AUTH_MODE": "session"}, manager=mock_mgr)
        client = app.test_client()

        non_admin = utils.AuthContext(token="user-tok", user_id="u-regular", email="user@example.com", is_admin=False)
        with patch("classes.utils.validate_user_token", return_value=("ok", non_admin)), \
             patch("web.app.TASK_MANAGER.create_task", return_value="task-mock"):
            headers = {"Authorization": "Token user-tok"}
            r_remove = client.post("/api/remove", json={"target": "all"}, headers=headers)
            r_pipe = client.post("/api/pipeline", json={}, headers=headers)
            r_import = client.post("/api/model-import", json={"yaml_path": "YML/sample_entity_assessment_model.yml"}, headers=headers)

        self.assertEqual(r_remove.status_code, 403, f"Non-admin allowed to POST /api/remove: {r_remove.status_code}")
        self.assertEqual(r_pipe.status_code, 403, f"Non-admin allowed to POST /api/pipeline: {r_pipe.status_code}")
        self.assertEqual(r_import.status_code, 403, f"Non-admin allowed to POST /api/model-import: {r_import.status_code}")

    @unittest.expectedFailure
    def test_api_model_import_rejects_path_traversal_outside_workspace_yml(self):
        """BUG (CRITICAL): POST /api/model-import accepts arbitrary filesystem paths like /etc/passwd
        and acts as a synchronous file-existence oracle (200 vs 404)."""
        mock_mgr = MagicMock()
        app = create_app(manager=mock_mgr)
        client = app.test_client()

        with patch("web.app.TASK_MANAGER.create_task", return_value="task-mock"):
            resp = client.post("/api/model-import", json={"yaml_path": "/etc/passwd"})
        self.assertIn(resp.status_code, (400, 403), f"Path traversal accepted with status {resp.status_code}!")

    @unittest.expectedFailure
    def test_api_generate_risks_custom_yaml_does_not_leak_files_into_test_data(self):
        """BUG (CRITICAL): POST /api/generate-risks writes custom_*.yml directly into test_data/ and
        never deletes it, permanently polluting ExamplesManager.load_example_applications()."""
        before = set((REPO_ROOT / "test_data").glob("custom_*.yml"))
        mock_mgr = MagicMock()
        mock_mgr.generate_controls_and_risks_for_application.return_value = {}
        app = create_app(manager=mock_mgr)
        client = app.test_client()

        resp = client.post("/api/generate-risks", json={
            "app_name": "App1",
            "answers_source": "custom",
            "custom_yaml_content": "application:\n  id: leak_test\n  name: LeakTest\nanswers: []\n",
        })
        self.assertEqual(resp.status_code, 200)
        time.sleep(0.15)
        after = set((REPO_ROOT / "test_data").glob("custom_*.yml"))
        leaked = after - before
        # Clean up any leaked file so we don't pollute the repo
        for f in leaked:
            f.unlink(missing_ok=True)
        self.assertEqual(leaked, set(), f"Leaked permanent file(s) into test_data/: {leaked}")

    @unittest.expectedFailure
    def test_cookie_auth_csrf_rejects_origin_null_and_spoofed_x_forwarded_host(self):
        """BUG (HIGH): Cookie-auth CSRF fails open on Origin: null and trusts spoofed X-Forwarded-Host."""
        mock_mgr = MagicMock()
        app = create_app(test_config={"AUTH_MODE": "session"}, manager=mock_mgr)
        client = app.test_client()
        admin = utils.AuthContext(token="knox-1", user_id="u-1", email="admin@example.com", is_admin=True)

        with patch("classes.utils.validate_user_token", return_value=("ok", admin)):
            client.set_cookie("token", "knox-1")
            r_null = client.post("/api/queue/clear", headers={"Origin": "null"})
            r_spoof = client.post(
                "/api/queue/clear",
                headers={"Origin": "https://evil.example", "X-Forwarded-Host": "evil.example"},
            )
        self.assertEqual(r_null.status_code, 403, f"Origin: null bypassed CSRF ({r_null.status_code})!")
        self.assertEqual(r_spoof.status_code, 403, f"Spoofed X-Forwarded-Host bypassed CSRF ({r_spoof.status_code})!")

    @unittest.expectedFailure
    def test_rest_endpoints_return_400_not_500_on_invalid_types_and_non_dict_json(self):
        """BUG (HIGH): Invalid query/JSON types crash with HTTP 500 across multiple routes."""
        mock_mgr = MagicMock()
        app = create_app(manager=mock_mgr)
        client = app.test_client()

        r_offset = client.get("/api/tasks/nonexistent?offset=abc")
        r_sev = client.post("/api/design-exceptions", json={"app_name": "App1", "severity": None})
        r_list = client.post("/api/domains", json=["not-a-dict"])
        r_btype = client.post("/api/backups/create", json={"type": None})

        self.assertEqual(r_offset.status_code, 400)
        self.assertEqual(r_sev.status_code, 400)
        self.assertEqual(r_list.status_code, 400)
        self.assertEqual(r_btype.status_code, 400)

    @unittest.expectedFailure
    def test_status_cache_invalidated_after_mutating_task(self):
        """BUG (HIGH): /api/status returns stale cached payload for 4 seconds even after mutations complete."""
        mock_mgr = MagicMock()
        mock_mgr.folder_name = "Examples"
        mock_mgr.test_connection.return_value = (True, "ok")
        mock_mgr.get_status.side_effect = [[{"name": "Before", "exists": True}], [{"name": "After", "exists": True}]]
        mock_mgr.get_installed_frameworks.return_value = []
        mock_mgr.get_available_frameworks.return_value = []
        mock_mgr.get_example_applications.return_value = []
        mock_mgr.get_domains.return_value = []
        mock_mgr.create_domain.return_value = {"id": "dom-1", "name": "NewDom"}

        app = create_app(manager=mock_mgr)
        client = app.test_client()

        r1 = client.get("/api/status").get_json()
        self.assertEqual(r1["applications"][0]["name"], "Before")

        r_post = client.post("/api/domains", json={"name": "NewDom"})
        task_id = r_post.get_json()["task_id"]
        for _ in range(50):
            t = client.get(f"/api/tasks/{task_id}").get_json()
            if t["status"] in ("completed", "failed"):
                break
            time.sleep(0.02)

        r2 = client.get("/api/status").get_json()
        self.assertEqual(r2["applications"][0]["name"], "After", "Returned stale cached /api/status after domain creation!")

    @unittest.expectedFailure
    def test_background_task_manager_clear_queue_does_not_leak_unfinished_tasks(self):
        """BUG (HIGH): BackgroundTaskManager.clear_queue() pops retained items without calling task_done()
        and re-puts them, inflating queue.unfinished_tasks forever."""
        tm = BackgroundTaskManager(max_workers=1)
        started = threading.Event()
        release = threading.Event()
        try:
            with utils.auth_context(utils.AuthContext(token="t-a", user_id="u-a", is_admin=False)):
                tm.create_task("Block", lambda: (started.set(), release.wait(2.0)))
            self.assertTrue(started.wait(2.0))
            with utils.auth_context(utils.AuthContext(token="t-b", user_id="u-b", is_admin=False)):
                tm.create_task("User B Task", lambda: "ok")
            with utils.auth_context(utils.AuthContext(token="t-a", user_id="u-a", is_admin=False)):
                tm.create_task("User A Task", lambda: "ok")

            tm.clear_queue(viewer_id="u-a", is_admin=False)
            release.set()
            deadline = time.time() + 2.0
            while time.time() < deadline and tm._queue.unfinished_tasks > 0:
                time.sleep(0.02)
            self.assertEqual(tm._queue.unfinished_tasks, 0, f"Leaked unfinished_tasks={tm._queue.unfinished_tasks}!")
        finally:
            release.set()
            tm.stop()

    @unittest.expectedFailure
    def test_web_app_main_does_not_enable_debug_on_0_0_0_0(self):
        """BUG (HIGH): web/app.py __main__ runs flask_app.run(host='0.0.0.0', port=5000, debug=True)."""
        src = WEB_APP_PY.read_text(encoding="utf-8")
        self.assertNotIn("debug=True", src)

    @unittest.expectedFailure
    def test_index_html_avoids_xss_and_ui_mismatches(self):
        """BUG (CRITICAL/HIGH/MEDIUM): index.html injects raw ${message} into toast.innerHTML,
        mislabels framework_snapshot as 'DB Dump', reads absent b.sha256, and opens 'assign' tab for 'manage'."""
        html = INDEX_HTML.read_text(encoding="utf-8")
        self.assertNotIn("<span>${message}</span>", html, "showToast interpolates unescaped HTML!")
        self.assertNotIn('b.type === "workspace_snapshot" ? "JSON Snapshot" : "DB Dump"', html, "Mislabels framework_snapshot as DB Dump!")
        self.assertNotIn('mode === "assign" ? "assign" : undefined', html, "Manage Groups button opens 'assign' instead of 'manual'!")


class TestMainCliAndIntegrationsBugsR2(unittest.TestCase):
    """Verified Round 2 bugs in main.py, BackupManager, FrameworkLoader, answers_import, and ReCyF."""

    @unittest.expectedFailure
    def test_main_link_controls_ui_allows_custom_non_catalog_applications(self):
        """BUG (HIGH): main.link_controls_ui rejects any app not in find_example_application()."""
        mock_mgr = MagicMock()
        mock_mgr.test_connection.return_value = (True, "ok")
        mock_mgr.find_example_application.return_value = None
        mock_mgr.link_controls_for_application.return_value = {
            "scenarios_updated": 1, "existing_controls": 1, "planned_controls": 0,
        }
        main_cli.link_controls_ui(mock_mgr, target="App-Audit-Demo")
        mock_mgr.link_controls_for_application.assert_called_once_with("App-Audit-Demo")

    @unittest.expectedFailure
    def test_main_commit_controls_eta_only_does_not_force_commitment_state_committed(self):
        """BUG (HIGH): --commitment-state defaults to 'committed', so `--commit-controls App --eta 2026-06-01`
        unintentionally overwrites commitment_state to 'committed'."""
        with patch.object(sys, "argv", ["main.py", "--commit-controls", "MyApp", "--eta", "2026-06-01"]), \
             patch("main.ExamplesManager") as mock_mgr_cls, \
             patch("main.commit_design_controls_ui") as mock_commit_ui:
            mock_mgr_cls.return_value = MagicMock()
            main_cli.main()
        mock_commit_ui.assert_called_once()
        self.assertIsNone(mock_commit_ui.call_args.kwargs.get("commitment_state"))

    @unittest.expectedFailure
    def test_backup_restore_workspace_snapshot_normalizes_nested_fk_dicts_before_post(self):
        """BUG (CRITICAL): restore_workspace_snapshot POSTs raw GET dicts containing nested
        folder={'id': ..., 'str': ...} and read-only fields verbatim, failing DRF validation."""
        with tempfile.TemporaryDirectory() as tmpdir:
            bm = BackupManager(backup_dir=tmpdir)
            snap = Path(tmpdir) / "workspace_snapshot_nested.json"
            snap.write_text(json.dumps({
                "version": "1.0",
                "type": "workspace_snapshot",
                "created_at": "2026-01-01T00:00:00Z",
                "counts": {"perimeters": 1},
                "data": {
                    "perimeters": [{
                        "id": "old-p-1",
                        "name": "App-1",
                        "folder": {"id": "folder-uuid-1", "str": "Examples"},
                        "created_at": "2026-01-01T00:00:00Z",
                    }]
                },
            }), encoding="utf-8")

            posted_payloads = []

            def _fake_api(endpoint, method="GET", payload=None, **kwargs):
                posted_payloads.append(payload)
                return {"id": "new-p-1"}

            with patch("classes.integrations.backup.utils.get_return", side_effect=_fake_api):
                bm.restore_workspace_snapshot(snap)

            self.assertEqual(len(posted_payloads), 1)
            self.assertEqual(posted_payloads[0].get("folder"), "folder-uuid-1", f"Sent raw nested dict for folder: {posted_payloads[0]}")
            self.assertNotIn("created_at", posted_payloads[0])

    @unittest.expectedFailure
    def test_backup_restore_framework_snapshot_handles_null_perimeter_name_and_text_remap_rules(self):
        """BUG (HIGH): restore_framework_snapshot crashes with AttributeError when perimeter_name is None,
        and explicit remap_rules silently fail on non-choice text questions."""
        with tempfile.TemporaryDirectory() as tmpdir:
            bm = BackupManager(backup_dir=tmpdir)
            snap = Path(tmpdir) / "fw_snap_r2.json"
            snap.write_text(json.dumps({
                "type": "framework_answers_snapshot",
                "framework": {"name": "AppSec", "library_version": 80},
                "compliance_assessments": [{
                    "id": "ca-old",
                    "name": "Audit 1",
                    "perimeter_name": None,
                    "assessments": [{
                        "requirement_ref_id": "stakeholders",
                        "raw_answers": {"urn:old:q_old_contact": "alice@example.com"},
                        "answers_enriched": [{"question_urn": "urn:old:q_old_contact", "selected_text": "alice@example.com"}],
                    }],
                }],
            }), encoding="utf-8")

            live_ra = {
                "id": "ra-live",
                "requirement": {
                    "ref_id": "stakeholders",
                    "questions": {
                        "urn:new:q_primary_contact": {"type": "text", "text": "Primary business owner"},
                        "urn:new:q_other_contact": {"type": "text", "text": "Secondary owner"},
                    },
                },
            }
            # 1. Calling without compliance_assessment_id hits perimeter_name=None fallback -> crashes AttributeError
            with patch("classes.integrations.backup.utils.get_all_results", side_effect=[
                [{"id": "ca-other", "name": "Renamed Audit", "perimeter": {"id": "p-1", "str": "Examples/App1"}}],
            ]):
                res_nomatch = bm.restore_framework_snapshot(snap, dry_run=True)
            self.assertNotEqual(res_nomatch.get("status"), "success")

            # 2. Calling with explicit remap_rules on a non-choice text question fails to remap
            with patch("classes.integrations.backup.utils.get_all_results", side_effect=[
                [{"id": "ca-new", "name": "Renamed Audit", "perimeter": {"id": "p-1", "str": "Examples/App1"}}],
                [live_ra],
            ]):
                res = bm.restore_framework_snapshot(
                    snap,
                    compliance_assessment_id="ca-new",
                    dry_run=True,
                    remap_rules={"urn:old:q_old_contact": "urn:new:q_primary_contact"},
                )
        self.assertEqual(res["remapped_answers_count"], 1)
        self.assertEqual(res["unmapped_questions_count"], 0)

    @unittest.expectedFailure
    def test_backup_diff_framework_snapshots_detects_added_or_removed_assessments(self):
        """BUG (HIGH): diff_framework_snapshots ignores entire compliance assessments added or deleted
        between snapshots and returns has_differences=False."""
        with tempfile.TemporaryDirectory() as tmpdir:
            bm = BackupManager(backup_dir=tmpdir)
            snap_a = Path(tmpdir) / "a.json"
            snap_b = Path(tmpdir) / "b.json"
            base = {"type": "framework_answers_snapshot", "framework": {"name": "AppSec", "library_version": 81, "requirements": {}}}
            snap_a.write_text(json.dumps({**base, "compliance_assessments": [{"id": "ca-1", "name": "Audit 1", "assessments": []}]}), encoding="utf-8")
            snap_b.write_text(json.dumps({**base, "compliance_assessments": []}), encoding="utf-8")

            diff = bm.diff_framework_snapshots(snap_a, snap_b)
        self.assertTrue(diff["has_differences"], "Deleted compliance assessment went undetected!")

    @unittest.expectedFailure
    def test_framework_loader_raises_value_error_for_nonexistent_target_instead_of_uploading_default(self):
        """BUG (HIGH): FrameworkLoader.load_framework('nonexistent_xyz') falls back to ExamplesManager.resolve_framework_yaml_path
        which returns YML/newDPP.yml, silently uploading the default framework!"""
        mgr = ExamplesManager()
        loader = FrameworkLoader(backup_manager=MagicMock(), manager=mgr)
        with patch.object(loader, "find_stored_library", return_value=None), \
             patch.object(loader, "list_stored_libraries", return_value=[]), \
             patch.object(loader, "upload_local_framework") as mock_upload:
            with self.assertRaises(ValueError):
                loader.load_framework("nonexistent_framework_xyz", backup_first=False)
        mock_upload.assert_not_called()

    @unittest.expectedFailure
    def test_answers_import_resolve_choice_handles_null_add_score_and_non_compliant_without_compute_result(self):
        """BUG (HIGH): _resolve_choice_value crashes with TypeError when add_score is None, and
        resolves 'non-compliant' to 'Yes' (score 100) when compute_result is omitted."""
        q_null = {
            "type": "unique_choice",
            "choices": [
                {"urn": "c:no", "value": "No - missing", "add_score": None},
                {"urn": "c:yes", "value": "Yes - present", "add_score": None},
            ],
        }
        q_score_only = {
            "type": "unique_choice",
            "choices": [
                {"urn": "c:no", "value": "No - missing", "add_score": 0},
                {"urn": "c:yes", "value": "Yes - present", "add_score": 100},
            ],
        }
        val_null, _ = _resolve_choice_value(q_null, "compliant")
        val_nc, _ = _resolve_choice_value(q_score_only, "non-compliant")
        self.assertEqual(val_nc, "c:no", f"'non-compliant' resolved to {val_nc!r} instead of 'c:no'!")
        self.assertIsNotNone(val_null)

    @unittest.expectedFailure
    def test_answers_import_resolve_question_urn_prefers_more_specific_question_over_shorter_prefix(self):
        """BUG (HIGH): _resolve_question_urn bidirectional substring check matches shorter q1 instead of q2."""
        qs = {
            "urn:q1": {"text": "Does the application use SSO?"},
            "urn:q2": {"text": "Does the application use SSO for admin access?"},
        }
        matched = _resolve_question_urn(qs, "Does the application use SSO for admin access (privileged)?")
        self.assertEqual(matched, "urn:q2", f"Matched shorter q1 instead of q2: {matched}")

    @unittest.expectedFailure
    def test_recyf_provision_does_not_report_success_with_none_ids_when_api_fails(self):
        """BUG (HIGH): ReCyFDomainManager.provision_nis2_recyf_environment ignores failed POSTs and
        returns total_assets=10 with id=None entries."""
        mgr = ReCyFDomainManager(domain_name="NIS2 - FailTest")
        mock_dd = MagicMock(get_id_from_name=MagicMock(return_value="f-nis2"))
        mock_pd = MagicMock(perimeters=[])
        mock_ad = MagicMock(assets=[])

        with patch("classes.integrations.recyf_domain_manager.DomainDict", return_value=mock_dd), \
             patch("classes.integrations.recyf_domain_manager.PerimeterDict", return_value=mock_pd), \
             patch("classes.integrations.recyf_domain_manager.AssetDict", return_value=mock_ad), \
             patch("classes.integrations.recyf_domain_manager.utils.get_return", return_value={"error": 403, "details": "Forbidden"}):
            with self.assertRaises(RuntimeError):
                mgr.provision_nis2_recyf_environment()


if __name__ == "__main__":
    unittest.main()
