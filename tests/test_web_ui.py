"""Unit and integration tests for the CISO Assistant Web UI and REST API.

Tests cover:
- Dashboard and HTML rendering
- Deployment status and inventory endpoints
- Catalog and framework metadata endpoints
- Offline simulation studio (4x4 matrix and scenario calculations)
- Background Task Manager and log streaming (SSE)
- Provisioning, Audit Demo, Risk Generation, Control Linking, and Removal endpoints
- Backup creation, listing, inspection, download, upload, and deletion
- Pipeline execution and model import endpoints
"""

import io
import json
from pathlib import Path
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

try:
    from web.app import HAS_FLASK, TASK_MANAGER, BackgroundTaskManager, create_app
except ImportError:
    HAS_FLASK = False
    TASK_MANAGER = None
    BackgroundTaskManager = None
    create_app = None


class TestBackgroundTaskManager(unittest.TestCase):
    """Unit tests for BackgroundTaskManager FIFO queue, sequential execution, and state tracking."""

    def setUp(self):
        self.manager = BackgroundTaskManager(max_history=10, max_workers=1)

    def tearDown(self):
        self.manager.clear_queue()
        self.manager.stop()

    def test_queue_sequential_execution(self):
        """Verify that tasks in the FIFO queue execute strictly sequentially in order."""
        execution_order = []

        def job_one():
            execution_order.append("start_1")
            time.sleep(0.06)
            execution_order.append("end_1")
            return {"job": 1}

        def job_two():
            execution_order.append("start_2")
            time.sleep(0.03)
            execution_order.append("end_2")
            return {"job": 2}

        task_id_1 = self.manager.create_task("Seq Job 1", job_one)
        task_id_2 = self.manager.create_task("Seq Job 2", job_two)

        # Immediate queue status verification
        q_status = self.manager.get_queue_status()
        self.assertIn("active_task", q_status)
        self.assertIn("queue_length", q_status)
        self.assertEqual(q_status["max_workers"], 1)

        # Wait for both tasks to complete
        for _ in range(100):
            time.sleep(0.02)
            t1 = self.manager.get_task(task_id_1)
            t2 = self.manager.get_task(task_id_2)
            if t1 and t1["status"] in ("completed", "failed") and t2 and t2["status"] in ("completed", "failed"):
                break

        t1 = self.manager.get_task(task_id_1)
        t2 = self.manager.get_task(task_id_2)
        self.assertEqual(t1["status"], "completed")
        self.assertEqual(t2["status"], "completed")
        self.assertEqual(t1["result"], {"job": 1})
        self.assertEqual(t2["result"], {"job": 2})

        # Ensure Job 1 completed before Job 2 started
        self.assertEqual(execution_order, ["start_1", "end_1", "start_2", "end_2"])

    def test_queue_position_and_clear(self):
        """Verify queue position calculation and queue clearing."""
        blocker_started = threading.Event()
        release_blocker = threading.Event()

        def blocking_job():
            blocker_started.set()
            release_blocker.wait(timeout=2.0)
            return "blocker_done"

        def queued_job_a():
            return "a_done"

        def queued_job_b():
            return "b_done"

        # Start blocking task
        t_block = self.manager.create_task("Blocking Job", blocking_job)
        self.assertTrue(blocker_started.wait(timeout=1.0))

        # Enqueue two more tasks while blocker is executing
        t_a = self.manager.create_task("Queued Job A", queued_job_a)
        t_b = self.manager.create_task("Queued Job B", queued_job_b)

        # Check queue positions
        self.assertEqual(self.manager.get_queue_position(t_block), 0)
        self.assertEqual(self.manager.get_queue_position(t_a), 1)
        self.assertEqual(self.manager.get_queue_position(t_b), 2)

        # Check queue length
        status = self.manager.get_queue_status()
        self.assertEqual(status["queue_length"], 2)
        self.assertEqual(len(status["queued_tasks"]), 2)

        # Clear remaining queued tasks
        cleared_count = self.manager.clear_queue()
        self.assertEqual(cleared_count, 2)

        task_a_info = self.manager.get_task(t_a)
        self.assertEqual(task_a_info["status"], "cancelled")

        # Release the blocking job so it finishes cleanly
        release_blocker.set()
        for _ in range(50):
            time.sleep(0.02)
            if self.manager.get_task(t_block)["status"] == "completed":
                break
        self.assertEqual(self.manager.get_task(t_block)["status"], "completed")


@unittest.skipUnless(HAS_FLASK, "Flask is not installed in the test environment")
class TestWebUI(unittest.TestCase):
    """Test suite for the Web UI and REST API."""

    def setUp(self):
        if TASK_MANAGER:
            TASK_MANAGER.clear_queue()
        self.app = create_app({"TESTING": True})
        self.client = self.app.test_client()

    def tearDown(self):
        if TASK_MANAGER:
            TASK_MANAGER.clear_queue()

    def test_index_route(self):
        """Test GET / renders the main HTML interface."""
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        html = response.get_data(as_text=True)
        self.assertIn("CISO Assistant", html)
        self.assertIn("Dashboard & Inventory", html)
        self.assertIn("Domains & Folders", html)
        self.assertIn("domain-filter", html)
        self.assertIn("Offline Simulation Studio", html)
        self.assertIn("Disaster Recovery & Backups", html)
        self.assertIn('const API_PREFIX = "";', html)

    def test_index_route_forwarded_prefix(self):
        """Test GET / honors valid X-Forwarded-Prefix (enforcing session auth when proxied) and ignores unsafe values."""
        # Unauthenticated proxied request redirects to CISO Assistant login (works for local & Entra ID SSO)
        unauth = self.client.get("/", headers={"X-Forwarded-Prefix": "/orchestrator/"})
        self.assertEqual(unauth.status_code, 302)
        self.assertEqual(unauth.headers["Location"], "/login?next=%2Forchestrator%2F")

        # Authenticated proxied request renders UI with injected API_PREFIX
        from classes import utils as _utils
        mock_ctx = _utils.AuthContext(
            token="valid-knox-token",
            user_id="u-admin-1",
            email="admin@company.com",
            display_name="Admin User",
            is_admin=True,
            is_sso=True,
            auth_source="cookie",
        )
        with patch("classes.utils.validate_user_token", return_value=("ok", mock_ctx)):
            self.client.set_cookie("token", "valid-knox-token")
            response = self.client.get("/", headers={"X-Forwarded-Prefix": "/orchestrator/"})
            self.assertEqual(response.status_code, 200)
            html = response.get_data(as_text=True)
            self.assertIn('const API_PREFIX = "/orchestrator";', html)
            self.assertIn("Entra ID SSO", html)
            self.assertIn("Admin User", html)
            self.client.delete_cookie("token")

        unsafe = self.client.get("/", headers={"X-Forwarded-Prefix": "//evil.example"})
        self.assertEqual(unsafe.status_code, 200)
        self.assertIn('const API_PREFIX = "";', unsafe.get_data(as_text=True))

    def test_status_endpoint(self):
        """Test GET /api/status returns connected state and summary."""
        response = self.client.get("/api/status")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("connected", data)
        self.assertIn("applications", data)
        self.assertIn("domains", data)
        self.assertIn("summary", data)
        self.assertIn("installed_frameworks", data)
        self.assertIn("available_frameworks", data)
        self.assertIn("catalog_frameworks", data)
        self.assertIn("total_catalog", data["summary"])
        self.assertIn("total_domains", data["summary"])

    def test_domains_endpoint(self):
        """Test GET and POST /api/domains."""
        # GET domains
        response = self.client.get("/api/domains")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("domains", data)

        # POST domain (validation error if empty name)
        err_res = self.client.post("/api/domains", json={"name": ""})
        self.assertEqual(err_res.status_code, 400)

        # POST domain (valid creation task)
        with patch("classes.examples_manager.ExamplesManager.create_domain") as mock_create:
            mock_create.return_value = {"id": "dom-123", "name": "IT-Ops"}
            ok_res = self.client.post("/api/domains", json={"name": "IT-Ops", "description": "IT Domain"})
            self.assertEqual(ok_res.status_code, 200)
            ok_data = ok_res.get_json()
            self.assertIn("task_id", ok_data)
            task_id = ok_data["task_id"]
            for _ in range(100):
                time.sleep(0.02)
                task = TASK_MANAGER.get_task(task_id)
                if task and task["status"] in ("completed", "failed"):
                    break
            self.assertEqual(task["status"], "completed")
            mock_create.assert_called_once_with(
                name="IT-Ops",
                description="IT Domain",
                parent_folder_id=None,
                create_iam_groups=True,
            )

    def test_catalog_endpoint(self):
        """Test GET /api/catalog returns pre-configured application profiles."""
        response = self.client.get("/api/catalog")
        self.assertEqual(response.status_code, 200)
        catalog = response.get_json()
        self.assertIsInstance(catalog, list)
        self.assertGreaterEqual(len(catalog), 8)
        names = [app["name"] for app in catalog]
        self.assertIn("App-Secure-Core", names)
        self.assertIn("App-Vulnerable-Portal", names)

    def test_frameworks_endpoint(self):
        """Test GET /api/frameworks returns installed and catalog frameworks."""
        response = self.client.get("/api/frameworks")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("installed", data)
        self.assertIn("catalog", data)
        self.assertIn("available", data)
        cat_refs = [f["ref_id"] for f in data["catalog"]]
        self.assertIn("mls", cat_refs)
        self.assertIn("vendor-due-diligence", cat_refs)

    def test_offline_simulation_all(self):
        """Test GET /api/offline-simulation evaluates all profiles offline."""
        response = self.client.get("/api/offline-simulation")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("applications", data)
        self.assertIn("matrix_counts", data)
        self.assertGreaterEqual(len(data["applications"]), 8)

        # Verify 4x4 matrix grid has valid keys
        self.assertIn("1_1", data["matrix_counts"])
        self.assertIn("4_4", data["matrix_counts"])

        # Check App-Secure-Core evaluation
        secure_core = next(a for a in data["applications"] if a["name"] == "App-Secure-Core")
        self.assertEqual(secure_core["confidentiality_impact"], 4)
        self.assertEqual(secure_core["availability_impact"], 4)
        self.assertGreater(len(secure_core["scenarios"]), 0)

    def test_offline_simulation_single_app(self):
        """Test GET /api/offline-simulation?app_id=app_vulnerable_portal evaluates a single profile."""
        response = self.client.get("/api/offline-simulation?app_id=app_vulnerable_portal")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertEqual(len(data["applications"]), 1)
        self.assertEqual(data["applications"][0]["name"], "App-Vulnerable-Portal")

    def test_task_manager_execution(self):
        """Test BackgroundTaskManager lifecycle, log capture, and completion."""
        def dummy_job():
            print("Starting dummy execution")
            time.sleep(0.05)
            print("Finishing dummy execution")
            return {"dummy": "done"}

        task_id = TASK_MANAGER.create_task("Test Dummy Job", dummy_job)
        self.assertTrue(task_id.startswith("task_"))

        # Wait for task to finish
        for _ in range(50):
            time.sleep(0.02)
            task = TASK_MANAGER.get_task(task_id)
            if task and task["status"] in ("completed", "failed"):
                break

        task = TASK_MANAGER.get_task(task_id)
        self.assertIsNotNone(task)
        self.assertEqual(task["status"], "completed")
        self.assertEqual(task["result"], {"dummy": "done"})

        # Check logs captured stdout
        log_text = "\n".join(task["logs"])
        self.assertIn("Starting dummy execution", log_text)
        self.assertIn("Finishing dummy execution", log_text)

        # Check API endpoint for task
        resp = self.client.get(f"/api/tasks/{task_id}")
        self.assertEqual(resp.status_code, 200)
        t_data = resp.get_json()
        self.assertEqual(t_data["id"], task_id)
        self.assertEqual(t_data["status"], "completed")

    def test_task_manager_queue_sequential_execution(self):
        """Test BackgroundTaskManager FIFO queue ensures sequential task execution."""
        execution_order = []

        def job_one():
            execution_order.append("start_1")
            time.sleep(0.08)
            execution_order.append("end_1")
            return {"job": 1}

        def job_two():
            execution_order.append("start_2")
            time.sleep(0.04)
            execution_order.append("end_2")
            return {"job": 2}

        task_id_1 = TASK_MANAGER.create_task("Sequential Job 1", job_one)
        task_id_2 = TASK_MANAGER.create_task("Sequential Job 2", job_two)

        # Check queue status immediately after queuing both
        q_status = TASK_MANAGER.get_queue_status()
        self.assertIn("active_task", q_status)
        self.assertIn("queue_length", q_status)

        # Wait for both tasks to complete
        for _ in range(100):
            time.sleep(0.02)
            t1 = TASK_MANAGER.get_task(task_id_1)
            t2 = TASK_MANAGER.get_task(task_id_2)
            if t1 and t1["status"] in ("completed", "failed") and t2 and t2["status"] in ("completed", "failed"):
                break

        t1 = TASK_MANAGER.get_task(task_id_1)
        t2 = TASK_MANAGER.get_task(task_id_2)
        self.assertEqual(t1["status"], "completed")
        self.assertEqual(t2["status"], "completed")
        self.assertEqual(t1["result"], {"job": 1})
        self.assertEqual(t2["result"], {"job": 2})

        # Verify sequential ordering: job 1 must finish before job 2 starts
        self.assertEqual(execution_order, ["start_1", "end_1", "start_2", "end_2"])

    def test_api_queue_endpoint_and_clear(self):
        """Test GET /api/queue and POST /api/queue/clear endpoints."""
        # GET queue status
        resp = self.client.get("/api/queue")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertIn("queue_length", data)
        self.assertIn("queued_tasks", data)
        self.assertIn("max_workers", data)
        self.assertEqual(data["max_workers"], 1)

        # POST clear queue
        clear_resp = self.client.post("/api/queue/clear")
        self.assertEqual(clear_resp.status_code, 200)
        clear_data = clear_resp.get_json()
        self.assertIn("cleared", clear_data)
        self.assertIn("message", clear_data)

    @patch("classes.examples_manager.ExamplesManager.find_target_framework")
    @patch("classes.examples_manager.ExamplesManager.create_example_application")
    def test_provision_app_endpoint(self, mock_create, mock_fw):
        """Test POST /api/provision/app launches provisioning task."""
        mock_fw.return_value = MagicMock(get_name=lambda: "MLS")
        mock_create.return_value = {
            "app_name": "App-Secure-Core",
            "perimeter_id": "p-123",
            "compliance_assessment_name": "Audit",
            "answers_updated": 5,
            "scenarios_created": 3,
        }

        response = self.client.post(
            "/api/provision/app",
            data=json.dumps({"app_id": "app_secure_core"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("task_id", data)

        # Wait for task completion
        task_id = data["task_id"]
        for _ in range(100):
            time.sleep(0.02)
            task = TASK_MANAGER.get_task(task_id)
            if task and task["status"] in ("completed", "failed"):
                break

        self.assertEqual(task["status"], "completed")
        mock_create.assert_called_once()

    @patch("classes.examples_manager.ExamplesManager.find_target_framework")
    @patch("classes.examples_manager.ExamplesManager.get_installed_frameworks")
    @patch("classes.examples_manager.ExamplesManager.create_application_for_audit")
    def test_audit_demo_endpoint(self, mock_create_audit, mock_get_inst, mock_find_fw):
        """Test POST /api/audit-demo launches unanswered audit creation task with framework validation."""
        mock_create_audit.return_value = {
            "app_name": "App-Test-Demo",
            "user_email": "test@demo.com",
            "perimeter_id": "p-test",
            "compliance_assessment_name": "Audit Demo",
        }
        mock_get_inst.return_value = [{"id": "fw-1", "name": "Multi-level DPP", "ref_id": "mls"}]
        mock_find_fw.return_value = MagicMock(get_name=lambda: "Multi-level DPP")

        # Invalid email validation
        bad_resp = self.client.post(
            "/api/audit-demo",
            data=json.dumps({"user_email": "invalid"}),
            content_type="application/json",
        )
        self.assertEqual(bad_resp.status_code, 400)

        # Rejection when no frameworks are installed in CISO Assistant
        mock_get_inst.return_value = []
        no_fw_resp = self.client.post(
            "/api/audit-demo",
            data=json.dumps({"app_name": "App-Test-Demo", "user_email": "test@demo.com"}),
            content_type="application/json",
        )
        self.assertEqual(no_fw_resp.status_code, 400)
        self.assertIn("No compliance frameworks are currently installed", no_fw_resp.get_json()["error"])

        # Rejection when requested framework is not installed in CISO Assistant
        mock_get_inst.return_value = [{"id": "fw-1", "name": "Multi-level DPP", "ref_id": "mls"}]
        mock_find_fw.return_value = None
        missing_fw_resp = self.client.post(
            "/api/audit-demo",
            data=json.dumps({"app_name": "App-Test-Demo", "user_email": "test@demo.com", "framework": "uninstalled-fw"}),
            content_type="application/json",
        )
        self.assertEqual(missing_fw_resp.status_code, 400)
        self.assertIn("Framework 'uninstalled-fw' is not installed", missing_fw_resp.get_json()["error"])

        # Valid submission with installed framework
        mock_find_fw.return_value = MagicMock(get_name=lambda: "Multi-level DPP")
        response = self.client.post(
            "/api/audit-demo",
            data=json.dumps({
                "app_name": "App-Test-Demo",
                "user_email": "test@demo.com",
                "first_name": "Tester",
                "last_name": "User",
                "framework": "mls",
            }),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("task_id", data)

        task_id = data["task_id"]
        for _ in range(50):
            time.sleep(0.02)
            task = TASK_MANAGER.get_task(task_id)
            if task and task["status"] in ("completed", "failed"):
                break

        self.assertEqual(task["status"], "completed")
        mock_create_audit.assert_called_once()

    def test_framework_implementation_groups_endpoint(self):
        """Test GET /api/frameworks/<ref_id>/implementation-groups returns framework groups."""
        mock_dep_info = {
            "all_groups": [
                {"name": "Application information", "ref_id": "baseline", "default_selected": True},
                {"name": "Custom applications", "ref_id": "custom_app", "default_selected": False},
            ],
            "always_selectable_groups": ["baseline"],
            "hidden_groups": [],
            "triggered_groups": ["custom_app"],
            "visible_groups": ["baseline", "custom_app"],
            "dependency_map": {},
            "summary": {"total_groups": 2, "visible_count": 2},
        }
        with patch("classes.examples_manager.ExamplesManager.determine_implementation_groups_triggered_by_others", return_value=mock_dep_info) as mock_dep:
            resp = self.client.get("/api/frameworks/mls/implementation-groups")
            self.assertEqual(resp.status_code, 200)
            data = resp.get_json()
            self.assertEqual(data["framework"], "mls")
            self.assertEqual(len(data["implementation_groups"]), 2)
            self.assertEqual(data["implementation_groups"][0]["ref_id"], "baseline")
            mock_dep.assert_called_once_with("mls")

    @patch("classes.examples_manager.ExamplesManager.find_target_framework")
    @patch("classes.examples_manager.ExamplesManager.get_installed_frameworks")
    @patch("classes.examples_manager.ExamplesManager.create_application_for_audit")
    def test_audit_demo_endpoint_with_implementation_groups(self, mock_create_audit, mock_get_inst, mock_find_fw):
        """Test POST /api/audit-demo forwards explicit implementation_groups to manager."""
        mock_get_inst.return_value = [{"id": "fw-1", "name": "Multi-level DPP", "ref_id": "mls"}]
        mock_find_fw.return_value = MagicMock(get_name=lambda: "Multi-level DPP")
        mock_create_audit.return_value = {
            "app_name": "App-Test-IG",
            "user_email": "test@demo.com",
            "selected_implementation_groups": ["Application information", "Custom applications"],
        }

        response = self.client.post(
            "/api/audit-demo",
            data=json.dumps({
                "app_name": "App-Test-IG",
                "user_email": "test@demo.com",
                "framework": "mls",
                "implementation_groups": ["baseline", "custom_app"],
            }),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        task_id = data["task_id"]

        for _ in range(50):
            time.sleep(0.02)
            task = TASK_MANAGER.get_task(task_id)
            if task and task["status"] in ("completed", "failed"):
                break

        self.assertEqual(task["status"], "completed")
        mock_create_audit.assert_called_once()
        kwargs = mock_create_audit.call_args[1]
        self.assertEqual(kwargs.get("implementation_groups"), ["baseline", "custom_app"])

    def test_audit_implementation_groups_endpoints(self):
        """Test GET and POST /api/audits/<app_name>/implementation-groups for inspecting and updating groups."""
        mock_info = {
            "app_name": "App-Audit-Demo",
            "compliance_assessment_id": "ca-1",
            "selected_implementation_groups": ["Application information"],
            "available_implementation_groups": [
                {"name": "Application information", "ref_id": "baseline"},
                {"name": "Custom applications", "ref_id": "custom_app"},
            ],
        }

        # GET implementation groups
        with patch("classes.examples_manager.ExamplesManager.get_audit_implementation_groups", return_value=mock_info):
            resp = self.client.get("/api/audits/App-Audit-Demo/implementation-groups")
            self.assertEqual(resp.status_code, 200)
            data = resp.get_json()
            self.assertEqual(data["app_name"], "App-Audit-Demo")
            self.assertEqual(data["selected_implementation_groups"], ["Application information"])

        # POST invalid groups (not a list)
        bad_resp = self.client.post(
            "/api/audits/App-Audit-Demo/implementation-groups",
            data=json.dumps({"groups": "not-a-list"}),
            content_type="application/json",
        )
        self.assertEqual(bad_resp.status_code, 400)

        # POST replace mode
        updated_info_replace = dict(mock_info, selected_implementation_groups=["Custom applications"])
        with patch("classes.examples_manager.ExamplesManager.select_audit_implementation_groups", return_value=updated_info_replace) as mock_select:
            rep_resp = self.client.post(
                "/api/audits/App-Audit-Demo/implementation-groups",
                data=json.dumps({"groups": ["custom_app"], "mode": "replace"}),
                content_type="application/json",
            )
            self.assertEqual(rep_resp.status_code, 200)
            mock_select.assert_called_once_with("App-Audit-Demo", groups=["custom_app"], mode="replace")

        # POST add mode
        updated_info_add = dict(mock_info, selected_implementation_groups=["Application information", "Custom applications"])
        with patch("classes.examples_manager.ExamplesManager.select_audit_implementation_groups", return_value=updated_info_add) as mock_add:
            add_resp = self.client.post(
                "/api/audits/App-Audit-Demo/implementation-groups",
                data=json.dumps({"groups": ["custom_app"], "mode": "add"}),
                content_type="application/json",
            )
            self.assertEqual(add_resp.status_code, 200)
            mock_add.assert_called_once_with("App-Audit-Demo", groups=["custom_app"], mode="add")

    def test_audit_assign_implementation_groups_endpoint(self):
        """Test POST /api/audits/<app_name>/assign-implementation-groups."""
        mock_res = {
            "app_name": "App-Audit-Demo",
            "compliance_assessment_id": "ca-1",
            "assignment_id": "asgn-10",
            "status": "in_progress",
            "assignment_status": "in_progress",
            "assigned_user": "dev@company.local",
            "assignee_email": "dev@company.local",
            "assigned_groups": ["Custom applications"],
            "assigned_requirements_count": 5,
        }

        # Invalid groups (empty or not list)
        bad_resp = self.client.post(
            "/api/audits/App-Audit-Demo/assign-implementation-groups",
            data=json.dumps({"groups": "not-a-list"}),
            content_type="application/json",
        )
        self.assertEqual(bad_resp.status_code, 400)

        with patch("classes.examples_manager.ExamplesManager.assign_audit_implementation_groups", return_value=mock_res) as mock_assign:
            resp = self.client.post(
                "/api/audits/App-Audit-Demo/assign-implementation-groups",
                data=json.dumps({
                    "groups": ["custom_app"],
                    "user_email": "dev@company.local",
                    "first_name": "Dev",
                    "last_name": "Lead",
                    "start": True,
                }),
                content_type="application/json",
            )
            self.assertEqual(resp.status_code, 200)
            data = resp.get_json()
            self.assertTrue(data["success"])
            self.assertEqual(data["data"]["assignment_id"], "asgn-10")
            mock_assign.assert_called_once_with(
                "App-Audit-Demo",
                groups=["custom_app"],
                user_email="dev@company.local",
                first_name="Dev",
                last_name="Lead",
                start=True,
            )

    def test_audit_assign_implementation_groups_multiple_endpoint(self):
        """Test POST /api/audits/<app_name>/assign-implementation-groups with multiple assignments."""
        mock_res_1 = {
            "app_name": "App-Audit-Demo",
            "compliance_assessment_id": "ca-1",
            "assignment_id": "asgn-1",
            "status": "in_progress",
            "assigned_user": "dev@company.local",
            "assigned_requirements_count": 5,
        }
        mock_res_2 = {
            "app_name": "App-Audit-Demo",
            "compliance_assessment_id": "ca-1",
            "assignment_id": "asgn-2",
            "status": "in_progress",
            "assigned_user": "toto@redoute.fr",
            "assigned_requirements_count": 8,
        }

        with patch("classes.examples_manager.ExamplesManager.assign_audit_implementation_groups", side_effect=[mock_res_1, mock_res_2]) as mock_assign:
            resp = self.client.post(
                "/api/audits/App-Audit-Demo/assign-implementation-groups",
                data=json.dumps({
                    "assignments": [
                        {
                            "groups": ["custom_app"],
                            "user_email": "dev@company.local",
                        },
                        {
                            "groups": ["saas_app"],
                            "user_email": "toto@redoute.fr",
                        },
                    ],
                    "start": True,
                }),
                content_type="application/json",
            )
            self.assertEqual(resp.status_code, 200)
            data = resp.get_json()
            self.assertTrue(data["success"])
            self.assertEqual(data["data"]["assignments_count"], 2)
            self.assertEqual(data["data"]["assigned_requirements_count"], 13)
            self.assertIn("dev@company.local", data["data"]["assigned_users"])
            self.assertIn("toto@redoute.fr", data["data"]["assigned_users"])
            self.assertEqual(mock_assign.call_count, 2)

    @patch("classes.examples_manager.ExamplesManager.generate_controls_and_risks_for_application")
    def test_generate_risks_endpoint(self, mock_gen):
        """Test POST /api/generate-risks launches calculation task."""
        mock_gen.return_value = {
            "app_name": "App-Secure-Core",
            "applied_controls_count": 5,
            "scenarios_created": 3,
            "findings_count": 0,
        }

        response = self.client.post(
            "/api/generate-risks",
            data=json.dumps({
                "app_name": "App-Secure-Core",
                "answers_source": "live",
            }),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("task_id", data)

        task_id = data["task_id"]
        for _ in range(50):
            time.sleep(0.02)
            task = TASK_MANAGER.get_task(task_id)
            if task and task["status"] in ("completed", "failed"):
                break

        self.assertEqual(task["status"], "completed")
        mock_gen.assert_called_once()

    def test_generate_controls_and_risks_signature_compatibility(self):
        """Verify ExamplesManager.generate_controls_and_risks_for_application accepts both app_name and app_id_or_name."""
        from classes.examples_manager import ExamplesManager
        manager = ExamplesManager()
        mock_ca = MagicMock()
        mock_ca.get_id.return_value = "ca1"
        mock_ca.get_name.return_value = "Audit Demo in App-Audit-Demo"
        mock_ca.get_perimeter_id.return_value = "p1"
        mock_ca.get_framework_id.return_value = "fw1"

        mock_req_assessment = MagicMock()
        mock_req_assessment.get_compliance_assessment_id.return_value = "ca1"
        mock_req_assessment.has_selected_answer.return_value = True
        mock_req_assessment.is_unassessed_result.return_value = False

        mock_risk_assessment = MagicMock()
        mock_risk_assessment.get_id.return_value = "ra1"
        mock_risk_assessment.get_name.return_value = "Risk Assessment on App-Audit-Demo"
        mock_risk_assessment.json_object = {"perimeter": "p1"}

        with patch.object(manager, "_init_data") as mock_init, \
             patch.object(manager, "find_target_risk_matrix", return_value="rm1"), \
             patch("tests.test_application_scenarios.ApplicationRiskSimulator") as mock_sim:
            mock_init.return_value = {
                "perimeter_dict": MagicMock(get_id_from_name=lambda n: "p1", get_owner_id_from_perimeter_id=lambda p: "u1"),
                "asset_dict": MagicMock(get_asset_id_from_perimeter_name=lambda n: "a1"),
                "compliance_assessment_dict": MagicMock(
                    get_id_from_perimeter_id=lambda p: "ca1",
                    get_compliance_assessments=lambda: {"ca1": mock_ca},
                    get_assessment=lambda i: MagicMock(get_answered_count=lambda: 5, get_requirement_assessments=lambda: [mock_req_assessment]),
                    requirement_assessments=MagicMock(get_requirement_assessments=lambda: {"ra1": mock_req_assessment}),
                ),
                "applied_control_dict": MagicMock(get_controls=lambda: {}),
                "reference_control_dict": MagicMock(),
                "risk_assessment_dict": MagicMock(
                    get_id_from_perimeter_id=lambda p: "ra1",
                    get_risk_assessments=lambda: {"ra1": mock_risk_assessment},
                    create_risk_assessments=lambda *a, **kw: {"id": "ra1"},
                ),
                "risk_scenario_dict": MagicMock(get_risk_scenarios=lambda: {}),
                "framework_dict": MagicMock(),
                "framework_file": MagicMock(),
                "risk_matrix_dict": MagicMock(),
            }
            # Test calling with app_name keyword argument
            mock_sim.return_value.evaluate_application.return_value = {"scenarios": {}}
            res = manager.generate_controls_and_risks_for_application(
                app_name="App-Audit-Demo",
            )
            self.assertEqual(res["app_name"], "App-Audit-Demo")

    @patch("classes.examples_manager.ExamplesManager.link_all_controls_to_risk_scenarios")
    def test_link_controls_endpoint(self, mock_link):
        """Test POST /api/link-controls launches control linking task."""
        mock_link.return_value = [{"app_name": "App-Secure-Core", "scenarios_updated": 3}]

        response = self.client.post(
            "/api/link-controls",
            data=json.dumps({"target": "all"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("task_id", data)

        task_id = data["task_id"]
        for _ in range(100):
            time.sleep(0.02)
            task = TASK_MANAGER.get_task(task_id)
            if task and task["status"] in ("completed", "failed"):
                break
        self.assertEqual(task["status"], "completed")
        mock_link.assert_called_once()

    @patch("classes.examples_manager.ExamplesManager.remove_example_application")
    def test_remove_endpoint(self, mock_remove):
        """Test POST /api/remove launches application removal task."""
        mock_remove.return_value = {"perimeters_deleted": 1, "assets_deleted": 1}

        response = self.client.post(
            "/api/remove",
            data=json.dumps({"target": "App-Secure-Core"}),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("task_id", data)

        task_id = data["task_id"]
        for _ in range(100):
            time.sleep(0.02)
            task = TASK_MANAGER.get_task(task_id)
            if task and task["status"] in ("completed", "failed"):
                break
        self.assertEqual(task["status"], "completed")
        mock_remove.assert_called_once()

    def test_backups_list_and_actions(self):
        """Test backup listing, creation, and inspection."""
        resp = self.client.get("/api/backups")
        self.assertEqual(resp.status_code, 200)
        self.assertIsInstance(resp.get_json(), list)

        # Test upload endpoint with dummy json
        dummy_content = b'{"type": "workspace_snapshot", "data": {}, "counts": {"domains": 1}}'
        data = {
            "file": (io.BytesIO(dummy_content), "workspace_snapshot_test.json"),
        }
        up_resp = self.client.post("/api/backups/upload", data=data, content_type="multipart/form-data")
        self.assertEqual(up_resp.status_code, 200)
        up_data = up_resp.get_json()
        self.assertIn("stat", up_data)
        filename = up_data["stat"]["filename"]

        # Test inspect
        inspect_resp = self.client.get(f"/api/backups/inspect/{filename}")
        self.assertEqual(inspect_resp.status_code, 200)
        stat = inspect_resp.get_json()
        self.assertEqual(stat["filename"], filename)
        self.assertEqual(stat["type"], "workspace_snapshot")

        # Test download
        down_resp = self.client.get(f"/api/backups/download/{filename}")
        self.assertEqual(down_resp.status_code, 200)
        self.assertEqual(down_resp.data, dummy_content)

        # Test delete
        del_resp = self.client.delete(f"/api/backups/{filename}")
        self.assertEqual(del_resp.status_code, 200)

    @patch("web.app.import_department_external_entity_model")
    def test_model_import_endpoint(self, mock_import):
        """Test POST /api/model-import launches YAML import task."""
        mock_import.return_value = {
            "domains_processed": 2,
            "entities_processed": 4,
            "representative_links_created": 3,
            "entity_assessments_created": 0,
            "issues": [],
        }

        response = self.client.post(
            "/api/model-import",
            data=json.dumps({
                "yaml_path": "YML/sample_entity_assessment_model.yml",
                "create_assessments": False,
            }),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("task_id", data)

        task_id = data["task_id"]
        for _ in range(100):
            time.sleep(0.02)
            task = TASK_MANAGER.get_task(task_id)
            if task and task["status"] in ("completed", "failed"):
                break
        self.assertEqual(task["status"], "completed")
        mock_import.assert_called_once()

    def test_framework_snapshots_list_endpoint(self):
        """Test GET /api/framework-snapshots returns list of framework snapshots."""
        mock_snaps = [
            {"filename": "framework_appsec_v35.json", "type": "framework_snapshot", "details": {"framework_version": 35}},
            {"filename": "workspace_snap.json", "type": "workspace_snapshot"},
        ]
        with patch("classes.examples_manager.ExamplesManager.list_backups", return_value=mock_snaps):
            response = self.client.get("/api/framework-snapshots")
            self.assertEqual(response.status_code, 200)
            data = response.get_json()
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0]["filename"], "framework_appsec_v35.json")

    def test_framework_snapshot_create_endpoint(self):
        """Test POST /api/framework-snapshots/create initiates background task."""
        mock_stat = {"filename": "snap.json", "size_formatted": "10 KB", "sha256": "abc"}
        with patch("classes.examples_manager.ExamplesManager.create_framework_snapshot", return_value=Path("/tmp/snap.json")), \
             patch("classes.examples_manager.ExamplesManager.inspect_backup", return_value=mock_stat):
            response = self.client.post(
                "/api/framework-snapshots/create",
                data=json.dumps({"framework_id": "appsec", "notes": "Test"}),
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 200)
            data = response.get_json()
            self.assertIn("task_id", data)
            task_id = data["task_id"]
            for _ in range(100):
                time.sleep(0.02)
                task = TASK_MANAGER.get_task(task_id)
                if task and task["status"] in ("completed", "failed"):
                    break
            self.assertEqual(task["status"], "completed")

    def test_framework_snapshot_diff_endpoint(self):
        """Test POST /api/framework-snapshots/diff returns comparison results."""
        mock_diff = {
            "source_a": "snap_a.json",
            "source_b": "live",
            "version_transition": "v35 -> v35",
            "has_differences": False,
        }
        with patch("pathlib.Path.exists", return_value=True), \
             patch("classes.examples_manager.ExamplesManager.diff_framework_snapshots", return_value=mock_diff):
            response = self.client.post(
                "/api/framework-snapshots/diff",
                data=json.dumps({"snapshot_a": "snap_a.json", "snapshot_b": "live"}),
                content_type="application/json",
            )
            self.assertEqual(response.status_code, 200)
            data = response.get_json()
            self.assertEqual(data["version_transition"], "v35 -> v35")
            self.assertFalse(data["has_differences"])

    def test_existing_apps_endpoint_and_audit_creation_for_existing_app(self):
        """Verify GET /api/existing-apps and POST /api/audits/existing-app endpoints."""
        mock_mgr = MagicMock()
        mock_mgr.folder_name = "Examples"
        mock_mgr.list_existing_applications.return_value = [
            {
                "name": "Existing-Core-ERP",
                "domain_id": "dom-fin",
                "domain_name": "Finance",
                "perimeter_id": "perim-1",
                "asset_id": "asset-1",
                "entity_id": None,
                "existing_audits": [],
                "has_audit": False,
                "is_pre_production": False,
            }
        ]
        mock_mgr.get_installed_frameworks.return_value = [
            {"id": "fw-1", "name": "AppSec", "ref_id": "appsec"}
        ]
        mock_mgr.find_target_framework.return_value = MagicMock(
            get_name=MagicMock(return_value="AppSec"),
            json_object={"ref_id": "appsec"},
        )
        mock_mgr.create_application_for_audit.return_value = {
            "app_name": "Existing-Core-ERP",
            "reused_existing_app": True,
            "audit_created": True,
            "domain_name": "Finance",
            "user_email": "auditor@example.com",
            "perimeter_id": "perim-1",
            "compliance_assessment_name": "Existing-Core-ERP - AppSec 2026",
            "assignment_id": "asgn-1",
        }
        client = create_app({"TESTING": True}, manager=mock_mgr).test_client()

        res_list = client.get("/api/existing-apps")
        self.assertEqual(res_list.status_code, 200)
        apps = res_list.get_json()["applications"]
        self.assertEqual(len(apps), 1)
        self.assertEqual(apps[0]["name"], "Existing-Core-ERP")

        # Missing app_name on /api/audits/existing-app returns 400
        res_bad = client.post(
            "/api/audits/existing-app",
            json={"user_email": "auditor@example.com", "framework": "appsec"},
        )
        self.assertEqual(res_bad.status_code, 400)

        # Valid request creates task and forwards existing_app, audit_name, create_new_audit
        res_ok = client.post(
            "/api/audits/existing-app",
            json={
                "app_name": "Existing-Core-ERP",
                "user_email": "auditor@example.com",
                "framework": "appsec",
                "audit_name": "Existing-Core-ERP - AppSec 2026",
                "create_new_audit": True,
            },
        )
        self.assertEqual(res_ok.status_code, 200)
        task_id = res_ok.get_json()["task_id"]

        for _ in range(30):
            t_res = client.get(f"/api/tasks/{task_id}").get_json()
            if t_res["status"] in ("completed", "failed"):
                break
            time.sleep(0.05)

        self.assertEqual(t_res["status"], "completed")
        mock_mgr.create_application_for_audit.assert_called_once()
        call_kwargs = mock_mgr.create_application_for_audit.call_args.kwargs
        self.assertEqual(call_kwargs["app_name"], "Existing-Core-ERP")
        self.assertTrue(call_kwargs["existing_app"])
        self.assertEqual(call_kwargs["audit_name"], "Existing-Core-ERP - AppSec 2026")
        self.assertTrue(call_kwargs["create_new_audit"])


@unittest.skipUnless(HAS_FLASK, "Flask is not installed")
class TestPerUserSessionAuth(unittest.TestCase):
    """Tests for unified CISO Assistant per-user session authentication (local accounts & Entra ID SSO)."""

    def setUp(self):
        from classes import utils as _utils
        self.utils = _utils
        if TASK_MANAGER:
            TASK_MANAGER.clear_queue()
        self.mock_manager = MagicMock()
        self.mock_manager.folder_name = "Examples"
        self.mock_manager.test_connection.return_value = (True, "Connected")
        self.mock_manager.get_status.return_value = []
        self.mock_manager.get_installed_frameworks.return_value = []
        self.mock_manager.get_available_frameworks.return_value = []
        self.mock_manager.get_example_applications.return_value = []
        self.mock_manager.get_domains.return_value = []
        self.mock_manager.list_backups.return_value = []
        self.mock_manager.get_governance_mode.return_value = {"governance_mode": "lightweight"}

        self.sso_non_admin = _utils.AuthContext(
            token="sso-user-token",
            user_id="user-sso-1",
            email="analyst@corp.com",
            display_name="Corp Analyst",
            is_admin=False,
            is_sso=True,
            is_local=False,
            roles=("BI-RL-DOM",),
            accessible_domains=("dom-corp-1",),
            auth_source="cookie",
        )
        self.local_admin = _utils.AuthContext(
            token="local-admin-token",
            user_id="user-local-admin",
            email="admin@test.local",
            display_name="Local Admin",
            is_admin=True,
            is_sso=False,
            is_local=True,
            roles=("BI-RL-ADM",),
            accessible_domains=("dom-global",),
            auth_source="cookie",
        )

    def tearDown(self):
        if TASK_MANAGER:
            TASK_MANAGER.clear_queue()
        self.utils.evict_cached_token(None)
        self.utils.clear_get_all_results_cache(all_users=True)

    def test_strict_session_mode_blocks_unauthenticated_requests(self):
        """In AUTH_MODE='session', unauthenticated requests never fall back to static API_TOKEN."""
        app = create_app({"TESTING": True, "AUTH_MODE": "session"}, manager=self.mock_manager)
        client = app.test_client()

        # Direct API call -> 401 JSON
        api_res = client.get("/api/status")
        self.assertEqual(api_res.status_code, 401)
        api_data = api_res.get_json()
        self.assertTrue(api_data["auth_required"])
        self.assertIn("/login", api_data["login_url"])

        # Proxied API call -> 401 JSON with same-origin login_url
        proxied_api = client.get("/api/status", headers={"X-Forwarded-Prefix": "/orchestrator"})
        self.assertEqual(proxied_api.status_code, 401)
        self.assertEqual(proxied_api.get_json()["login_url"], "/login?next=%2Forchestrator%2F")

        # Proxied HTML page -> 302 redirect to CISO Assistant login
        proxied_html = client.get("/", headers={"X-Forwarded-Prefix": "/orchestrator"})
        self.assertEqual(proxied_html.status_code, 302)
        self.assertEqual(proxied_html.headers["Location"], "/login?next=%2Forchestrator%2F")

        # Direct HTML page -> 401 sign-in page
        direct_html = client.get("/")
        self.assertEqual(direct_html.status_code, 401)
        self.assertIn("CISO Assistant Sign-In Required", direct_html.get_data(as_text=True))

    def test_invalid_token_never_falls_back_to_api_key(self):
        """Even in auto mode on loopback, an invalid/expired token cookie returns 401 instead of using API_TOKEN."""
        app = create_app({"TESTING": True, "AUTH_MODE": "auto"}, manager=self.mock_manager)
        client = app.test_client()
        client.set_cookie("token", "expired-or-bogus-token")

        with patch("classes.utils.validate_user_token", return_value=("invalid", None)):
            res = client.get("/api/status")
            self.assertEqual(res.status_code, 401)
            self.assertTrue(res.get_json()["auth_required"])

    def test_backend_unreachable_returns_503_not_login_loop(self):
        """When CISO Assistant cannot be reached during token validation, return 503 instead of 302 redirect."""
        app = create_app({"TESTING": True, "AUTH_MODE": "session"}, manager=self.mock_manager)
        client = app.test_client()
        client.set_cookie("token", "some-token")

        with patch("classes.utils.validate_user_token", return_value=("unreachable", None)):
            res_api = client.get("/api/status", headers={"X-Forwarded-Prefix": "/orchestrator"})
            self.assertEqual(res_api.status_code, 503)
            self.assertTrue(res_api.get_json()["backend_unreachable"])

            res_html = client.get("/", headers={"X-Forwarded-Prefix": "/orchestrator"})
            self.assertEqual(res_html.status_code, 503)

    def test_local_and_sso_sessions_propagate_user_token_and_enforce_rbac(self):
        """Verify both local and Entra ID SSO tokens authenticate, expose /api/auth/me, and enforce admin RBAC."""
        app = create_app({"TESTING": True, "AUTH_MODE": "session"}, manager=self.mock_manager)
        client = app.test_client()

        def _fake_validate(tok, auth_source="cookie", use_cache=True):
            if tok == "sso-user-token":
                return "ok", self.sso_non_admin
            if tok == "local-admin-token":
                return "ok", self.local_admin
            return "invalid", None

        with patch("classes.utils.validate_user_token", side_effect=_fake_validate):
            # 1. Entra ID SSO non-admin user via cookie
            client.set_cookie("token", "sso-user-token")
            me_res = client.get("/api/auth/me", headers={"X-Forwarded-Prefix": "/orchestrator"})
            self.assertEqual(me_res.status_code, 200)
            me = me_res.get_json()
            self.assertTrue(me["authenticated"])
            self.assertEqual(me["user"]["email"], "analyst@corp.com")
            self.assertTrue(me["user"]["is_sso"])
            self.assertFalse(me["user"]["is_admin"])
            self.assertEqual(me["logout_url"], "/logout")

            # Admin-only endpoints are forbidden (403) for non-admin SSO user
            self.assertEqual(client.get("/api/backups").status_code, 403)
            self.assertEqual(client.post("/api/backups/create", json={"type": "snapshot"}).status_code, 403)
            self.assertEqual(client.get("/api/framework-snapshots").status_code, 403)
            self.assertEqual(client.post("/api/frameworks/load", json={"target": "appsec"}).status_code, 403)
            self.assertEqual(client.post("/api/sbd-governance-mode", json={"mode": "full"}).status_code, 403)

            # Read-only governance mode and domain-scoped endpoints are allowed for non-admin user
            self.assertEqual(client.get("/api/sbd-governance-mode").status_code, 200)
            self.assertEqual(client.get("/api/domains").status_code, 200)

            # 2. Local admin user via Authorization header
            client.delete_cookie("token")
            hdr = {"Authorization": "Token local-admin-token"}
            admin_me = client.get("/api/auth/me", headers=hdr).get_json()
            self.assertTrue(admin_me["user"]["is_admin"])
            self.assertTrue(admin_me["user"]["is_local"])
            self.assertEqual(client.get("/api/backups", headers=hdr).status_code, 200)

    def test_status_cache_and_background_tasks_isolated_per_user(self):
        """Verify /api/status cache and BackgroundTaskManager propagate auth context and isolate tasks per user."""
        app = create_app({"TESTING": True, "AUTH_MODE": "session"}, manager=self.mock_manager)
        client = app.test_client()

        captured_tokens: list[str] = []

        def _status_per_user(wait_seconds=0):
            ctx = self.utils.get_auth_context()
            return [{"name": f"App-For-{ctx.user_id}", "exists": True}]

        def _create_domain_recording_token(**kwargs):
            ctx = self.utils.get_auth_context()
            captured_tokens.append(ctx.token if ctx else "NO_CTX")
            return {"id": "dom-new", "name": kwargs.get("name")}

        self.mock_manager.get_status.side_effect = _status_per_user
        self.mock_manager.create_domain.side_effect = _create_domain_recording_token

        sso_user_b = self.utils.AuthContext(
            token="sso-user-b-token",
            user_id="user-sso-2",
            email="other@corp.com",
            display_name="Other Analyst",
            is_admin=False,
            is_sso=True,
            auth_source="header",
        )

        def _fake_validate(tok, auth_source="cookie", use_cache=True):
            mapping = {
                "sso-user-token": self.sso_non_admin,
                "sso-user-b-token": sso_user_b,
                "local-admin-token": self.local_admin,
            }
            ctx = mapping.get(tok)
            return ("ok", ctx) if ctx else ("invalid", None)

        with patch("classes.utils.validate_user_token", side_effect=_fake_validate):
            # Status cache must be isolated between User A and User B
            res_a = client.get("/api/status", headers={"Authorization": "Token sso-user-token"}).get_json()
            res_b = client.get("/api/status", headers={"Authorization": "Token sso-user-b-token"}).get_json()
            self.assertEqual(res_a["applications"][0]["name"], "App-For-user-sso-1")
            self.assertEqual(res_b["applications"][0]["name"], "App-For-user-sso-2")

            # Background task created by User A executes with User A's token!
            post_res = client.post(
                "/api/domains",
                json={"name": "UserA-Domain"},
                headers={"Authorization": "Token sso-user-token"},
            )
            self.assertEqual(post_res.status_code, 200)
            task_id = post_res.get_json()["task_id"]

            for _ in range(100):
                time.sleep(0.02)
                t = TASK_MANAGER.get_task(task_id)
                if t and t["status"] in ("completed", "failed"):
                    break

            self.assertEqual(captured_tokens, ["sso-user-token"])

            # User A can view their task; User B gets 404 and doesn't see it in /api/tasks; Admin can see it
            self.assertEqual(
                client.get(f"/api/tasks/{task_id}", headers={"Authorization": "Token sso-user-token"}).status_code,
                200,
            )
            self.assertEqual(
                client.get(f"/api/tasks/{task_id}", headers={"Authorization": "Token sso-user-b-token"}).status_code,
                404,
            )
            b_tasks = client.get("/api/tasks", headers={"Authorization": "Token sso-user-b-token"}).get_json()
            self.assertNotIn(task_id, [t["id"] for t in b_tasks])

            self.assertEqual(
                client.get(f"/api/tasks/{task_id}", headers={"Authorization": "Token local-admin-token"}).status_code,
                200,
            )

            # Logout endpoint evicts token cache cleanly
            logout_res = client.post(
                "/api/auth/logout",
                headers={"Authorization": "Token sso-user-token", "X-Forwarded-Prefix": "/orchestrator"},
            )
            self.assertEqual(logout_res.status_code, 200)
            self.assertEqual(logout_res.get_json()["logout_url"], "/logout")

    def test_sidecar_healthcheck_bypasses_session_auth(self):
        """Health endpoints /health and /api/health return 200 OK even in strict session mode without a token."""
        app = create_app({"TESTING": True, "AUTH_MODE": "session"}, manager=self.mock_manager)
        client = app.test_client()

        for path in ("/health", "/api/health"):
            res = client.get(path, headers={"X-Forwarded-Prefix": "/orchestrator"})
            self.assertEqual(res.status_code, 200)
            data = res.get_json()
            self.assertEqual(data["status"], "ok")
            self.assertEqual(data["auth_mode"], "session")

    def test_sidecar_public_url_separation_and_trust_proxy_host_env(self):
        """Sidecar internal URL (http://backend:8000) stays hidden from browser links while PUBLIC_BASE_URL is used,
        and ORCHESTRATOR_TRUST_PROXY_HOST enables X-Forwarded-Host CSRF validation behind Caddy."""
        from classes import utils

        with patch.dict("os.environ", {"ORCHESTRATOR_TRUST_PROXY_HOST": "true"}):
            app = create_app({"TESTING": True, "AUTH_MODE": "session"}, manager=self.mock_manager)
        self.assertTrue(app.config["TRUST_PROXY_HOST"])
        client = app.test_client()

        with (
            patch.object(utils, "BASE_URL", "http://backend:8000"),
            patch.object(utils, "PUBLIC_BASE_URL", "https://ciso-assistant.example.com"),
            patch.object(utils, "validate_user_token", return_value=("ok", self.local_admin)),
        ):
            # Rendered UI uses public URL, never internal http://backend:8000
            client.set_cookie("token", "local-admin-token")
            page = client.get("/", headers={"X-Forwarded-Prefix": "/orchestrator"})
            self.assertEqual(page.status_code, 200)
            body = page.get_data(as_text=True)
            self.assertIn("https://ciso-assistant.example.com", body)
            self.assertNotIn("http://backend:8000", body)

            # /api/status reports public base_url
            status_res = client.get("/api/status", headers={"X-Forwarded-Prefix": "/orchestrator"})
            self.assertEqual(status_res.status_code, 200)
            self.assertEqual(status_res.get_json()["base_url"], "https://ciso-assistant.example.com")

            # Cookie-authenticated POST behind Caddy passes CSRF check via X-Forwarded-Host
            client.set_cookie("token", "local-admin-token", domain="orchestrator")
            post_res = client.post(
                "/api/auth/logout",
                base_url="http://orchestrator:5000",
                headers={
                    "X-Forwarded-Prefix": "/orchestrator",
                    "X-Forwarded-Host": "ciso-assistant.example.com",
                    "Origin": "https://ciso-assistant.example.com",
                },
            )
            self.assertEqual(post_res.status_code, 200)

    def test_csrf_normalizes_default_ports_for_prod_and_preserves_non_standard_ports_for_local(self):
        """Prod proxies emitting :443 pass CSRF against https://host, while local :8443 still enforces exact port."""
        from classes import utils

        with patch.dict("os.environ", {"ORCHESTRATOR_TRUST_PROXY_HOST": "true"}):
            app = create_app({"TESTING": True, "AUTH_MODE": "session"}, manager=self.mock_manager)
        client = app.test_client()

        with patch.object(utils, "validate_user_token", return_value=("ok", self.sso_non_admin)):
            client.set_cookie("token", "sso-user-token", domain="orchestrator")

            # Prod HTTPS: X-Forwarded-Host includes explicit :443, browser Origin omits :443 -> allowed
            prod_res = client.post(
                "/api/auth/logout",
                base_url="http://orchestrator:5000",
                headers={
                    "X-Forwarded-Prefix": "/orchestrator",
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": "ciso-assistant.example.com:443",
                    "Origin": "https://ciso-assistant.example.com",
                },
            )
            self.assertEqual(prod_res.status_code, 200)

            # Local non-prod on :8443: matching port allowed
            local_ok = client.post(
                "/api/auth/logout",
                base_url="http://orchestrator:5000",
                headers={
                    "X-Forwarded-Prefix": "/orchestrator",
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": "localhost:8443",
                    "Origin": "https://localhost:8443",
                },
            )
            self.assertEqual(local_ok.status_code, 200)

            # Local non-prod on :8443: mismatched port rejected (403)
            local_bad = client.post(
                "/api/auth/logout",
                base_url="http://orchestrator:5000",
                headers={
                    "X-Forwarded-Prefix": "/orchestrator",
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": "localhost:8443",
                    "Origin": "https://localhost:9999",
                },
            )
            self.assertEqual(local_bad.status_code, 403)

    def test_sso_login_modes_support_local_and_entra_id_prod(self):
        """ORCHESTRATOR_SSO_LOGIN supports 'false' (default), 'true' (prod Entra ID), and 'auto' (backend detection)."""
        from classes import utils

        # 1. Default ('false'): plain /login?next=... (works for local test and prod Caddy rewrite)
        app_default = create_app({"TESTING": True, "AUTH_MODE": "session"}, manager=self.mock_manager)
        r_def = app_default.test_client().get("/", headers={"X-Forwarded-Prefix": "/orchestrator"})
        self.assertEqual(r_def.status_code, 302)
        self.assertEqual(r_def.headers["Location"], "/login?next=%2Forchestrator%2F")

        # 2. Forced ('true'): appends ?sso&next=... for prod Entra ID without relying on Caddy login redirect rules
        with patch.dict("os.environ", {"ORCHESTRATOR_SSO_LOGIN": "true"}):
            app_force = create_app({"TESTING": True, "AUTH_MODE": "session"}, manager=self.mock_manager)
        r_force = app_force.test_client().get("/", headers={"X-Forwarded-Prefix": "/orchestrator"})
        self.assertEqual(r_force.status_code, 302)
        self.assertEqual(r_force.headers["Location"], "/login?sso&next=%2Forchestrator%2F")

        # 3. Auto ('auto'): detects Entra ID on prod vs local login on test instance
        with patch.dict("os.environ", {"ORCHESTRATOR_SSO_LOGIN": "auto"}):
            app_auto = create_app({"TESTING": True, "AUTH_MODE": "session"}, manager=self.mock_manager)
        client_auto = app_auto.test_client()

        with patch.object(utils, "is_sso_enabled_on_backend", return_value=False):
            r_local = client_auto.get("/", headers={"X-Forwarded-Prefix": "/orchestrator"})
            self.assertEqual(r_local.status_code, 302)
            self.assertEqual(r_local.headers["Location"], "/login?next=%2Forchestrator%2F")

        with patch.object(utils, "is_sso_enabled_on_backend", return_value=True):
            r_prod = client_auto.get("/", headers={"X-Forwarded-Prefix": "/orchestrator"})
            self.assertEqual(r_prod.status_code, 302)
            self.assertEqual(r_prod.headers["Location"], "/login?sso&next=%2Forchestrator%2F")

    def test_examples_manager_test_connection_supports_non_admin_sso_users_and_hides_internal_url(self):
        """Non-admin Entra ID SSO users lacking /api/users/ permission stay connected via /api/iam/current-user/."""
        from classes import utils
        from classes.examples_manager import ExamplesManager

        mgr = ExamplesManager()

        def _fake_get_return(endpoint, method="GET", payload=None, params=None, log_errors=True):
            if endpoint == "/api/users/":
                return {"error": 403, "details": "Forbidden"}
            if endpoint == "/api/iam/current-user/":
                return {"id": "user-sso-1", "email": "analyst@corp.com", "is_sso": True}
            return None

        with (
            patch.object(utils, "BASE_URL", "http://backend:8000"),
            patch.object(utils, "PUBLIC_BASE_URL", "https://ciso-assistant.example.com"),
            patch.object(utils, "get_return", side_effect=_fake_get_return),
            utils.auth_context(self.sso_non_admin),
        ):
            ok, msg = mgr.test_connection()

        self.assertTrue(ok)
        self.assertIn("https://ciso-assistant.example.com", msg)
        self.assertNotIn("http://backend:8000", msg)

    def test_framework_loader_ui_controls_rendered(self):
        """System Tools tab must expose the server-side Framework Library Loader & Updater wired to /api/frameworks/load and version helpers."""
        app = create_app()
        app.config["TESTING"] = True
        app.config["AUTH_MODE"] = "local"
        client = app.test_client()
        resp = client.get("/")
        self.assertEqual(resp.status_code, 200)
        html = resp.get_data(as_text=True)
        self.assertIn('id="framework-load-preset"', html)
        self.assertIn('id="framework-load-target"', html)
        self.assertIn('id="framework-load-backup"', html)
        self.assertIn('id="framework-load-backup-type"', html)
        self.assertIn('id="framework-load-force"', html)
        self.assertIn('id="btn-load-framework"', html)
        self.assertIn('"/api/frameworks/load"', html)
        self.assertIn("YML/appsec.yml", html)
        self.assertIn("function formatFwVersion", html)
        self.assertIn("function findFrameworkVersion", html)
        self.assertNotIn("showConfirm(", html)

    def test_framework_catalog_and_installed_frameworks_include_version(self):
        """discover_framework_catalog and get_installed_frameworks must expose version and local_version."""
        from classes import utils
        from classes.examples_manager import ExamplesManager

        catalog = utils.discover_framework_catalog()
        appsec_cat = next((c for c in catalog if c.get("ref_id") == "appsec"), None)
        self.assertIsNotNone(appsec_cat)
        self.assertIsInstance(appsec_cat.get("version"), int)
        self.assertGreaterEqual(appsec_cat["version"], 82)

        fake_fw = MagicMock()
        fake_fw.get_id.return_value = "fw-appsec-1"
        fake_fw.get_name.return_value = "Application Security Assessment Framework (AppSec)"
        fake_fw.get_library_id.return_value = "lib-appsec-1"
        fake_fw.json_object = {
            "id": "fw-appsec-1",
            "name": "Application Security Assessment Framework (AppSec)",
            "ref_id": "appsec",
            "urn": "urn:intuitem:risk:framework:appsec",
            "library": {"id": "lib-appsec-1"},
        }
        fake_fw_dict = MagicMock()
        fake_fw_dict.get_frameworks.return_value = [fake_fw]

        mgr = ExamplesManager()
        with (
            patch.object(mgr, "_init_data", return_value={"framework_dict": fake_fw_dict}),
            patch.object(
                utils,
                "get_all_results",
                return_value=[{"id": "lib-appsec-1", "ref_id": "appsec", "version": 81}],
            ),
        ):
            installed = mgr.get_installed_frameworks()

        self.assertEqual(len(installed), 1)
        self.assertEqual(installed[0]["version"], 81)
        self.assertEqual(installed[0]["local_version"], appsec_cat["version"])


if __name__ == "__main__":
    unittest.main()
