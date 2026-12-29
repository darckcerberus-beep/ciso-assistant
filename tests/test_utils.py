"""Unit tests for utility functions and logging configuration."""

import logging
import unittest
from unittest.mock import patch

from classes import utils


class TestUtilsLogging(unittest.TestCase):
    """Test suite for logging configuration and dynamic level changes."""

    def tearDown(self):
        # Reset log level to default WARNING after tests
        utils.set_log_level(logging.WARNING)

    def test_set_log_level_with_int(self):
        """Verify set_log_level sets int log level properly."""
        utils.set_log_level(logging.DEBUG)
        self.assertEqual(utils.LOGGER.level, logging.DEBUG)
        self.assertEqual(logging.getLogger().level, logging.DEBUG)

        utils.set_log_level(logging.ERROR)
        self.assertEqual(utils.LOGGER.level, logging.ERROR)
        self.assertEqual(logging.getLogger().level, logging.ERROR)

    def test_set_log_level_with_str(self):
        """Verify set_log_level converts string log level case-insensitively."""
        utils.set_log_level("info")
        self.assertEqual(utils.LOGGER.level, logging.INFO)

        utils.set_log_level("WARNING")
        self.assertEqual(utils.LOGGER.level, logging.WARNING)

        utils.set_log_level("invalid_level_name")
        self.assertEqual(utils.LOGGER.level, logging.WARNING)

    def test_log_filtering(self):
        """Verify log messages are filtered according to current log level."""
        utils.set_log_level(logging.WARNING)
        with self.assertLogs(utils.LOGGER, level="WARNING") as cm:
            utils.log("This is an info message", level=logging.INFO)
            utils.log("This is a warning message", level=logging.WARNING)
            utils.log("This is an error message", level=logging.ERROR)

        self.assertEqual(len(cm.output), 2)
        self.assertIn("This is a warning message", cm.output[0])
        self.assertIn("This is an error message", cm.output[1])


class TestUtilsApiErrors(unittest.TestCase):
    """Test suite for API error handling in get_return."""

    @patch("requests.request")
    def test_get_return_forbidden_403(self, mock_request):
        """Verify 403 Forbidden returns error dictionary without raising HTTPError."""
        mock_response = mock_request.return_value
        mock_response.status_code = 403
        mock_response.text = '{"error": "attemptToDeleteOnlyAdminAccountError"}'
        mock_response.json.return_value = {"error": "attemptToDeleteOnlyAdminAccountError"}

        result = utils.get_return("/api/users/admin-uuid/", method="DELETE")
        self.assertEqual(result, {"error": 403, "details": {"error": "attemptToDeleteOnlyAdminAccountError"}})

    @patch("requests.request")
    def test_get_return_unauthorized_401(self, mock_request):
        """Verify 401 Unauthorized returns error dictionary without raising HTTPError."""
        mock_response = mock_request.return_value
        mock_response.status_code = 401
        mock_response.text = '{"error": "Invalid token"}'
        mock_response.json.return_value = {"error": "Invalid token"}

        result = utils.get_return("/api/users/", method="GET")
        self.assertEqual(result, {"error": 401, "details": {"error": "Invalid token"}})


class TestFormatAuditName(unittest.TestCase):
    """Test suite for format_audit_name convention."""

    def test_format_audit_name_appsec_long_name(self):
        """Verify long AppSec framework name extracts acronym and formats as requested."""
        res = utils.format_audit_name("Mirakl", "Application Security Assessment Framework (AppSec)")
        self.assertEqual(res, "Assessment of Mirakl with AppSec framework")

    def test_format_audit_name_appsec_manual(self):
        """Verify AppSec Manual IG framework extracts acronym/variant and formats properly."""
        res = utils.format_audit_name("Mirakl", "Application Security Assessment Framework (AppSec - Manual IG)")
        self.assertEqual(res, "Assessment of Mirakl with AppSec - Manual IG framework")

    def test_format_audit_name_multi_level_dpp(self):
        """Verify framework without parentheses appends framework word cleanly."""
        res = utils.format_audit_name("App-Secure-Core", "Multi-level DPP")
        self.assertEqual(res, "Assessment of App-Secure-Core with Multi-level DPP framework")

    def test_format_audit_name_short_name(self):
        """Verify already concise framework name formats properly."""
        res = utils.format_audit_name("App-Demo", "AppSec")
        self.assertEqual(res, "Assessment of App-Demo with AppSec framework")

    def test_format_audit_name_already_ends_with_framework(self):
        """Verify framework ending with framework does not duplicate the word."""
        res = utils.format_audit_name("Portal", "NIST CSF Framework")
        self.assertEqual(res, "Assessment of Portal with NIST CSF Framework")

    def test_format_audit_name_with_ref_id_fallback(self):
        """Verify framework_ref is used when framework_name is missing or empty."""
        res = utils.format_audit_name("Mirakl", None, "appsec")
        self.assertEqual(res, "Assessment of Mirakl with AppSec framework")

    def test_format_audit_name_fallbacks(self):
        """Verify missing app_name or framework_name fallbacks."""
        self.assertEqual(utils.format_audit_name("", "AppSec"), "Assessment with AppSec framework")
        self.assertEqual(utils.format_audit_name("Mirakl", ""), "Assessment of Mirakl")
        self.assertEqual(utils.format_audit_name("", ""), "Compliance Assessment")


class TestPerUserAuthContextAndCaching(unittest.TestCase):
    """Test suite for per-user AuthContext propagation, token validation, and cache isolation."""

    def tearDown(self):
        utils.evict_cached_token(None)
        utils.clear_get_all_results_cache(all_users=True)

    def test_auth_context_overrides_headers_and_resets(self):
        """Verify auth_context binds user token to get_auth_headers and resets cleanly."""
        default_headers = utils.get_auth_headers()
        self.assertEqual(default_headers["Authorization"], utils.HEADERS["Authorization"])

        user_ctx = utils.AuthContext(
            token="user-knox-token-abc",
            user_id="user-1",
            email="alice@company.com",
            is_sso=True,
            is_admin=False,
        )
        with utils.auth_context(user_ctx):
            scoped_headers = utils.get_auth_headers()
            self.assertEqual(scoped_headers["Authorization"], "Token user-knox-token-abc")
            self.assertEqual(scoped_headers["Content-Type"], "application/json")
            multipart_headers = utils.get_auth_headers(content_type=None)
            self.assertEqual(multipart_headers["Authorization"], "Token user-knox-token-abc")
            self.assertNotIn("Content-Type", multipart_headers)

        # After exiting context, headers revert to default
        self.assertEqual(utils.get_auth_headers()["Authorization"], utils.HEADERS["Authorization"])

    @patch("requests.request")
    def test_get_all_results_cache_isolated_per_user(self, mock_request):
        """Verify cached GET results for User A are never leaked to User B."""
        ctx_a = utils.AuthContext(token="tok-a", user_id="user-a", email="a@company.com", is_admin=True)
        ctx_b = utils.AuthContext(token="tok-b", user_id="user-b", email="b@company.com", is_admin=False)

        resp_a = unittest.mock.MagicMock(status_code=200)
        resp_a.json.return_value = {"results": [{"id": "secret-domain-1"}], "next": None}
        resp_b = unittest.mock.MagicMock(status_code=200)
        resp_b.json.return_value = {"results": [{"id": "user-b-domain-2"}], "next": None}
        mock_request.side_effect = [resp_a, resp_b]

        with utils.auth_context(ctx_a):
            res_a = utils.get_all_results("/api/folders/")
            self.assertEqual(res_a, [{"id": "secret-domain-1"}])

        with utils.auth_context(ctx_b):
            res_b = utils.get_all_results("/api/folders/")
            self.assertEqual(res_b, [{"id": "user-b-domain-2"}])

        # Clearing cache inside User A context must not clear User B's cache
        with utils.auth_context(ctx_a):
            utils.clear_get_all_results_cache()

        with utils.auth_context(ctx_b):
            res_b_cached = utils.get_all_results("/api/folders/")
            self.assertEqual(res_b_cached, [{"id": "user-b-domain-2"}])
        self.assertEqual(mock_request.call_count, 2)

    @patch("requests.get")
    def test_validate_user_token_local_and_sso_and_cache(self, mock_get):
        """Verify validate_user_token handles local accounts, Entra ID SSO, invalid tokens, and unreachable backend."""
        sso_resp = unittest.mock.MagicMock(status_code=200)
        sso_resp.json.return_value = {
            "id": "u-sso-1",
            "email": "alice@corp.com",
            "first_name": "Alice",
            "last_name": "Corp",
            "is_active": True,
            "is_admin": False,
            "is_sso": True,
            "is_local": False,
            "roles": ["BI-RL-DOM"],
            "accessible_domains": ["dom-1"],
        }
        mock_get.return_value = sso_resp

        status, ctx = utils.validate_user_token("sso-knox-123", auth_source="cookie")
        self.assertEqual(status, "ok")
        self.assertIsNotNone(ctx)
        self.assertEqual(ctx.email, "alice@corp.com")
        self.assertEqual(ctx.display_name, "Alice Corp")
        self.assertTrue(ctx.is_sso)
        self.assertFalse(ctx.is_admin)

        # Second call hits cache without another HTTP request
        status2, ctx2 = utils.validate_user_token("sso-knox-123", auth_source="cookie")
        self.assertEqual(status2, "ok")
        self.assertEqual(ctx2.user_id, "u-sso-1")
        self.assertEqual(mock_get.call_count, 1)

        # Evict and verify invalid 401
        utils.evict_cached_token("sso-knox-123")
        bad_resp = unittest.mock.MagicMock(status_code=401)
        mock_get.return_value = bad_resp
        status3, ctx3 = utils.validate_user_token("sso-knox-123", auth_source="cookie")
        self.assertEqual(status3, "invalid")
        self.assertIsNone(ctx3)

        # Network error -> unreachable (not invalid)
        import requests as req_lib
        mock_get.side_effect = req_lib.ConnectionError("connection refused")
        status4, ctx4 = utils.validate_user_token("another-token", auth_source="cookie")
        self.assertEqual(status4, "unreachable")
        self.assertIsNone(ctx4)

    @patch("requests.request")
    def test_pagination_rewrites_public_next_url_to_internal_base_url(self, mock_request):
        """In Docker sidecar mode, absolute pagination 'next' links on PUBLIC_BASE_URL stay routed internally."""
        page1 = unittest.mock.MagicMock(status_code=200)
        page1.json.return_value = {
            "results": [{"id": "1"}],
            "next": "https://ciso-assistant.example.com/api/assets/?limit=1&offset=1",
        }
        page2 = unittest.mock.MagicMock(status_code=200)
        page2.json.return_value = {"results": [{"id": "2"}], "next": None}
        mock_request.side_effect = [page1, page2]

        with (
            patch.object(utils, "BASE_URL", "http://backend:8000"),
            patch.object(utils, "PUBLIC_BASE_URL", "https://ciso-assistant.example.com"),
        ):
            items = utils.get_all_results("/api/assets/", force_reload=True)

        self.assertEqual(items, [{"id": "1"}, {"id": "2"}])
        called_urls = [c.args[1] for c in mock_request.call_args_list]
        self.assertEqual(
            called_urls,
            [
                "http://backend:8000/api/assets/",
                "http://backend:8000/api/assets/?limit=1&offset=1",
            ],
        )

    @patch("requests.get")
    def test_is_sso_enabled_on_backend_caches_and_fails_safe(self, mock_get):
        """Verify is_sso_enabled_on_backend detects Entra ID SSO enabled vs local-only disabled."""
        utils.clear_sso_info_cache()
        resp_true = unittest.mock.MagicMock(status_code=200)
        resp_true.json.return_value = {"is_enabled": True, "sp_entity_id": "entra-sp"}
        mock_get.return_value = resp_true

        self.assertTrue(utils.is_sso_enabled_on_backend())
        # Second call served from cache
        self.assertTrue(utils.is_sso_enabled_on_backend())
        self.assertEqual(mock_get.call_count, 1)

        utils.clear_sso_info_cache()
        resp_false = unittest.mock.MagicMock(status_code=200)
        resp_false.json.return_value = {"is_enabled": False}
        mock_get.return_value = resp_false
        self.assertFalse(utils.is_sso_enabled_on_backend())

        # Network error fails safe to False
        utils.clear_sso_info_cache()
        import requests as req_lib
        mock_get.side_effect = req_lib.ConnectionError("unreachable")
        self.assertFalse(utils.is_sso_enabled_on_backend())


if __name__ == "__main__":
    unittest.main()


