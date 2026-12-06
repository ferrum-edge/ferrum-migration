"""Tests for Kong service `enabled` handling (GHSA-fppg-prrp-9jm4)."""

from __future__ import annotations

import json
import unittest

from helpers import assert_structurally_valid, codes, live_routes, migrate, one_proxy, plugin


class KongDisabledServiceTest(unittest.TestCase):
    def test_disabled_service_routes_omitted_and_backend_not_leaked(self):
        cfg = """
        _format_version: "3.0"
        services:
          - name: legacy-admin
            url: http://disabled-secret-backend.internal:8080
            enabled: false
            routes:
              - name: legacy-admin-route
                paths: ["/legacy-admin"]
          - name: public
            url: http://public.internal:8080
            enabled: true
            routes:
              - name: public-root
                paths: ["/"]
                strip_path: false
        """
        result, report, _ = migrate("kong", cfg)
        assert_structurally_valid(self, result.config)
        self.assertEqual(report.count("error"), 0)
        self.assertIn("kong-service-disabled", codes(report, "warning"))
        self.assertEqual(live_routes(result.config), [("/", [])])
        self.assertEqual(result.stats["source_routes"], 1)
        self.assertEqual(result.stats["migrated_routes"], 1)
        self.assertEqual(result.stats["refused_routes"], 0)
        self.assertEqual(result.stats["skipped_source_routes"], 1)
        serialized = json.dumps(result.config)
        self.assertNotIn("disabled-secret-backend.internal", serialized)
        self.assertNotIn("/legacy-admin", serialized)
        report_text = report.to_markdown(result.stats, [])
        self.assertNotIn("disabled-secret-backend.internal", report_text)

    def test_disabled_only_input_emits_zero_proxies_with_exit_0(self):
        cfg = """
        _format_version: "3.0"
        services:
          - name: legacy-admin
            url: http://disabled.internal:8080
            enabled: false
            routes:
              - name: legacy-admin
                paths: ["/legacy-admin"]
        """
        result, report, _ = migrate("kong", cfg)
        assert_structurally_valid(self, result.config)
        self.assertEqual(report.count("error"), 0)
        self.assertIn("kong-service-disabled", codes(report, "warning"))
        self.assertEqual(result.config["proxies"], [])
        self.assertEqual(result.stats["source_routes"], 0)
        self.assertEqual(result.stats["skipped_source_routes"], 1)

    def test_top_level_route_and_plugins_and_filter_chains_on_disabled_service(self):
        cfg = """
        _format_version: "3.0"
        services:
          - name: disabled-svc
            id: 11111111-1111-1111-1111-111111111111
            url: http://disabled.internal:8080
            enabled: false
            filter_chains:
              - name: fc-inline
                filters: [{name: wasm}]
          - name: live-svc
            url: http://live.internal:8080
            routes:
              - name: live-route
                paths: ["/live"]
                strip_path: false
        routes:
          - name: top-disabled-route
            service: {id: 11111111-1111-1111-1111-111111111111}
            paths: ["/top-disabled"]
        plugins:
          - name: oauth2
            id: 22222222-2222-2222-2222-222222222222
            service: disabled-svc
          - name: key-auth
            route: top-disabled-route
        plugins_partials:
          - plugin: {id: 22222222-2222-2222-2222-222222222222}
            partial: {id: 33333333-3333-3333-3333-333333333333}
        filter_chains:
          - name: fc-top-svc
            service: disabled-svc
            filters: [{name: wasm}]
          - name: fc-top-route
            route: top-disabled-route
            filters: [{name: wasm}]
        """
        result, report, _ = migrate("kong", cfg)
        assert_structurally_valid(self, result.config)
        # Only live-route is emitted; disabled service's unsupported plugins/filter_chains/partials do not
        # trigger false orphan or global refusals on the unrelated live service.
        self.assertEqual(live_routes(result.config), [("/live", [])])
        self.assertIn("kong-service-disabled", codes(report, "warning"))
        self.assertNotIn("kong-plugin-orphan", codes(report, "error"))
        self.assertNotIn("kong-plugin-partials", codes(report, "error"))
        self.assertNotIn("kong-filter-chain-unsupported", codes(report, "error"))

    def test_non_boolean_enabled_fails_closed_without_echoing_value(self):
        for bad_value, sentinel in (
            ('"false-sentinel-val"', "false-sentinel-val"),
            ("0", None),
            ("null", None),
            ("[]", None),
            ("{}", None),
        ):
            with self.subTest(bad_value=bad_value):
                cfg = f"""
                _format_version: "3.0"
                services:
                  - name: bad-svc
                    url: http://backend.internal:8080
                    enabled: {bad_value}
                    routes:
                      - name: bad-route
                        paths: ["/bad"]
                """
                result, report, _ = migrate("kong", cfg)
                assert_structurally_valid(self, result.config)
                self.assertIn("kong-service-enabled-invalid", codes(report, "error"))
                self.assertEqual(live_routes(result.config), [])
                proxy = one_proxy(self, result.config, "/bad")
                self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
                self.assertEqual(plugin(self, result.config, proxy, "request_termination")["config"]["status_code"], 503)
                if sentinel:
                    self.assertNotIn(sentinel, report.to_markdown(result.stats, []))

    def test_enabled_true_and_absent_stay_live(self):
        cfg = """
        _format_version: "3.0"
        services:
          - name: explicit-true
            url: http://a.internal:8080
            enabled: true
            routes: [{name: r-a, paths: ["/a/"], strip_path: false}]
          - name: absent-enabled
            url: http://b.internal:8080
            routes: [{name: r-b, paths: ["/b/"], strip_path: false}]
        """
        result, report, _ = migrate("kong", cfg)
        assert_structurally_valid(self, result.config)
        self.assertEqual(report.count("error"), 0)
        self.assertNotIn("kong-service-disabled", codes(report))
        self.assertEqual(live_routes(result.config), [("/a", []), ("/b", [])])

    def test_unresolved_top_level_route_service_ref_fails_closed_even_with_termination(self):
        cfg = """
        _format_version: "3.0"
        services:
          - name: disabled-svc
            url: http://disabled.internal:8080
            enabled: false
        routes:
          - name: orphan-term
            service: nonexistent-svc
            paths: ["/orphan"]
            plugins:
              - name: request-termination
                config:
                  status_code: 200
                  message: "ok"
        """
        result, report, _ = migrate("kong", cfg)
        assert_structurally_valid(self, result.config)
        self.assertIn("kong-route-service-unresolved", codes(report, "error"))
        proxy = one_proxy(self, result.config, "/orphan")
        self.assertEqual(proxy["labels"]["ferrum-migration/status"], "refused")
        self.assertEqual(plugin(self, result.config, proxy, "request_termination")["config"]["status_code"], 503)

    def test_disabled_service_alongside_remaining_regex_route_fails_closed(self):
        cfg = """
        _format_version: "3.0"
        services:
          - name: legacy-admin
            url: http://disabled.internal:8080
            enabled: false
            routes: [{name: legacy, paths: ["/legacy"]}]
          - name: regex-svc
            url: http://live.internal:8080
            routes: [{name: rx, paths: ["~/v[0-9]+/items"], strip_path: false}]
        """
        result, report, _ = migrate("kong", cfg)
        assert_structurally_valid(self, result.config)
        self.assertIn("kong-service-disabled", codes(report, "warning"))
        self.assertIn("kong-disabled-service-regex", codes(report, "error"))
        self.assertEqual(live_routes(result.config), [])

    def test_disabled_expression_route_alongside_prefix_route_fails_closed(self):
        cfg = """
        _format_version: "3.0"
        services:
          - name: disabled-expr
            url: http://disabled.internal:8080
            enabled: false
            routes:
              - name: expr-r
                expression: 'http.path ^= "/expr"'
          - name: live-svc
            url: http://live.internal:8080
            routes:
              - name: live-r
                paths: ["/live/"]
                strip_path: false
        """
        result, report, _ = migrate("kong", cfg)
        assert_structurally_valid(self, result.config)
        self.assertIn("kong-service-disabled", codes(report, "warning"))
        self.assertIn("kong-router-flavor-mixed", codes(report, "error"))
        self.assertEqual(live_routes(result.config), [])


if __name__ == "__main__":
    unittest.main()
