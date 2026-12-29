"""Scale and hostile-input tests: large synthetic configs must finish quickly and bounded.

Budgets are deliberately generous for slow CI runners; the point is to catch
accidental quadratic-or-worse behavior and unbounded resource use.
"""

import json
import time
import unittest

import yaml

from helpers import assert_structurally_valid, migrate
from test_envoy import minimal_bootstrap

from ferrum_migration.errors import InputError
from ferrum_migration.limits import Limits

BUDGET_SECONDS = 90
#: For inputs that a linear converter reads in a second or two and a quadratic one in more than half a minute.
LINEAR_SECONDS = 20


class LoadTest(unittest.TestCase):
    def timed(self, platform, text, fmt="yaml", **kwargs):
        start = time.perf_counter()
        result, report, plan = migrate(platform, text, fmt=fmt, **kwargs)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, BUDGET_SECONDS, f"{platform} took {elapsed:.1f}s")
        assert_structurally_valid(self, result.config)
        return result

    def test_large_kong(self):
        count = 2000
        doc = {
            "_format_version": "3.0",
            "services": [{
                "name": f"svc-{i:05d}", "url": f"http://svc-{i:05d}.internal:8080",
                "routes": [{"name": f"route-{i:05d}", "paths": [f"/svc-{i:05d}"],
                            "plugins": [{"name": "rate-limiting", "config": {"second": 10}}]}],
                "plugins": [{"name": "key-auth", "config": {"key_names": ["apikey"]}}],
            } for i in range(count)],
            "consumers": [{"username": f"user-{i:05d}",
                           "keyauth_credentials": [{"key": f"test-only-load-key-{i:08d}"}]} for i in range(count)],
        }
        result = self.timed("kong", yaml.safe_dump(doc), include_secrets=True)
        self.assertEqual(result.stats["migrated_routes"], count)
        self.assertEqual(result.secrets_emitted, count)

    def test_large_nginx(self):
        locations = "\n".join(
            f"location /svc-{i:05d}/ {{ proxy_pass http://b{i:05d}.internal:8080/; proxy_set_header Host $host; }}"
            for i in range(1500))
        text = f"http {{ server {{ listen 80; server_name big.example.com; {locations} }} }}"
        result = self.timed("nginx", text, fmt="nginx")
        self.assertEqual(result.stats["migrated_routes"], 1500)

    def test_large_nginx_inherited_headers(self):
        # Every location answers itself and inherits the same headers; they are read and reported once.
        headers = "\n".join(f"add_header X-H-{i:05d} $request_id always;" for i in range(20_000))
        locations = "\n".join(f"location /p-{i:05d}/ {{ deny all; }}" for i in range(1500))
        text = f"http {{ server {{ listen 80; server_name big.example.com; {headers} {locations} }} }}"
        start = time.perf_counter()
        _result, report, _plan = migrate("nginx", text, fmt="nginx")
        self.assertLess(time.perf_counter() - start, BUDGET_SECONDS)
        self.assertEqual(sum(c.code == "nginx-add-header" for c in report.caveats), 1)

    def test_large_nginx_repeated_list_header(self):
        # On the backend's responses, and on the redirect of the bare path, where a value has a size limit.
        lines = "\n".join(f"add_header Cache-Control private-{i:06d}-{'x' * 30} always;" for i in range(150_000))
        text = f"""http {{ server {{ listen 80; server_name big.example.com;
          location /x/ {{ proxy_pass http://b.internal:8080; {lines} }} }} }}"""
        start = time.perf_counter()
        result, _report, _plan = migrate("nginx", text, fmt="nginx")
        self.assertLess(time.perf_counter() - start, LINEAR_SECONDS)
        self.assertGreater(result.stats["refused_routes"], 0)  # the joined value is larger than Ferrum accepts

    def test_large_envoy_hash_policy(self):
        count = 120_000
        doc = minimal_bootstrap({"prefix": "/"})
        doc["static_resources"]["clusters"][0]["lb_policy"] = "RING_HASH"
        hcm = doc["static_resources"]["listeners"][0]["filter_chains"][0]["filters"][0]["typed_config"]
        hcm["route_config"]["virtual_hosts"][0]["routes"][0]["route"]["hash_policy"] = [
            *({"cookie": {"name": f"c{i}"}} for i in range(count)),
            *({"cookie": {"name": f"c{count - 1 - i % 9}", "ttl": "0s"}} for i in range(count))]
        start = time.perf_counter()
        result, _report, _plan = migrate("envoy", json.dumps(doc), fmt="json", limits=Limits(max_nodes=2_000_000))
        self.assertLess(time.perf_counter() - start, LINEAR_SECONDS)
        self.assertEqual(result.config["upstreams"][0]["algorithm"], "round_robin")

    def test_large_traefik(self):
        routers = {f"r{i}": {"rule": f"Host(`h{i}.example.com`) && PathPrefix(`/p`)", "service": "s"}
                   for i in range(1000)}
        doc = {"http": {"routers": routers,
                        "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}}}}
        result = self.timed("traefik", yaml.safe_dump(doc), traefik_controls_asserted=True)
        self.assertEqual(result.stats["migrated_routes"], 1000)

    def test_large_traefik_default_refusal(self):
        # Without the operator's input-controls statement every forwarding router is refused, still bounded.
        routers = {f"r{i}": {"rule": f"Host(`h{i}.example.com`) && PathPrefix(`/p`)", "service": "s",
                             "entryPoints": ["web"]} for i in range(1000)}
        doc = {"http": {"routers": routers,
                        "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}}}}
        result = self.timed("traefik", yaml.safe_dump(doc))
        self.assertEqual(result.stats["migrated_routes"], 0)

    def test_large_envoy_virtual_host(self):
        routes = [{"name": f"r{i}", "match": {"prefix": f"/r-{i:05d}/"}, "route": {"cluster": "c"}} for i in range(800)]
        doc = {"static_resources": {
            "listeners": [{"name": "l", "address": {"socket_address": {"address": "0.0.0.0", "port_value": 8080}},
                           "filter_chains": [{"filters": [{
                               "name": "envoy.filters.network.http_connection_manager",
                               "typed_config": {"route_config": {"virtual_hosts": [
                                   {"name": "v", "domains": ["*"], "routes": routes}]},
                                   "http_filters": [{"name": "envoy.filters.http.router"}]}}]}]}],
            "clusters": [{"name": "c", "type": "STRICT_DNS", "load_assignment": {"endpoints": [{"lb_endpoints": [
                {"endpoint": {"address": {"socket_address": {"address": "c.internal", "port_value": 80}}}}]}]}}]}}
        result = self.timed("envoy", yaml.safe_dump(doc))
        self.assertEqual(result.stats["migrated_routes"], 800)

    def test_large_istio_virtual_service(self):
        gateway = {"apiVersion": "networking.istio.io/v1", "kind": "Gateway",
                   "metadata": {"name": "gw", "namespace": "default"},
                   "spec": {"servers": [{"port": {"number": 80, "protocol": "HTTP"}, "hosts": ["big.example.com"]}]}}
        http = [{"match": [{"uri": {"prefix": f"/p-{i:05d}/"}}],
                 "route": [{"destination": {"host": f"s{i}", "port": {"number": 80}}}]} for i in range(500)]
        vs = {"apiVersion": "networking.istio.io/v1", "kind": "VirtualService",
              "metadata": {"name": "vs", "namespace": "default"},
              "spec": {"hosts": ["big.example.com"], "gateways": ["gw"], "http": http}}
        result = self.timed("istio", yaml.safe_dump_all([gateway, vs]))
        self.assertEqual(result.stats["migrated_routes"], 500)

    def test_large_kong_overlapping_routes(self):
        # Every route overlaps the root and its own area; the order check must not compare every pair.
        count = 500
        routes = [{"name": "root", "paths": ["/"]}]
        routes += [{"name": f"site-{i}", "hosts": [f"h{i}.example.test"], "paths": [f"/area/{i}"]} for i in range(count)]
        routes += [{"name": f"path-{i}", "paths": [f"/area/{i}/reports"]} for i in range(count)]
        doc = {"_format_version": "3.0", "services": [{"name": "s", "url": "http://s.internal", "routes": routes}]}
        result = self.timed("kong", yaml.safe_dump(doc), limits=Limits(max_precedence_routes=100))
        self.assertNotIn("refused", {p["labels"]["ferrum-migration/status"] for p in result.config["proxies"]})


class HostileInputTest(unittest.TestCase):
    def assert_fast_rejection(self, platform, text, fmt="yaml", limits=None):
        start = time.perf_counter()
        with self.assertRaises(InputError):
            migrate(platform, text, fmt=fmt, limits=limits)
        self.assertLess(time.perf_counter() - start, 30)

    def test_nginx_token_flood(self):
        self.assert_fast_rejection("nginx", "a " * 50_000 + ";", fmt="nginx", limits=Limits(max_nginx_tokens=10_000))

    def test_yaml_node_flood(self):
        text = "routes: [" + ",".join(["1"] * 20_000) + "]\n"
        self.assert_fast_rejection("kong", text, limits=Limits(max_nodes=5_000))

    def test_alias_bomb_against_translator(self):
        lines = ["_format_version: '3.0'", 'x: &a ["y","y","y","y","y","y","y","y","y","y"]']
        previous = "a"
        for name in "bcdefg":
            lines.append(f"{name}{name}: &{name} [" + ",".join([f"*{previous}"] * 10) + "]")
            previous = name
        self.assert_fast_rejection("kong", "\n".join(lines) + "\n")

    def test_route_budget(self):
        doc = {"_format_version": "3.0", "services": [
            {"name": "s", "url": "http://s.internal", "routes": [{"name": f"r{i}", "paths": [f"/r{i}"]}
                                                               for i in range(60)]}]}
        self.assert_fast_rejection("kong", yaml.safe_dump(doc), limits=Limits(max_routes=50))

    def test_kong_route_order_budget(self):
        routes = [{"name": f"r{i}", "hosts": [f"h{i}.example.test", "*.example.test"], "paths": [f"/r{i}"]}
                  for i in range(60)]
        routes.append({"name": "root", "hosts": ["*.example.test"], "paths": ["/"]})
        doc = {"_format_version": "3.0", "services": [{"name": "s", "url": "http://s.internal", "routes": routes}]}
        self.assert_fast_rejection("kong", yaml.safe_dump(doc), limits=Limits(max_precedence_routes=8))

    def test_traefik_precedence_budget(self):
        routers = {f"r{i}": {"rule": f"PathPrefix(`/p{i}`)", "service": "s"} for i in range(60)}
        doc = {"http": {"routers": routers,
                        "services": {"s": {"loadBalancer": {"servers": [{"url": "http://s.internal:80"}]}}}}}
        self.assert_fast_rejection("traefik", yaml.safe_dump(doc), limits=Limits(max_precedence_routes=50))


if __name__ == "__main__":
    unittest.main()
