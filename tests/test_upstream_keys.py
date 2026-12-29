"""Backends whose names, paths or cookies contain separators keep upstreams of their own."""

import unittest

import yaml

from helpers import assert_structurally_valid, codes, migrate, one_proxy, upstream_of
from ferrum_migration.model import TlsSpec

ENVOY_TYPE = "type.googleapis.com/envoy.extensions."


class UpstreamKeysTest(unittest.TestCase):
    def assert_upstreams(self, convert, routes):
        """``routes`` holds (path, what the source has for it, first target host, CA file), tried in both orders."""
        results = []
        for ordered in (routes, routes[::-1]):
            with self.subTest(paths=[route[0] for route in ordered]):
                config, report = convert([route[:2] for route in ordered])
                assert_structurally_valid(self, config)
                for path, _source, host, ca_file in ordered:
                    upstream = upstream_of(config, one_proxy(self, config, path))
                    self.assertEqual((upstream["targets"][0]["host"], upstream.get("backend_tls_server_ca_cert_path")),
                                     (host, ca_file))
                results.append((config, report))
        return results

    def test_tls_settings_with_separators(self):
        self.assertEqual(len({TlsSpec(**fields).key() for fields in (
            {"ca_path": "/a|/b", "client_cert_path": "/c"}, {"ca_path": "/a", "client_cert_path": "/b|/c"},
            {"sni": "a|b"}, {"sni": "a", "san_allow_list": ["b"]},
            {"san_allow_list": ["a,b"]}, {"san_allow_list": ["a", "b"]})}), 6)
        self.assertEqual(TlsSpec().key(), TlsSpec(ca_path="", sni="").key())

    def test_envoy_cluster_and_hash_key(self):
        def cluster(name, host, **fields):
            return {"name": name, "type": "STRICT_DNS", "lb_policy": "RING_HASH", **fields, "load_assignment": {
                "endpoints": [{"lb_endpoints": [{"endpoint": {"address": {"socket_address": {
                    "address": host, "port_value": 443}}}}]}]}}

        def convert(routes):
            text = yaml.safe_dump({"static_resources": {"listeners": [{
                "name": "l", "address": {"socket_address": {"address": "0.0.0.0", "port_value": 80}},
                "filter_chains": [{"filters": [{"name": "envoy.filters.network.http_connection_manager",
                                                "typed_config": {"route_config": {"virtual_hosts": [{
                                                    "name": "v", "domains": ["*"], "routes": [
                                                        {"match": {"path_separated_prefix": path}, "route": action}
                                                        for path, action in routes]}]},
                                                    "http_filters": [{"name": "envoy.filters.http.router"}]}}]}]}],
                "clusters": [cluster("c", "a.internal"), cluster("c|cookie:s", "b.internal", transport_socket={
                    "name": "envoy.transport_sockets.tls", "typed_config": {
                        "@type": ENVOY_TYPE + "transport_sockets.tls.v3.UpstreamTlsContext", "max_session_keys": 0,
                        "common_tls_context": {"validation_context": {"trusted_ca": {"filename": "/ca.pem"}}}}})]}})
            result, report, _ = migrate("envoy", text)
            return result.config, report

        routes = [("/a", {"cluster": "c", "hash_policy": [{"cookie": {"name": "s|ip", "ttl": "60s", "path": "/"}}]},
                   "a.internal", None),
                  ("/b", {"cluster": "c|cookie:s", "hash_policy": [{"connection_properties": {"source_ip": True}}]},
                   "b.internal", "/ca.pem")]
        for config, report in self.assert_upstreams(convert, routes):
            self.assertEqual({one_proxy(self, config, path)["backend_scheme"] for path in ("/a", "/b")},
                             {"http", "https"})
            self.assertIn("envoy-upstream-tls", codes(report, "error"))

    def test_nginx_upstream_block_and_direct_backend(self):
        def convert(routes):
            locations = " ".join(f"location {path}/ {{ {setting} }}" for path, setting in routes)
            result, report, _ = migrate(
                "nginx", "http { upstream pool { server a.internal:443; } upstream pool|https|v|ca { server "
                f"b.internal:443; }} server {{ listen 80; {locations} }} }}", "nginx")
            return result.config, report

        def tls(target, ca_file, cert="/cert", key="/key"):
            return (f"proxy_pass https://{target}; proxy_ssl_verify on; proxy_ssl_server_name on; "
                    f"proxy_ssl_name x.test; proxy_ssl_trusted_certificate {ca_file}; proxy_ssl_certificate {cert}; "
                    f"proxy_ssl_certificate_key {key};")

        for target, host in (("pool", "a.internal"), ("d.internal", "d.internal")):
            self.assert_upstreams(convert, [("/x", tls(target, "/p", "/q|/r", "/s"), host, "/p"),
                                            ("/y", tls(target, "/p|/q", "/r", "/s"), host, "/p|/q")])
        self.assert_upstreams(convert, [("/x", tls("pool", "ca|https|v|other"), "a.internal", "ca|https|v|other"),
                                        ("/y", tls("pool|https|v|ca", "other"), "b.internal", "other")])

    def test_traefik_service_and_transport(self):
        def service(host, scheme="https", **fields):
            return {"loadBalancer": {"servers": [{"url": f"{scheme}://{host}-{number}.internal"} for number in (1, 2)],
                                     **fields}}

        def convert(routes):
            result, report, _ = migrate("traefik", yaml.safe_dump({"http": {
                "routers": {f"r{number}": {"rule": f"PathPrefix(`{path}`)", "service": name}
                            for number, (path, name) in enumerate(routes)},
                "serversTransports": {"one": {"rootCAs": ["/p|https|v|/q"]}, "two": {"rootCAs": ["/q"]}},
                "services": {"s": service("a", serversTransport="one"),
                             "s|https|v|/p": service("b", serversTransport="two"),
                             "weighted:s": service("c", "http"),
                             "s|http|v|||||": {"weighted": {"services": [{"name": "plain", "weight": 1}]}},
                             "plain": service("d", "http")}}}), traefik_controls_asserted=True)
            return result.config, report

        self.assert_upstreams(convert, [("/x", "s", "a-1.internal", "/p|https|v|/q"),
                                        ("/y", "s|https|v|/p", "b-1.internal", "/q")])
        self.assert_upstreams(convert, [("/x", "weighted:s", "c-1.internal", None),
                                        ("/y", "s|http|v|||||", "d-1.internal", None)])

    def test_istio_destination(self):
        def resource(kind, name, spec):
            return {"apiVersion": "networking.istio.io/v1", "kind": kind,
                    "metadata": {"name": name, "namespace": "istio-system"}, "spec": spec}

        short, long = "b.example.net", "b.example.net:80|https|v|/p"
        docs = [resource("Gateway", "gw", {"selector": {"istio": "ingressgateway"}, "servers": [
            {"port": {"number": 80, "name": "http", "protocol": "HTTP"}, "hosts": ["a.example.com"]}]})]
        for name, host, address, ca_file in (("s", short, "10.0.0.1", "/p:80|https|v|/q"),
                                             ("l", long, "10.0.0.2", "/q")):
            docs.append(resource("ServiceEntry", name, {
                "hosts": [host], "ports": [{"number": 80, "name": "http", "protocol": "HTTP"}],
                "resolution": "STATIC", "endpoints": [{"address": address}]}))
            docs.append(resource("DestinationRule", name, {"host": host, "trafficPolicy": {
                "tls": {"mode": "SIMPLE", "sni": "x.test", "caCertificates": ca_file}}}))

        def convert(routes):
            service = resource("VirtualService", "a", {"hosts": ["a.example.com"], "gateways": ["gw"], "http": [
                {"match": [{"uri": {"prefix": path}}], "route": [{"destination": {
                    "host": host, "port": {"number": 80}}}]} for path, host in routes]})
            result, report, _ = migrate("istio", yaml.safe_dump_all([*docs, service]))
            return result.config, report

        self.assert_upstreams(convert, [("/x", short, "10.0.0.1", "/p:80|https|v|/q"),
                                        ("/y", long, "10.0.0.2", "/q")])


if __name__ == "__main__":
    unittest.main()
