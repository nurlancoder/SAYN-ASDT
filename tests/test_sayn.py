"""Offline tests: everything runs against local servers or stubs."""
import asyncio
import json
import logging
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest.mock import patch

from aiohttp import web

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import sayn  # noqa: E402

LOGGER = logging.getLogger("test")
LOGGER.addHandler(logging.NullHandler())
LOGGER.propagate = False


def make_args(**overrides):
    defaults = dict(
        url="example.com", dns_server=None, retries=1, timeout=3, user_agent=None, proxy=None,
        concurrency=10, delay=0, quiet=True, probe=False, ports=False, ssl=False, takeover=False,
        axfr=False, recursive=False, wordlist=None, crt_only=False, brute_only=False,
        filter=None, exclude=None, alive_only=False, output=None, format="txt",
    )
    return Namespace(**{**defaults, **overrides})


class ScopeTest(unittest.TestCase):
    def test_accepts_domain_and_subdomains_only(self):
        self.assertTrue(sayn.is_in_scope("example.com", "example.com"))
        self.assertTrue(sayn.is_in_scope("a.b.example.com", "example.com"))
        self.assertFalse(sayn.is_in_scope("notexample.com", "example.com"))


class ProxyTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.seen = []

        async def handler(request):
            self.seen.append(request.raw_path)
            return web.Response(text="<title>Through proxy</title>", content_type="text/html")

        self.runner = web.ServerRunner(web.Server(handler))
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.proxy = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"

    async def asyncTearDown(self):
        await self.runner.cleanup()

    async def test_probe_goes_through_proxy(self):
        result = await sayn.HTTPProber(3, proxy=self.proxy).probe_http("host.invalid")
        self.assertEqual(result["http_status"], 200)
        self.assertEqual(result["title"], "Through proxy")
        self.assertTrue(any("host.invalid" in path for path in self.seen))

    async def test_probe_without_proxy_cannot_reach_host(self):
        result = await sayn.HTTPProber(3).probe_http("host.invalid")
        self.assertIsNone(result["http_status"])
        self.assertEqual(self.seen, [])


class RecursiveTest(unittest.IsolatedAsyncioTestCase):
    async def run_scan(self, records, wildcard=()):
        async def resolve(name, loop):
            if name in records:
                return "192.0.2.1"
            return "192.0.2.9" if any(name.endswith(f".{w}") for w in wildcard) else None

        with tempfile.TemporaryDirectory() as tmp:
            wordlist = os.path.join(tmp, "words.txt")
            Path(wordlist).write_text("dev\napi\n", encoding="utf-8")
            args = make_args(recursive=True, brute_only=True, wordlist=wordlist)
            scanner = sayn.SubdomainScanner(args, LOGGER)
            scanner.dns_resolver.resolve_ip = resolve
            await scanner.scan("example.com")
        return sorted(r["subdomain"] for r in scanner.results), scanner

    async def test_finds_nested_subdomains_up_to_depth_limit(self):
        found, scanner = await self.run_scan({
            "dev.example.com", "api.dev.example.com", "dev.api.dev.example.com",
            "api.dev.api.dev.example.com",
        })
        self.assertEqual(found, ["api.dev.example.com", "dev.api.dev.example.com", "dev.example.com"])
        self.assertEqual(scanner.stats["recursive"], 2)

    async def test_skips_wildcard_parents(self):
        found, _ = await self.run_scan({"dev.example.com"}, wildcard=["dev.example.com"])
        self.assertEqual(found, ["dev.example.com"])


class CertificateTest(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("openssl"):
            raise unittest.SkipTest("openssl is not installed")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.cert, cls.key = (os.path.join(cls.tmp.name, n) for n in ("cert.pem", "key.pem"))
        config = os.path.join(cls.tmp.name, "openssl.cnf")
        Path(config).write_text(
            "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n"
            "[dn]\nO=Test Issuer\nCN=host.test\n[ext]\nsubjectAltName=DNS:host.test\n", encoding="utf-8")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
                        "-config", config, "-keyout", cls.key, "-out", cls.cert],
                       check=True, capture_output=True)

    async def asyncSetUp(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert, self.key)
        self.server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0, ssl=context)
        self.port = self.server.sockets[0].getsockname()[1]
        self.trusted = ssl.create_default_context(cafile=self.cert)

    async def asyncTearDown(self):
        self.server.close()

    async def test_reports_valid_certificate(self):
        cert = await sayn.check_certificate("host.test", "127.0.0.1", self.port, self.trusted)
        self.assertTrue(cert["valid"])
        self.assertEqual(cert["issuer"], "Test Issuer")
        self.assertIn(cert["days_left"], (29, 30))

    async def test_reports_untrusted_certificate(self):
        cert = await sayn.check_certificate("host.test", "127.0.0.1", self.port)
        self.assertFalse(cert["valid"])
        self.assertIn("self", cert["error"])

    async def test_reports_hostname_mismatch(self):
        cert = await sayn.check_certificate("other.test", "127.0.0.1", self.port, self.trusted)
        self.assertFalse(cert["valid"])
        self.assertIn("other.test", cert["error"])

    async def test_returns_none_without_tls_service(self):
        self.server.close()
        await self.server.wait_closed()
        self.assertIsNone(await sayn.check_certificate("host.test", "127.0.0.1", self.port))


class DnsServerTest(unittest.IsolatedAsyncioTestCase):
    async def test_custom_server_is_used_for_lookups(self):
        resolver = sayn.DNSResolver("192.0.2.53", retries=1)
        self.assertEqual(resolver.resolver.nameservers, ["192.0.2.53"])
        with patch.object(resolver, "_query_custom_server", return_value="192.0.2.7") as query:
            ip = await resolver.resolve_ip("a.example.com", asyncio.get_running_loop())
        self.assertEqual(ip, "192.0.2.7")
        query.assert_called_once_with("a.example.com")


class OutputTest(unittest.TestCase):
    def test_every_format_includes_the_certificate(self):
        certificate = {"valid": False, "error": "<expired>"}
        with tempfile.TemporaryDirectory() as tmp:
            for fmt in ("txt", "json", "csv", "html"):
                path = os.path.join(tmp, f"out.{fmt}")
                scanner = sayn.SubdomainScanner(make_args(output=path, format=fmt), LOGGER)
                scanner.results = [{"subdomain": "a.example.com", "ip": "192.0.2.1", "certificate": certificate}]
                scanner.save_results()
                text = Path(path).read_text(encoding="utf-8")
                self.assertIn("&lt;expired&gt;" if fmt == "html" else "<expired>", text, fmt)
                if fmt == "json":
                    self.assertEqual(json.loads(text)["subdomains"][0]["certificate"], certificate)


class ArgumentTest(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "sayn.py"), "-u", "example.invalid", *args],
                              capture_output=True, text=True, encoding="utf-8", timeout=30,
                              env={**os.environ, "PYTHONIOENCODING": "utf-8"}).stderr

    def test_rejects_unusable_combinations(self):
        self.assertIn("--recursive requires --wordlist", self.run_cli("--recursive"))
        self.assertIn("--proxy must start with", self.run_cli("--proxy", "localhost:8080"))
        self.assertIn("must be an IP address", self.run_cli("--dns-server", "nope"))


if __name__ == "__main__":
    unittest.main()
