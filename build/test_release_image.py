"""Behavioral contract tests for a published Context1337 image."""

import json
import os
import re
import sqlite3
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid


def _source_version():
    """Read the release version from its single source of truth in buildinfo."""
    version_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        os.pardir,
        "internal",
        "buildinfo",
        "version.go",
    )
    with open(version_path, encoding="utf-8") as handle:
        match = re.search(r'^const Version = "([^"]+)"$', handle.read(), re.MULTILINE)
    if match is None:
        raise AssertionError(f"cannot read const Version from {version_path}")
    return match.group(1)


class ReleaseImageContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = os.environ.get("CONTEXT1337_RELEASE_IMAGE")
        if not cls.image:
            raise unittest.SkipTest("CONTEXT1337_RELEASE_IMAGE is not set")

        cls.container = f"context1337-release-test-{uuid.uuid4().hex[:12]}"
        cls.api_key = "release-contract-test"
        subprocess.run(
            [
                "docker",
                "run",
                "--detach",
                "--rm",
                "--name",
                cls.container,
                "--publish",
                "127.0.0.1::1337",
                "--env",
                f"ABOUTSECURITY_API_KEY={cls.api_key}",
                cls.image,
            ],
            check=True,
            capture_output=True,
            text=True,
        )

        try:
            port_result = subprocess.run(
                ["docker", "port", cls.container, "1337/tcp"],
                check=True,
                capture_output=True,
                text=True,
            )
            cls.port = int(port_result.stdout.strip().rsplit(":", 1)[1])
            cls.base_url = f"http://127.0.0.1:{cls.port}"
            cls._wait_until_ready()
        except Exception:
            cls._dump_logs()
            cls._remove_container()
            raise

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "container", None):
            cls._remove_container()

    @classmethod
    def _remove_container(cls):
        subprocess.run(
            ["docker", "rm", "--force", cls.container],
            check=False,
            capture_output=True,
            text=True,
        )

    @classmethod
    def _dump_logs(cls):
        result = subprocess.run(
            ["docker", "logs", cls.container],
            check=False,
            capture_output=True,
            text=True,
        )
        if result.stdout or result.stderr:
            print(result.stdout + result.stderr)

    @classmethod
    def _wait_until_ready(cls):
        deadline = time.monotonic() + 90
        last_error = None
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"{cls.base_url}/health", timeout=2) as response:
                    if response.read() == b"OK":
                        return
            except (OSError, urllib.error.URLError) as exc:
                last_error = exc
            time.sleep(0.25)
        raise AssertionError(f"release image did not become ready: {last_error}")

    @classmethod
    def _get_json(cls, path):
        request = urllib.request.Request(
            f"{cls.base_url}{path}",
            headers={"Authorization": f"Bearer {cls.api_key}"},
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response)

    @classmethod
    def _post_mcp(cls, payload, session_id=None, extra_headers=None):
        headers = {
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {cls.api_key}",
            "Content-Type": "application/json",
        }
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        if extra_headers:
            headers.update(extra_headers)
        request = urllib.request.Request(
            f"{cls.base_url}/mcp",
            data=json.dumps(payload).encode(),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=15) as response:
            body = response.read().decode()
            response_headers = response.headers

        data_lines = [line[5:].strip() for line in body.splitlines() if line.startswith("data:")]
        if not data_lines:
            raise AssertionError(f"MCP response did not contain an SSE data event: {body[:500]}")
        return json.loads(data_lines[-1]), response_headers

    @classmethod
    def _initialize_mcp(cls, extra_headers=None):
        payload, headers = cls._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "release-contract-test", "version": "1"},
                },
            },
            extra_headers=extra_headers,
        )
        session_id = headers.get("Mcp-Session-Id")
        if not session_id:
            raise AssertionError(f"MCP initialize omitted session ID: {headers}")
        return payload, session_id

    @classmethod
    def _call_tool(cls, name, arguments, extra_headers=None):
        _, session_id = cls._initialize_mcp(extra_headers=extra_headers)
        response, _ = cls._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            session_id,
            extra_headers=extra_headers,
        )
        content = response["result"]["content"]
        if not content or content[0].get("type") != "text":
            raise AssertionError(f"tool response omitted text content: {response}")
        return json.loads(content[0]["text"])

    @classmethod
    def _search_security(cls, query, resource_type=None, **extra_arguments):
        initialize, session_id = cls._initialize_mcp()
        arguments = {"query": query}
        if resource_type:
            arguments["type"] = resource_type
        arguments.update(extra_arguments)
        response, _ = cls._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "search_security",
                    "arguments": arguments,
                },
            },
            session_id,
        )
        content = response["result"]["content"]
        if not content or content[0].get("type") != "text":
            raise AssertionError(f"search response omitted text content: {response}")
        return initialize, json.loads(content[0]["text"])

    def test_default_image_exposes_nuclei_as_a_secondary_vulnerability_source(self):
        payload = self._get_json("/api/stats")
        nuclei_rows = [
            row
            for row in payload.get("stats", [])
            if row.get("type") == "vuln" and row.get("source") == "nuclei"
        ]

        self.assertEqual(len(nuclei_rows), 1, payload)
        self.assertGreaterEqual(nuclei_rows[0].get("count", 0), 3_000, payload)

    def test_default_image_exposes_the_supported_http_categories(self):
        for category in (
            "nuclei-cve",
            "nuclei-cnvd",
            "nuclei-vulnerability",
            "nuclei-misconfiguration",
            "nuclei-default-login",
        ):
            payload = self._get_json(
                "/api/resources?type=vuln&source=nuclei&category="
                f"{urllib.parse.quote(category)}&limit=1"
            )
            self.assertGreater(payload.get("total", 0), 0, (category, payload))

    def test_builtin_database_uses_current_fts_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            database_path = os.path.join(directory, "builtin.db")
            subprocess.run(
                [
                    "docker",
                    "cp",
                    f"{self.container}:/app/data/builtin.db",
                    database_path,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            with sqlite3.connect(database_path) as database:
                row = database.execute(
                    "SELECT value FROM meta WHERE key='fts_contract_version'"
                ).fetchone()

        self.assertEqual(row, ("go-security-tokenizer-v3",))

    def test_image_records_the_resolved_nuclei_revision(self):
        result = subprocess.run(
            ["docker", "image", "inspect", self.image],
            check=True,
            capture_output=True,
            text=True,
        )
        image_config = json.loads(result.stdout)[0]["Config"]
        revision = image_config.get("Labels", {}).get(
            "org.opencontainers.image.nuclei-templates.revision"
        )
        environment = dict(
            item.split("=", 1)
            for item in image_config.get("Env", [])
            if "=" in item
        )

        self.assertRegex(revision or "", re.compile(r"^[0-9a-f]{40}$"))
        self.assertEqual(environment.get("NUCLEI_MIN_SEVERITY"), "high")
        self.assertEqual(
            environment.get("NUCLEI_TEMPLATES_DIR"),
            f"/app/data/nuclei-templates-{revision}",
        )

    def test_nuclei_detail_includes_the_original_template_yaml(self):
        resources = self._get_json("/api/resources?type=vuln&source=nuclei&limit=1")
        self.assertGreater(resources.get("total", 0), 0, resources)
        name = resources["items"][0]["name"]
        stable_id = f"absec://nuclei/vuln/{urllib.parse.quote(name, safe='')}"

        _, headers = self._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "release-contract-test", "version": "1"},
                },
            }
        )
        session_id = headers.get("Mcp-Session-Id")
        self.assertTrue(session_id, headers)
        detail, _ = self._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "fetch_security",
                    "arguments": {"id": stable_id, "depth": "full"},
                },
            },
            session_id,
        )

        self.assertIn("# Nuclei Template", json.dumps(detail))
        self.assertIn("```yaml", json.dumps(detail))

    def test_rest_resource_lists_expose_stable_ids_usable_by_fetch_security(self):
        listed = self._get_json("/api/resources?type=skill&limit=5")
        self.assertGreater(listed.get("total", 0), 0, listed)
        item = listed["items"][0]
        self.assertIsInstance(item.get("id"), int, item)
        stable_id = item.get("stable_id", "")
        self.assertTrue(stable_id.startswith("absec://"), item)

        detail = self._call_tool("fetch_security", {"id": stable_id})
        self.assertEqual(detail.get("id"), stable_id, detail)
        rest_detail = self._get_json(f"/api/resources/{item['id']}")
        self.assertEqual(rest_detail.get("stable_id"), stable_id, rest_detail)
        self.assertTrue(rest_detail.get("body"), rest_detail)

        searched = self._get_json("/api/resources?type=skill&q=sql+injection&limit=5")
        self.assertGreater(searched.get("total", 0), 0, searched)
        for search_item in searched["items"]:
            self.assertTrue(
                str(search_item.get("stable_id", "")).startswith("absec://"),
                search_item,
            )
        self._call_tool("fetch_security", {"id": searched["items"][0]["stable_id"]})

    def test_release_reports_version_and_security_concepts_v7(self):
        initialize, result = self._search_security("360", "vuln")

        self.assertEqual(
            initialize["result"]["serverInfo"]["version"], _source_version()
        )
        self.assertEqual(result["search_version"], "security-concepts-v7")

    def test_vuln_filters_accept_any_case_and_across_source_spellings(self):
        _, result = self._search_security("weblogic", "vuln", product="WebLogic")
        self.assertEqual(result["status"], "matched", result)
        self.assertGreater(result["total"], 0, result)

        _, result = self._search_security("Apache", "vuln", severity="critical")
        self.assertEqual(result["status"], "matched", result)
        self.assertGreater(result["total"], 0, result)

    def test_negative_ref_offset_is_clamped(self):
        result = self._call_tool(
            "fetch_security",
            {
                "id": "absec://builtin/skill/ad-domain-attack",
                "depth": "full",
                "ref_offset": -1,
                "ref_limit": 2,
            },
        )
        self.assertGreaterEqual(result["ref_total"], 2, result)
        self.assertEqual(len(result["references"]), 2, result)

    def test_read_file_offset_beyond_end_reports_zero_lines(self):
        result = self._call_tool(
            "fetch_security",
            {
                "id": "absec://builtin/dict/auth%2Fpassword%2Fpassword-top100.txt",
                "offset": 999999,
                "limit": 5,
            },
        )
        self.assertGreater(result["total_lines"], 0, result)
        self.assertEqual(result["returned_lines"], 0, result)
        self.assertEqual(result["content"], "", result)

    def test_full_mode_get_skill_paginates_references(self):
        headers = {"X-Tool-Mode": "full"}
        result = self._call_tool(
            "get_skill",
            {
                "id": "absec://builtin/skill/ad-domain-attack",
                "depth": "full",
                "ref_offset": 2,
                "ref_limit": 2,
            },
            extra_headers=headers,
        )
        self.assertGreaterEqual(result["ref_total"], 4, result)
        self.assertEqual(len(result["references"]), 2, result)

    def test_chinese_product_query_uses_pinyin_fallback(self):
        _, result = self._search_security("天擎 360 sqli", "vuln")

        self.assertEqual(result["status"], "matched", result)
        self.assertEqual(result["items"][0]["id"], "absec://nuclei/vuln/CNVD-2021-32799")
        self.assertEqual(result["resolution"]["mode"], "transliterated")
        self.assertEqual(result["resolution"]["effective_query"], "tianqing 360 sqli")
        self.assertEqual(
            result["resolution"]["transliterations"],
            [{"from": "天擎", "to": "tianqing"}],
        )
        self.assertEqual(result["attempted_strategies"], ["exact", "pinyin"])

    def test_overconstrained_pinyin_query_returns_guidance_without_dropping_terms(self):
        _, result = self._search_security(
            "zzzznothing 天擎 qqqqnothing wwwwnothing yyyynothing", "vuln"
        )

        self.assertEqual(result["status"], "no_match", result)
        self.assertEqual(result["items"], [])
        self.assertEqual(result["attempted_strategies"], ["exact", "pinyin"])
        self.assertEqual(
            [item["action"] for item in result["retry_guidance"]],
            ["translate_to_english", "reduce_keywords"],
        )
        self.assertNotIn("resolution", result)

    def test_cross_type_search_answers_a_vulnerability_only_query(self):
        _, result = self._search_security("天擎 360 sqli")

        self.assertEqual(result["status"], "matched", result)
        self.assertEqual(result["items"][0]["id"], "absec://nuclei/vuln/CNVD-2021-32799")
        self.assertEqual(result["items"][0]["type"], "vuln")
        self.assertNotIn('type="vuln"', result["hint"])


if __name__ == "__main__":
    unittest.main()
