"""Offline tests: every reply of iHealth is replaced with sample data."""

import asyncio
import json
import logging
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import server  # noqa: E402

logging.disable(logging.CRITICAL)


def diagnostic(name, importance, output=None):
    return {
        "name": name,
        "output": output,
        "run_data": {"h_importance": importance},
        "results": {
            "h_header": f"Header of {name}",
            "h_summary": f"Summary of {name}",
            "solution": [{"id": "K1", "value": "https://example.com/K1"}],
        },
    }


ABSENT = ("The vulnerable configuration (an HTTP/2 profile in use by a virtual server) is not currently present on this "
          "system. The installed version is affected.")
DIAGNOSTICS = {"diagnostics": {"diagnostic": [
    diagnostic("H3", "low", ["These certificates are not currently in use by a virtual server"]),
    diagnostic("D2", "high", [ABSENT]),
    diagnostic("D1", "critical", []),
]}}


class DiagnosticsTest(unittest.TestCase):
    def ask(self, **arguments):
        with patch.object(server, "read_json", return_value=DIAGNOSTICS):
            return server.get_qkview_diagnostics("1", **arguments)

    def test_list_is_short_and_marks_absent_configuration(self):
        items = json.loads(self.ask())["diagnostics"]
        self.assertEqual([item["name"] for item in items], ["D1", "D2", "H3"])
        self.assertEqual([item.get("vulnerable_config") for item in items], [None, "absent", None])
        self.assertNotIn("summary", items[0])

    def test_several_names(self):
        reply = json.loads(self.ask(name="h3, D1,,X9"))
        self.assertEqual([item["name"] for item in reply["diagnostics"]], ["D1", "H3"])
        self.assertEqual(reply["not_found"], ["X9"])
        self.assertIn("summary", reply["diagnostics"][0])

    def test_unknown_name_is_an_error(self):
        self.assertTrue(self.ask(name="X9").startswith("Error: No diagnostic 'X9'"))

    def test_details_follow_filters_and_paging(self):
        reply = json.loads(self.ask(details=True, importance="critical,high", limit=1))
        self.assertEqual(reply["total"], 2)
        self.assertEqual(reply["next_offset"], 1)
        self.assertEqual(reply["diagnostics"][0]["summary"], "Summary of D1")


class FindFileTest(unittest.TestCase):
    def test_exact_path_wins(self):
        self.assertEqual(server.find_file([("a.1", "x"), ("a.1_transformed", "y")], "a.1"), ("a.1", "x"))

    def test_single_variant_is_found(self):
        self.assertEqual(server.find_file([("a.1_transformed", "y")], "a.1"), ("a.1_transformed", "y"))
        self.assertEqual(server.find_file([("a.1_truncated", "z")], "a.1"), ("a.1_truncated", "z"))

    def test_nothing_is_guessed(self):
        self.assertIsNone(server.find_file([("a.1_transformed", "y"), ("a.1_truncated", "z")], "a.1"))
        self.assertIsNone(server.find_file([("a.10_transformed", "y")], "a.1"))


class SelectFilesTest(unittest.TestCase):
    ENTRIES = [("var/log/audit", "1"), ("var/log/ltm.1", "2"), ("var/log/apm", "3")]

    def paths(self, path_filter):
        return [path for path, _ in server.select_files(self.ENTRIES, path_filter)]

    def test_filters(self):
        self.assertEqual(self.paths(""), ["var/log/audit", "var/log/ltm.1", "var/log/apm"])
        self.assertEqual(self.paths("/var/log/AUDIT"), ["var/log/audit"])
        self.assertEqual(self.paths("var/log/ltm*, audit"), ["var/log/audit", "var/log/ltm.1"])

    def test_sizes(self):
        self.assertEqual(server.parse_file_sizes('<files><file size="7" id="a">x</file><file id="b">y</file></files>'), {"a": 7})


class CollectPageTest(unittest.TestCase):
    LINES = ["a", "b", "HIT", "c", "HIT", "d", "e", "f", "HIT"]

    def page(self, start_line=1, max_lines=100, context=1):
        return server.collect_page(self.LINES, server.build_matcher("hit", False), start_line, max_lines, context)

    def test_overlaps_are_merged(self):
        page = self.page()
        self.assertEqual(page["lines"], ["2-b", "3:HIT", "4-c", "5:HIT", "6-d", "--", "8-f", "9:HIT"])
        self.assertEqual((page["total"], page["matched"], page["shown"]), (9, 3, 7))

    def test_pages_join_without_gaps(self):
        lines, start = [], 1
        while start:
            page = self.page(start, 2)
            lines += [line for line in page["lines"] if line != "--"]
            start = page["next_line"]
        self.assertEqual(lines, ["2-b", "3:HIT", "4-c", "5:HIT", "6-d", "8-f", "9:HIT"])

    def test_without_search(self):
        page = server.collect_page(self.LINES, None, 2, 2, 3)
        self.assertEqual((page["lines"], page["next_line"], page["total"]), (["b", "HIT"], 4, 9))


class SearchTest(unittest.TestCase):
    FILES = {"var/log/audit": ["x", "HIT 1", "y", "z", "HIT 2", "w"], "var/log/ltm": ["HIT 3"]}
    SIZES = {"var/log/audit": 100, "var/log/ltm": 10}

    def search(self, **arguments):
        self.order = []

        def lines(client, token, qkview_id, file_id, stats, max_bytes=0):
            self.order.append(file_id)
            yield from self.FILES[file_id]

        with patch.object(server, "get_file_list", return_value=[(path, path) for path in self.FILES]), \
                patch.object(server, "get_auth_token", return_value="token"), \
                patch.object(server, "SEARCH_WORKERS", 1), \
                patch.dict(server._file_sizes, {"1": self.SIZES}), \
                patch.object(server, "iter_file_lines", lines):
            return server.search_qkview_logs("1", "hit", **arguments)

    def test_small_files_first(self):
        reply = self.search()
        self.assertEqual(self.order, ["var/log/ltm", "var/log/audit"])
        self.assertIn("3 lines match 'hit', 3 shown. Searched 2 of 2 files", reply)
        self.assertTrue(reply.endswith("\n\nvar/log/audit:2:HIT 1\nvar/log/audit:5:HIT 2\nvar/log/ltm:1:HIT 3"))

    def test_context(self):
        reply = self.search(path_filter="audit", context=1)
        self.assertTrue(reply.endswith(
            "\n\nvar/log/audit-1-x\nvar/log/audit:2:HIT 1\nvar/log/audit-3-y\n"
            "var/log/audit-4-z\nvar/log/audit:5:HIT 2\nvar/log/audit-6-w"))

    def test_max_matches_counts_matches_only(self):
        reply = self.search(path_filter="audit", context=1, max_matches=1)
        self.assertIn("2 lines match 'hit', 1 shown.", reply)
        self.assertTrue(reply.endswith("audit-1-x\nvar/log/audit:2:HIT 1\nvar/log/audit-3-y"))


class ManagementLevelTest(unittest.TestCase):
    TEXT = ('sys db provision.afm.extramb {\n    default-value "0"\n    value "7"\n}\n'
            'sys db provision.extramb {\n    default-value "0"\n    scf-config "true"\n    value "%s"\n'
            '    value-range "integer min:0 max:8192"\n}\n'
            'sys db provision.tomcat.extramb {\n    default-value "0"\n    value "9"\n}\n')

    def test_levels(self):
        for value, level in (("0", "Small"), ("200", "Medium"), ("500", "Large"), ("4096", "Manual(4096)")):
            self.assertEqual(server.management_level(self.TEXT % value), level)

    def test_unknown_is_not_small(self):
        self.assertEqual(server.management_level(""), "")
        self.assertEqual(server.management_level(self.TEXT.replace("provision.extramb", "provision.other")), "")

    def test_overview(self):
        modules = server.build_overview("1", {}, {}, {"db": self.TEXT % "500"})["license"]["modules"]
        self.assertEqual(modules, [{"name": "Management (MGMT)", "provisioned": "Large"}])
        self.assertNotIn("license", server.build_overview("1", {}, {}, {}))


class SchemaTest(unittest.TestCase):
    def test_qkview_id_is_required(self):
        tools = [tool for tool in asyncio.run(server.mcp.list_tools()) if "qkview_id" in tool.inputSchema["properties"]]
        self.assertEqual(len(tools), 14)
        for tool in tools:
            self.assertIn("qkview_id", tool.inputSchema.get("required", []), tool.name)


if __name__ == "__main__":
    unittest.main()
