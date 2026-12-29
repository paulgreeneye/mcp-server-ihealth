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


class SchemaTest(unittest.TestCase):
    def test_qkview_id_is_required(self):
        tools = [tool for tool in asyncio.run(server.mcp.list_tools()) if "qkview_id" in tool.inputSchema["properties"]]
        self.assertEqual(len(tools), 14)
        for tool in tools:
            self.assertIn("qkview_id", tool.inputSchema.get("required", []), tool.name)


if __name__ == "__main__":
    unittest.main()
