import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from a2ui_declarative_tree_sanitizer import (
    A2UIPolicy,
    A2UISanitizeError,
    parse_json_pointer,
    resolve_json_pointer,
    sanitize_a2ui_tree,
)
from a2ui_declarative_tree_sanitizer.cli import main


class TestA2UIDeclarativeTreeSanitizer(unittest.TestCase):
    def test_valid_a2ui_surface_and_data_binding(self):
        surface = {
            "root": "col",
            "components": [
                {"id": "col", "type": "Column", "children": ["txt", "btn"]},
                {"id": "txt", "type": "Text", "text": {"path": "/user/name"}},
                {"id": "btn", "type": "Button", "label": "Save", "action": {"name": "save_profile"}},
            ],
        }
        report = sanitize_a2ui_tree(
            surface,
            policy=A2UIPolicy(allowed_actions=("save_profile",), require_data_model_match=True),
            data_model={"user": {"name": "Ada"}},
        )
        self.assertTrue(report.valid)
        self.assertEqual(report.node_count, 3)
        self.assertEqual(report.max_depth_seen, 2)
        self.assertEqual(report.bound_pointers, ["/user/name"])

    def test_blocks_disallowed_widget_and_javascript_url(self):
        surface = {
            "root": "root",
            "components": [
                {"id": "root", "type": "Column", "children": ["xss", "pic"]},
                {"id": "xss", "type": "Html", "html": "<script>alert(1)</script>"},
                {"id": "pic", "type": "Image", "src": "javascript:alert(1)"},
            ],
        }
        report = sanitize_a2ui_tree(surface)
        self.assertFalse(report.valid)
        codes = {f.code for f in report.findings}
        self.assertIn("DISALLOWED_WIDGET_TYPE", codes)
        self.assertIn("UNSAFE_URL_SCHEME", codes)

    def test_detects_cycle_and_depth_limit(self):
        surface = {
            "root": "a",
            "components": [
                {"id": "a", "type": "Column", "children": ["b"]},
                {"id": "b", "type": "Row", "children": ["a"]},
            ],
        }
        report = sanitize_a2ui_tree(surface)
        self.assertFalse(report.valid)
        self.assertIn("CYCLE_DETECTED", {f.code for f in report.findings})

        deep = {"id": "n0", "type": "Column", "children": [{"id": "n1", "type": "Column", "children": [{"id": "n2", "type": "Text", "text": "hi"}]}]}
        r_deep = sanitize_a2ui_tree(deep, policy=A2UIPolicy(max_depth=2))
        self.assertFalse(r_deep.valid)
        self.assertIn("MAX_DEPTH_EXCEEDED", {f.code for f in r_deep.findings})

    def test_json_pointer_rfc6901_unescape_and_proto_block(self):
        tokens = parse_json_pointer("/a~1b/c~0d/0")
        self.assertEqual(tokens, ["a/b", "c~d", "0"])
        ok, val = resolve_json_pointer({"a/b": {"c~d": ["hello"]}}, "/a~1b/c~0d/0")
        self.assertTrue(ok)
        self.assertEqual(val, "hello")
        with self.assertRaises(A2UISanitizeError):
            parse_json_pointer("/user/__proto__/pollute")

    def test_blocks_unlisted_action_and_inline_handler(self):
        surface = {
            "id": "root",
            "type": "Button",
            "label": "Go",
            "action": {"name": "delete_all"},
            "onClick": "doEvil()",
        }
        report = sanitize_a2ui_tree(surface, policy=A2UIPolicy(allowed_actions=("view_only",)))
        self.assertFalse(report.valid)
        codes = {f.code for f in report.findings}
        self.assertIn("DISALLOWED_ACTION", codes)
        self.assertIn("INLINE_EVENT_HANDLER", codes)

    def test_node_cap_enforcement(self):
        children = [{"id": f"t{i}", "type": "Text", "text": "x"} for i in range(10)]
        tree = {"id": "root", "type": "Column", "children": children}
        report = sanitize_a2ui_tree(tree, policy=A2UIPolicy(max_nodes=5))
        self.assertFalse(report.valid)
        self.assertIn("NODE_COUNT_EXCEEDED", {f.code for f in report.findings})

    def test_cli_demo_and_input(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["--demo", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["demo"])
        self.assertTrue(data["report"]["valid"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "ui.json"
            p.write_text(json.dumps({"id": "t", "type": "Text", "text": "ok"}), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = main(["--input", str(p), "--json"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["valid"])


if __name__ == "__main__":
    unittest.main()
