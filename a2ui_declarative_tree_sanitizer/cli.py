"""CLI entrypoint for a2ui-declarative-tree-sanitizer."""
import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from .core import A2UIPolicy, A2UISanitizeError, sanitize_a2ui_tree


def _demo_surface() -> Dict[str, Any]:
    return {
        "root": "main",
        "components": [
            {"id": "main", "type": "Column", "children": ["title", "img", "submit"]},
            {"id": "title", "type": "Text", "text": {"path": "/order/summary"}},
            {"id": "img", "type": "Image", "src": "https://cdn.example.com/item.png"},
            {"id": "submit", "type": "Button", "label": "Confirm", "action": {"name": "confirm_order"}},
        ],
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="a2ui-declarative-tree-sanitizer",
        description="Validate A2UI / Open-JSON-UI declarative component trees.",
    )
    parser.add_argument("--demo", action="store_true", help="Run built-in A2UI surface validation demo")
    parser.add_argument("--input", type=str, help="Path to JSON file containing an A2UI surface or nested tree")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    if args.demo:
        report = sanitize_a2ui_tree(
            _demo_surface(),
            policy=A2UIPolicy(allowed_actions=("confirm_order",)),
            data_model={"order": {"summary": "2x GPU Compute Nodes"}},
        )
        print(json.dumps({"demo": True, "report": report.to_dict()}, indent=2))
        return 0

    if not args.input:
        parser.error("Provide --input <path> or --demo")

    try:
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
        surface = payload.get("surface", payload) if isinstance(payload, dict) else payload
        data_model = payload.get("data_model") if isinstance(payload, dict) else None
        report = sanitize_a2ui_tree(surface, data_model=data_model)
    except (OSError, json.JSONDecodeError, A2UISanitizeError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(f"valid={report.valid} nodes={report.node_count} depth={report.max_depth_seen}")
    return 0 if report.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
