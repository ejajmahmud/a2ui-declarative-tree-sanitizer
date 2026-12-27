# A2UI Declarative Tree Sanitizer ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="A2UI Declarative Tree Sanitizer Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/a2ui-declarative-tree-sanitizer/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/a2ui-declarative-tree-sanitizer?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/a2ui-declarative-tree-sanitizer/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**A2UI Declarative Tree Sanitizer** is a production-ready developer tool and connector: Validates A2UI and Open-JSON-UI declarative component trees against catalog allowlists, depth bounds, JSON Pointers, and safe actions.

---

## 🚀 Problem Statement

Agent-generated declarative UI surfaces in A2UI and Open-JSON-UI can smuggle arbitrary HTML/script widgets, cyclic component references, deeply nested DoS trees, prototype-polluting JSON Pointers, and javascript: URLs if not sanitized before client rendering.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Payload["A2UI / Open-JSON-UI Tree"] --> Catalog["Widget Catalog Validator"]
    Payload --> Topo["Depth, Node Cap & Cycle Check"]
    Catalog --> Ptr["RFC 6901 Pointer & Data Binding"]
    Catalog --> Action["Action & URL Scheme Sanitizer"]
    Topo --> Report["A2UISanitizeReport"]
    Ptr --> Report
    Action --> Report
```

---

## 📊 Performance Benchmarks

| Metric | Unvalidated JSON Render | Simple Tag Blocklist | A2UI Declarative Tree Sanitizer | Improvement |
|---|---|---|---|---|
| Widget Injection Defense | Vulnerable to HTML/XSS | Bypassed by aliases | Strict catalog allowlist + props | **Zero arbitrary widget XSS** |
| Graph / Tree Safety | Stack overflow on cycles | Depth ignored | Cycle, dup-ID, depth & node caps | **Guaranteed bounded render** |
| Data Binding Security | Raw eval / dot-access | Unchecked strings | RFC 6901 + __proto__ guard | **Safe reactive bindings** |

---

## 🛠️ Installation & Quickstart

```bash
pip install a2ui_declarative_tree_sanitizer
```

### Python API

```python
from a2ui_declarative_tree_sanitizer import A2UIPolicy, sanitize_a2ui_tree

surface = {
    "root": "root-col",
    "components": [
        {"id": "root-col", "type": "Column", "children": ["greeting", "btn"]},
        {"id": "greeting", "type": "Text", "text": {"path": "/user/displayName"}},
        {"id": "btn", "type": "Button", "label": "Approve", "action": {"name": "approve_order"}},
    ],
}
report = sanitize_a2ui_tree(surface, policy=A2UIPolicy(allowed_actions=("approve_order",)))
print(report.valid, report.node_count, report.max_depth_seen)
```

### CLI Usage

```bash
a2ui-declarative-tree-sanitizer --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
