"""Core validator and sanitizer for A2UI / Open-JSON-UI declarative component trees."""
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse


DEFAULT_CATALOG: Dict[str, Tuple[str, ...]] = {
    "Column": (),
    "Row": (),
    "Card": (),
    "List": (),
    "Tabs": (),
    "Modal": (),
    "Divider": (),
    "Text": ("text",),
    "Button": ("label",),
    "TextField": ("label",),
    "CheckBox": ("label",),
    "Select": ("options",),
    "Image": ("src",),
}

FORBIDDEN_POINTER_SEGMENTS: Set[str] = {"__proto__", "constructor", "prototype"}
SAFE_URL_SCHEMES: Set[str] = {"https", "http"}
SAFE_DATA_IMAGE_PREFIXES: Tuple[str, ...] = (
    "data:image/png;base64,",
    "data:image/jpeg;base64,",
    "data:image/webp;base64,",
)
INLINE_HANDLER_PREFIXES: Tuple[str, ...] = ("on", "javascript:")


class A2UISanitizeError(ValueError):
    """Raised when the A2UI payload structure is malformed."""


@dataclass(frozen=True)
class A2UIPolicy:
    """Validation policy for declarative A2UI / Open-JSON-UI surfaces."""

    allowed_widgets: Tuple[str, ...] = tuple(DEFAULT_CATALOG.keys())
    max_depth: int = 12
    max_nodes: int = 200
    allowed_actions: Tuple[str, ...] = ()
    allowed_binding_prefixes: Tuple[str, ...] = ()
    allow_http_urls: bool = False
    allow_data_images: bool = True
    require_data_model_match: bool = False


@dataclass(frozen=True)
class A2UIFinding:
    """Single validation or sanitization finding."""

    code: str
    severity: str
    node_id: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "node_id": self.node_id,
            "message": self.message,
        }


@dataclass
class A2UISanitizeReport:
    """Sanitization report and normalized tree summary."""

    valid: bool
    node_count: int
    max_depth_seen: int
    widget_types_used: List[str] = field(default_factory=list)
    bound_pointers: List[str] = field(default_factory=list)
    findings: List[A2UIFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "node_count": self.node_count,
            "max_depth_seen": self.max_depth_seen,
            "widget_types_used": self.widget_types_used,
            "bound_pointers": self.bound_pointers,
            "findings": [f.to_dict() for f in self.findings],
        }


def parse_json_pointer(pointer: str) -> List[str]:
    """Parse an RFC 6901 JSON Pointer into unescaped reference tokens."""
    if not isinstance(pointer, str):
        raise A2UISanitizeError("JSON Pointer must be a string.")
    if pointer == "":
        return []
    if not pointer.startswith("/"):
        raise A2UISanitizeError(f"JSON Pointer '{pointer}' must start with '/'.")
    tokens: List[str] = []
    for raw in pointer[1:].split("/"):
        # RFC 6901: ~1 -> /, then ~0 -> ~
        idx = 0
        out: List[str] = []
        while idx < len(raw):
            ch = raw[idx]
            if ch == "~":
                if idx + 1 >= len(raw) or raw[idx + 1] not in ("0", "1"):
                    raise A2UISanitizeError(f"Invalid escape sequence in JSON Pointer '{pointer}'.")
                out.append("~" if raw[idx + 1] == "0" else "/")
                idx += 2
            else:
                out.append(ch)
                idx += 1
        token = "".join(out)
        if token in FORBIDDEN_POINTER_SEGMENTS:
            raise A2UISanitizeError(f"Forbidden prototype segment '{token}' in JSON Pointer '{pointer}'.")
        tokens.append(token)
    return tokens


def resolve_json_pointer(document: Any, pointer: str) -> Tuple[bool, Any]:
    """Safely resolve an RFC 6901 JSON Pointer against a Python data model."""
    tokens = parse_json_pointer(pointer)
    cur = document
    for tok in tokens:
        if isinstance(cur, dict):
            if tok not in cur:
                return False, None
            cur = cur[tok]
        elif isinstance(cur, list):
            if not tok.isdigit():
                return False, None
            idx = int(tok)
            if idx < 0 or idx >= len(cur):
                return False, None
            cur = cur[idx]
        else:
            return False, None
    return True, cur


def _extract_widget_type(node: Dict[str, Any]) -> Tuple[Optional[str], Dict[str, Any]]:
    """Support both flat Open-JSON-UI (`type`) and A2UI (`component: {Type: props}`) shapes."""
    if isinstance(node.get("type"), str):
        props = dict(node)
        return node["type"], props
    comp = node.get("component")
    if isinstance(comp, dict) and len(comp) == 1:
        wtype, wprops = next(iter(comp.items()))
        if isinstance(wprops, dict):
            return str(wtype), wprops
    return None, node


def _check_url_value(
    url_val: str,
    node_id: str,
    prop_name: str,
    policy: A2UIPolicy,
    findings: List[A2UIFinding],
) -> None:
    stripped = url_val.strip()
    lower = stripped.lower()
    if lower.startswith("data:"):
        if policy.allow_data_images and prop_name == "src" and any(lower.startswith(p) for p in SAFE_DATA_IMAGE_PREFIXES):
            return
        findings.append(
            A2UIFinding("UNSAFE_DATA_URL", "error", node_id, f"Unsafe data URL in '{prop_name}'.")
        )
        return

    parsed = urlparse(stripped)
    scheme = parsed.scheme.lower()
    if not scheme:
        if stripped.startswith("//"):
            findings.append(A2UIFinding("PROTOCOL_RELATIVE_URL", "error", node_id, f"Protocol-relative URL in '{prop_name}'."))
        return
    allowed = {"https"} | ({"http"} if policy.allow_http_urls else set())
    if scheme not in allowed:
        findings.append(
            A2UIFinding("UNSAFE_URL_SCHEME", "error", node_id, f"Disallowed URL scheme '{scheme}' in '{prop_name}'.")
        )


def _inspect_bindings(
    obj: Any,
    node_id: str,
    policy: A2UIPolicy,
    data_model: Optional[Dict[str, Any]],
    bound_pointers: List[str],
    findings: List[A2UIFinding],
) -> None:
    if isinstance(obj, dict):
        if "path" in obj and isinstance(obj["path"], str) and set(obj.keys()) <= {"path", "literalString", "literalNumber", "literalBoolean"}:
            ptr = obj["path"]
            bound_pointers.append(ptr)
            try:
                parse_json_pointer(ptr)
            except A2UISanitizeError as exc:
                findings.append(A2UIFinding("INVALID_JSON_POINTER", "error", node_id, str(exc)))
                return
            if policy.allowed_binding_prefixes and not any(ptr.startswith(p) for p in policy.allowed_binding_prefixes):
                findings.append(
                    A2UIFinding("DISALLOWED_BINDING_PREFIX", "error", node_id, f"Pointer '{ptr}' outside allowed prefixes.")
                )
            if policy.require_data_model_match and data_model is not None:
                found, _ = resolve_json_pointer(data_model, ptr)
                if not found:
                    findings.append(
                        A2UIFinding("DANGLING_DATA_BINDING", "error", node_id, f"Pointer '{ptr}' not found in data model.")
                    )
            return
        for v in obj.values():
            _inspect_bindings(v, node_id, policy, data_model, bound_pointers, findings)
    elif isinstance(obj, list):
        for item in obj:
            _inspect_bindings(item, node_id, policy, data_model, bound_pointers, findings)


def sanitize_a2ui_tree(
    surface: Dict[str, Any],
    policy: Optional[A2UIPolicy] = None,
    data_model: Optional[Dict[str, Any]] = None,
) -> A2UISanitizeReport:
    """Validate and sanitize an A2UI adjacency surface or nested Open-JSON-UI tree."""
    if not isinstance(surface, dict):
        raise A2UISanitizeError("Surface payload must be a dictionary.")

    pol = policy or A2UIPolicy()
    findings: List[A2UIFinding] = []
    bound_pointers: List[str] = []
    widget_types: Set[str] = set()
    allowed_set = set(pol.allowed_widgets)

    nodes_by_id: Dict[str, Dict[str, Any]] = {}
    children_map: Dict[str, List[str]] = {}
    root_id: Optional[str] = None

    if isinstance(surface.get("components"), list):
        root_id = surface.get("root")
        for idx, comp in enumerate(surface["components"]):
            if not isinstance(comp, dict):
                findings.append(A2UIFinding("INVALID_COMPONENT", "error", f"index:{idx}", "Component must be a dict."))
                continue
            cid = comp.get("id")
            if not isinstance(cid, str) or not cid:
                findings.append(A2UIFinding("MISSING_COMPONENT_ID", "error", f"index:{idx}", "Component missing id."))
                continue
            if cid in nodes_by_id:
                findings.append(A2UIFinding("DUPLICATE_COMPONENT_ID", "error", cid, f"Duplicate component id '{cid}'."))
                continue
            nodes_by_id[cid] = comp
            raw_children = comp.get("children")
            if raw_children is None and isinstance(comp.get("component"), dict):
                _, inner = _extract_widget_type(comp)
                raw_children = inner.get("children")
            if isinstance(raw_children, dict) and isinstance(raw_children.get("explicitList"), list):
                children_map[cid] = [str(c) for c in raw_children["explicitList"]]
            elif isinstance(raw_children, list):
                children_map[cid] = [str(c) for c in raw_children]
            else:
                children_map[cid] = []
        if not isinstance(root_id, str) or root_id not in nodes_by_id:
            findings.append(A2UIFinding("MISSING_ROOT_COMPONENT", "error", str(root_id), "Surface root id not found."))
    else:
        # Nested Open-JSON-UI tree normalization
        counter = 0

        def _flatten(node: Any, fallback_id: str) -> str:
            nonlocal counter
            if not isinstance(node, dict):
                findings.append(A2UIFinding("INVALID_NODE", "error", fallback_id, "Tree node must be a dict."))
                return fallback_id
            nid = str(node.get("id") or fallback_id)
            if nid in nodes_by_id:
                findings.append(A2UIFinding("DUPLICATE_COMPONENT_ID", "error", nid, f"Duplicate node id '{nid}'."))
                counter += 1
                nid = f"{nid}_{counter}"
            nodes_by_id[nid] = node
            child_ids: List[str] = []
            raw_kids = node.get("children")
            if isinstance(raw_kids, list):
                for k_idx, child in enumerate(raw_kids):
                    if isinstance(child, dict):
                        counter += 1
                        child_ids.append(_flatten(child, f"{nid}.{k_idx}.{counter}"))
                    elif isinstance(child, str):
                        child_ids.append(child)
            children_map[nid] = child_ids
            return nid

        root_id = _flatten(surface, "root")

    if len(nodes_by_id) > pol.max_nodes:
        findings.append(
            A2UIFinding(
                "NODE_COUNT_EXCEEDED",
                "error",
                root_id or "root",
                f"Component count {len(nodes_by_id)} exceeds max_nodes ({pol.max_nodes}).",
            )
        )

    # DFS traversal for cycle detection, dangling refs, and depth calculation
    max_depth_seen = 0
    visiting: Set[str] = set()
    visited: Set[str] = set()

    def _walk(nid: str, depth: int) -> None:
        nonlocal max_depth_seen
        if nid in visiting:
            findings.append(A2UIFinding("CYCLE_DETECTED", "error", nid, f"Cycle detected involving node '{nid}'."))
            return
        if nid not in nodes_by_id:
            findings.append(A2UIFinding("DANGLING_CHILD_REF", "error", nid, f"Referenced child '{nid}' does not exist."))
            return
        max_depth_seen = max(max_depth_seen, depth)
        if depth > pol.max_depth:
            findings.append(
                A2UIFinding("MAX_DEPTH_EXCEEDED", "error", nid, f"Tree depth {depth} exceeds max_depth ({pol.max_depth}).")
            )
            return
        if nid in visited:
            return
        visiting.add(nid)
        for child_id in children_map.get(nid, []):
            _walk(child_id, depth + 1)
        visiting.remove(nid)
        visited.add(nid)

    if root_id and root_id in nodes_by_id:
        _walk(root_id, 1)

    for nid, node in nodes_by_id.items():
        wtype, props = _extract_widget_type(node)
        if not wtype:
            findings.append(A2UIFinding("MISSING_WIDGET_TYPE", "error", nid, "Component missing widget type."))
            continue
        widget_types.add(wtype)
        if wtype not in allowed_set:
            findings.append(
                A2UIFinding("DISALLOWED_WIDGET_TYPE", "error", nid, f"Widget type '{wtype}' is not in catalog allowlist.")
            )
        for req_prop in DEFAULT_CATALOG.get(wtype, ()):
            if req_prop not in props:
                findings.append(
                    A2UIFinding("MISSING_REQUIRED_PROP", "error", nid, f"{wtype} missing required prop '{req_prop}'.")
                )
        for prop_key, prop_val in props.items():
            if prop_key.lower().startswith("on") and isinstance(prop_val, str) and ("(" in prop_val or ";" in prop_val):
                findings.append(
                    A2UIFinding("INLINE_EVENT_HANDLER", "error", nid, f"Inline script handler in prop '{prop_key}'.")
                )
            if prop_key in ("src", "url", "href") and isinstance(prop_val, str):
                _check_url_value(prop_val, nid, prop_key, pol, findings)
            elif prop_key in ("src", "url", "href") and isinstance(prop_val, dict) and isinstance(prop_val.get("literalString"), str):
                _check_url_value(prop_val["literalString"], nid, prop_key, pol, findings)

        action = props.get("action")
        if action is not None:
            action_name = action.get("name") if isinstance(action, dict) else (action if isinstance(action, str) else None)
            if not action_name:
                findings.append(A2UIFinding("INVALID_ACTION", "error", nid, "Action must specify a non-empty name."))
            elif pol.allowed_actions and action_name not in pol.allowed_actions:
                findings.append(
                    A2UIFinding("DISALLOWED_ACTION", "error", nid, f"Action '{action_name}' is not allowlisted.")
                )

        _inspect_bindings(props, nid, pol, data_model, bound_pointers, findings)

    valid = not any(f.severity == "error" for f in findings)
    return A2UISanitizeReport(
        valid=valid,
        node_count=len(nodes_by_id),
        max_depth_seen=max_depth_seen,
        widget_types_used=sorted(widget_types),
        bound_pointers=bound_pointers,
        findings=findings,
    )
