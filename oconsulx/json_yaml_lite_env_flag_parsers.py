from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .path_helpers_root_aware import ParseError

def _json_lines(text: str, data: Any) -> Dict[str, int]:
    """Approximate line origins for JSON: walk the tree and locate each key in order."""
    lines: Dict[str, int] = {}
    pos = [0]

    def find_key(k: str) -> int:
        m = re.compile(r'"' + re.escape(k) + r'"\s*:').search(text, pos[0])
        if not m:
            m = re.compile(r'"' + re.escape(k) + r'"\s*:').search(text)
            if not m:
                return 0
        else:
            pos[0] = m.end()
        return text.count("\n", 0, m.start()) + 1

    def walk(node: Any, prefix: List[str]) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                ln = find_key(str(k))
                lines.setdefault(".".join(prefix + [str(k)]), ln)
                walk(v, prefix + [str(k)])
        elif isinstance(node, list):
            for item in node:
                walk(item, prefix)
    walk(data, [])
    return lines


def _normalise_json(data: Any) -> Any:
    """Consul JSON allows lists of objects for blocks ("acl": [{...}]); fold single-element lists."""
    if isinstance(data, dict):
        return {k: _normalise_json(v) for k, v in data.items()}
    if isinstance(data, list):
        if len(data) == 1 and isinstance(data[0], dict):
            return _normalise_json(data[0])
        return [_normalise_json(x) for x in data]
    return data


def yaml_scalar(v: str) -> Any:
    v = v.strip()
    if not v:
        return None
    if (v[0] == v[-1]) and v[0] in "'\"" and len(v) >= 2:
        return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        return [yaml_scalar(x) for x in v[1:-1].split(",") if x.strip()]
    low = v.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", v):
        try:
            return int(v)
        except ValueError:
            return v
    if re.fullmatch(r"-?\d+\.\d+", v):
        return float(v)
    return v


def _yaml_strip_comment(s: str) -> str:
    out, q = [], ""
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                q = ""
        elif ch in "'\"":
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def parse_yaml_lite(text: str) -> Tuple[Dict[str, Any], Dict[str, int], List[Tuple[str, int]]]:
    """Block-style YAML subset: nested maps, '- ' lists, flow lists, quoted scalars."""
    root: Dict[str, Any] = {}
    lines: Dict[str, int] = {}
    dups: List[Tuple[str, int]] = []
    # stack entries: [indent, container, path, parent, key]
    stack: List[List[Any]] = [[-1, root, [], None, None]]
    for ln, raw in enumerate(text.splitlines(), 1):
        s = _yaml_strip_comment(raw.replace("\t", "  "))
        if not s.strip() or s.strip() in ("---", "..."):
            continue
        indent = len(s) - len(s.lstrip(" "))
        body = s.strip()
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        top = stack[-1]
        cont = top[1]
        if body.startswith("- ") or body == "-":
            item = body[1:].strip()
            if cont is None or (isinstance(cont, dict) and not cont):
                cont = []
                if top[3] is not None:
                    top[3][top[4]] = cont
                top[1] = cont
            if isinstance(cont, list):
                if ":" in item and not item.startswith(("'", '"')) and re.match(r"^[^:]+:\s", item + " "):
                    k, v = item.split(":", 1)
                    d: Dict[str, Any] = {k.strip(): yaml_scalar(v)}
                    cont.append(d)
                    stack.append([indent + 1, d, top[2], None, None])
                else:
                    cont.append(yaml_scalar(item))
            continue
        m = re.match(r"^(\"[^\"]*\"|'[^']*'|[^:]+?)\s*:(\s+(.*))?$", body)
        if not m:
            raise ParseError("cannot parse YAML line: " + body[:40], ln)
        key = m.group(1).strip().strip("'\"")
        val = m.group(3)
        if cont is None:
            cont = {}
            if top[3] is not None:
                top[3][top[4]] = cont
            top[1] = cont
        if not isinstance(cont, dict):
            raise ParseError("mapping key inside a list", ln)
        path = top[2] + [key]
        if key in cont:
            dups.append((".".join(path), ln))
        lines[".".join(path)] = ln
        if val is None or val.strip() in ("", "|", ">"):
            cont[key] = None
            stack.append([indent, None, path, cont, key])
        else:
            cont[key] = yaml_scalar(val)
    return root, lines, dups


_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?(?:Environment=)?[\"']?ETCD_([A-Z0-9_]+)\s*=\s*(.*?)[\"']?\s*$")


_FLAG_RE = re.compile(r"(?<![\w-])--([a-z][a-z0-9-]+)(?:(?:=|[ \t]+)(\"[^\"]*\"|'[^']*'|(?!-)[^\s\\]+))?")


def _flag_val(v: Optional[str]) -> Any:
    if v is None:
        return True
    return yaml_scalar(v.strip().strip("'\""))


def parse_env_flags(text: str) -> Tuple[Dict[str, Any], Dict[str, int]]:
    """etcd environment files (ETCD_FOO=bar) and command-line flags (--foo=bar / --foo bar)."""
    data: Dict[str, Any] = {}
    lines: Dict[str, int] = {}
    for ln, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = _ENV_LINE_RE.match(s)
        if m:
            k = m.group(1).lower().replace("_", "-")
            data[k] = _flag_val(m.group(2).strip().strip("'\""))
            lines[k] = ln
            continue
        for fm in _FLAG_RE.finditer(s):
            k = fm.group(1)
            data[k] = _flag_val(fm.group(2))
            lines[k] = ln
    return data, lines
