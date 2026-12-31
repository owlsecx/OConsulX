from __future__ import annotations

from .presence import denied_notes
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .accepted import apply_accepted, load_accepted
from .presence import path_is_dir, path_is_file
import base64
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .identity import __author__, __version__, __website__
from .ansi_colour_system import C, color
from .audit_orchestration_scoring import audit_targets, filter_min
from .configuration import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_self_test import run_demo
from .discovery_root_scan import discover
from .finding_model import CATEGORIES, PRODUCTS, SEVERITIES, _SEV_PENALTY, sev_label
from .hardened_templates import HARDENED_TEMPLATES, explain_rule
from .path_helpers_root_aware import Ctx
from .rendering import render_findings, render_result, top_actions
from .rule_catalogue import RULES
from .save_clipboard import _safe_name, offer_clipboard, offer_export, offer_save
from .ui_primitives import ask, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn
from .value_helpers import gossip_key_issue, mask_secret

_LAST: Dict[str, Any] = {}


def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not path_is_dir(p):
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (path_is_file(p) or (allow_dir and path_is_dir(p))):
        err("Not found: " + str(p))
        return None
    return p


def _run_and_show(targets: Dict[str, List[Path]], ctx: Ctx, label: str = "") -> None:
    allp = [p for v in targets.values() for p in v]
    if not allp:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(allp, 1):
        print(progress_bar(i, len(allp), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    _show_result(res, label)


def _show_result(res: Dict[str, Any], label: str) -> None:
    res = _without_accepted(res)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)


_PRODUCT_HINTS: Dict[str, Tuple[str, str, bool]] = {
    "consul": ("consul.hcl / consul.json, or a whole -config-dir (e.g. /etc/consul.d) — files are merged.",
               "Path to file or directory", True),
    "etcd": ("etcd.conf.yml, /etc/default/etcd (ETCD_* env), a systemd unit or a kube static-pod manifest.",
             "Path to etcd config", False),
    "nomad": ("nomad.hcl / nomad.json or a config directory (e.g. /etc/nomad.d).", "Path to file or directory", True),
}


def _module_audit_product(product: str) -> None:
    print_header("Audit a " + PRODUCTS[product] + " configuration")
    h, prompt, allow_dir = _PRODUCT_HINTS[product]
    hint(h)
    p = _ask_path(prompt, allow_dir=allow_dir)
    if p:
        _run_and_show({product: [p]}, Ctx(None), _safe_name(str(p)))


def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering Consul / etcd / Nomad configuration under " + str(base) + " ...")
    found = spinner_run(lambda: discover(base), "discovering")
    n = sum(len(v) for v in found.values())
    if not n:
        warn("No Consul / etcd / Nomad configuration found under " + str(base))
        return
    for k, v in found.items():
        for f in v:
            ok(k.ljust(7) + " " + ctx.display(f))
    _run_and_show(found, ctx, label)


def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — absolute paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))


def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Searches /etc, /opt, /srv, /usr/local/etc ... Read-only, no network.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")


def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])


def module_gossip_check() -> None:
    print_header("Gossip key checker")
    hint("Validates a Consul / Nomad gossip key offline. The key is never stored or printed in full.")
    k = ask("Gossip key (base64)")
    if not k:
        return
    rid, why = gossip_key_issue(k)
    if rid:
        print("  │ " + sev_label(RULES[rid]["severity"]) + " " + RULES[rid]["title"] + " — " + why)
    else:
        ok("Key looks strong: " + why + "  (" + mask_secret(k) + ")")
    if confirm("Generate a fresh 32-byte key?", False):
        ok("New key: " + base64.b64encode(os.urandom(32)).decode())


def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["product"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Product", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")


def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OCX-005 or 5)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))


def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))


def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    opts = {"1": "Consul server agent", "2": "etcd member", "3": "Nomad agent"}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    key = {"1": "consul", "2": "etcd", "3": "nomad"}[ch]
    fname, text = HARDENED_TEMPLATES[key]
    print(color(text, C.GREEN))
    offer_save(text, fname)
    offer_clipboard(text)


def _without_accepted(res: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            res = apply_accepted(res, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(res, notes=(res.get("notes") or []) + denied_notes())


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OConsulX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(load_report(old), load_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "oconsulx-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")


def module_about() -> None:
    print_header("About OConsulX")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified, no network connections.")
    hint("Covers Consul agents (HCL/JSON), etcd members (YAML/env/flags) and Nomad agents.")
    hint("Secrets (tokens, gossip keys, CA keys) are always masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
