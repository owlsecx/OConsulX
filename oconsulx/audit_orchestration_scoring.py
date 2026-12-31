from __future__ import annotations

from .presence import path_is_dir
import time
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

from .identity import __version__
from .access import check_hygiene, check_perms
from .ansi_colour_system import C
from .discovery_root_scan import expand_input, group_by_dir
from .access import Doc
from .finding_model import PRODUCTS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .path_helpers_root_aware import Ctx
from .rule_catalogue import finding
from .ui_primitives import stamp

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"


_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}


def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)


def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}


def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out


def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))


def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OCX-107", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))


def audit_doc(d: Doc) -> Dict[str, Any]:
    t0 = time.time()
    if not d.texts and not d.read_errors:
        d.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in d.read_errors:
        ff.append(finding("OCX-108", file=disp, evidence=e))
    summary: Dict[str, Any] = {}
    role = PRODUCTS.get(d.product, d.product)
    if d.texts and d.errors and not d.data:
        ff.extend(check_hygiene(d, set()))
        ff.append(finding("OCX-106", file=d.display, evidence="unparsable — security checks skipped"))
    elif d.texts:
        fn, sfn = _AUDITORS[d.product]
        ff.extend(fn(d))
        try:
            summary = sfn(d)
            role = summary.get("role", role)
        except Exception as e:
            ff.append(finding("OCX-107", file=d.display, evidence=type(e).__name__ + ": " + str(e)))
        _safe_run(ff, lambda: check_perms(d), d.display)
        ff.append(finding("OCX-106", file=d.display,
                          evidence=role + ", " + str(len(d.data)) + " top-level keys, " + str(len(d.paths)) +
                          " file(s)"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": d.display, "path": str(d.paths[0]) if len(d.paths) == 1 else str(d.paths[0].parent),
        "kind": d.product, "role": role, "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }


def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx, group: bool = True) -> Dict[str, Any]:
    """targets: product → list of files / directories."""
    reports: List[Dict[str, Any]] = []
    for product in ("consul", "etcd", "nomad"):
        files: List[Path] = []
        dir_groups: List[List[Path]] = []
        for p in targets.get(product, []):
            if path_is_dir(p):
                ex = expand_input(p, product)
                if ex:
                    if product == "etcd":
                        dir_groups.extend([x] for x in ex)
                    else:
                        dir_groups.append(ex)
            else:
                files.append(p)
        groups = (group_by_dir(files) if group and product != "etcd" else [[f] for f in files]) + dir_groups
        for g in groups:
            disp = ctx.display(g[0]) if len(g) == 1 else ctx.display(g[0].parent) + "/"
            reports.append(audit_doc(Doc(product, g, ctx, disp).load()))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OConsulX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}


def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out


def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best


from typing import Any, Dict, List, Optional, Set, Tuple

from .access import check_cors, check_data_dir, check_hygiene, check_log_debug, check_tls_files, check_tls_params
from .configuration import CONFIG
from .knowledge_base import CONSUL_KEYS, _CONSUL_TOKEN_KEYS
from .value_helpers import addr_list, duration_hours, gossip_key_issue, host_scope, is_network, is_reference, mask_secret, tb

_SERVICE_ONLY_KEYS = {"service", "services", "check", "checks", "config_entries", "watches"}


def consul_is_agent(d: Doc) -> bool:
    return any(k not in _SERVICE_ONLY_KEYS for k in d.data)


def consul_tls(d: Doc, name: str, scopes: Tuple[str, ...] = ("internal_rpc", "defaults")) -> Tuple[Optional[str], Any]:
    return d.first(*(["tls." + s + "." + name for s in scopes] + [name]))


def consul_acl_state(d: Doc) -> Tuple[bool, str]:
    en = tb(d.get("acl.enabled"))
    if en is None and (d.has("acl_datacenter") or d.has("acl_default_policy")):
        en = True
    _p, pol = d.first("acl.default_policy", "acl_default_policy")
    return bool(en), str(pol or "allow").strip().lower()


def consul_client_hosts(d: Doc) -> List[str]:
    _p, http = d.first("addresses.http")
    hosts = addr_list(http) if http else addr_list(d.get("client_addr", "127.0.0.1"))
    return hosts or ["127.0.0.1"]


def check_consul_acl(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    en, pol = consul_acl_state(d)
    if not en:
        v = d.get("acl.enabled")
        out.append(d.f("OCX-001", "acl.enabled" if d.has("acl.enabled") else "acl",
                       "acl.enabled = " + ("unset" if v is None else str(v).lower())))
        return out
    pp, _ = d.first("acl.default_policy", "acl_default_policy")
    if pol.startswith("allow"):
        out.append(d.f("OCX-002", pp or "acl.enabled",
                       "default_policy = " + (pol if pp else "allow (implicit default)")))
    elif pol == "deny":
        out.append(d.f("OCX-031", pp, "default_policy = deny"))
    dp, down = d.first("acl.down_policy", "acl_down_policy")
    if str(down or "").lower() == "allow":
        out.append(d.f("OCX-003", dp, "down_policy = allow"))
    tp, tok = d.first("acl.tokens.default", "acl_token", "acl.token")
    if tok and not is_reference(tok):
        out.append(d.f("OCX-004", tp, tp + " = " + mask_secret(tok)))
    return out


def check_consul_exec(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if tb(d.get("enable_script_checks")):
        en, pol = consul_acl_state(d)
        wide = any(is_network(h) for h in consul_client_hosts(d))
        ctx_s = ("API on " + ",".join(consul_client_hosts(d)) +
                 ("; ACL default allow" if not en or pol.startswith("allow") else "; ACL default deny"))
        out.append(d.f("OCX-005", "enable_script_checks", "enable_script_checks = true (" + ctx_s + ")",
                       severity="critical" if (wide or not en or pol.startswith("allow")) else "high"))
    if tb(d.get("enable_local_script_checks")):
        out.append(d.f("OCX-006", "enable_local_script_checks", "enable_local_script_checks = true"))
    if d.has("disable_remote_exec") and tb(d.get("disable_remote_exec")) is False:
        out.append(d.f("OCX-007", "disable_remote_exec", "disable_remote_exec = false"))
    # script checks inside service / check definitions
    for path, val in d.walk():
        leaf = path.rsplit(".", 1)[-1]
        if leaf in ("args", "script") and ("check" in path):
            out.append(d.f("OCX-029", path, path + " = " + str(val)[:50]))
            break
    return out


def check_gossip(d: Doc, key_path: str, required: bool) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    key = d.get(key_path)
    if key is None or (isinstance(key, str) and not key.strip()):
        if required:
            out.append(d.f("OCX-008", key_path if key is not None else None,
                           key_path + (" is empty" if key is not None else " not set")))
        return out
    rid, why = gossip_key_issue(str(key))
    if rid:
        out.append(d.f(rid, key_path, key_path + " = " + mask_secret(key) + " (" + why + ")"))
    else:
        out.append(d.f("OCX-033", key_path, mask_secret(key) + " — " + why))
    return out


def check_consul_gossip(d: Doc) -> List[Dict[str, Any]]:
    out = check_gossip(d, "encrypt", required=True)
    for k in ("encrypt_verify_incoming", "encrypt_verify_outgoing"):
        if d.has(k) and tb(d.get(k)) is False:
            out.append(d.f("OCX-011", k, k + " = false"))
    return out


def check_consul_tls(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    server = bool(tb(d.get("server")))
    vip, vi = consul_tls(d, "verify_incoming")
    if vi is None:
        vip, vi = d.first("verify_incoming_rpc")
    vop, vo = consul_tls(d, "verify_outgoing")
    vsp, vs = consul_tls(d, "verify_server_hostname", ("internal_rpc",))
    if tb(vi) is not True:
        out.append(d.f("OCX-012", vip, (vip or "verify_incoming") + " = " + str(vi if vi is not None else "unset"),
                       severity="high" if server else "medium"))
    if tb(vo) is not True:
        out.append(d.f("OCX-013", vop, (vop or "verify_outgoing") + " = " + str(vo if vo is not None else "unset")))
    if tb(vs) is not True:
        out.append(d.f("OCX-014", vsp, (vsp or "verify_server_hostname") + " = " +
                       str(vs if vs is not None else "unset"),
                       severity="high" if tb(vo) else "medium"))
    if tb(vi) and tb(vo) and tb(vs):
        out.append(d.f("OCX-032", vip, "verify_incoming / verify_outgoing / verify_server_hostname = true"))
    if tb(d.get("auto_encrypt.allow_tls")) and tb(vi) is not True:
        out.append(d.f("OCX-017", "auto_encrypt.allow_tls", "allow_tls = true, verify_incoming not enforced"))
    scopes = ("defaults", "internal_rpc", "https", "grpc")
    out.extend(check_tls_params(
        d, ["tls_min_version"] + ["tls." + s + ".tls_min_version" for s in scopes],
        ["tls_cipher_suites"] + ["tls." + s + ".tls_cipher_suites" for s in scopes]))
    refs: List[Tuple[str, Any, bool]] = []
    for s in [""] + ["tls." + x + "." for x in scopes]:
        for k in ("ca_file", "cert_file", "key_file"):
            if d.has(s + k):
                refs.append((s + k, d.get(s + k), k == "key_file"))
    out.extend(check_tls_files(d, refs))
    return out


def _port(v: Any, default: int) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def check_consul_exposure(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    hosts = consul_client_hosts(d)
    hp = "addresses.http" if d.has("addresses.http") else ("client_addr" if d.has("client_addr") else None)
    wild = [h for h in hosts if host_scope(h) == "wildcard"]
    net = [h for h in hosts if is_network(h)]
    en, pol = consul_acl_state(d)
    if wild:
        out.append(d.f("OCX-018", hp, (hp or "client_addr") + " = " + " ".join(hosts)))
    up, ui = d.first("ui_config.enabled", "ui")
    if tb(ui) and net:
        out.append(d.f("OCX-019", up, "UI enabled on " + " ".join(net),
                       severity="high" if (not en or pol.startswith("allow")) else "medium"))
    http = _port(d.get("ports.http"), 8500)
    https = _port(d.get("ports.https"), -1)
    if http >= 0 and https <= 0:
        out.append(d.f("OCX-020", "ports.http" if d.has("ports.http") else hp,
                       "http port " + str(http) + ", https disabled, listening on " + " ".join(hosts),
                       severity="high" if net else "low"))
    elif http >= 0 and https > 0 and net:
        out.append(d.f("OCX-020", "ports.http" if d.has("ports.http") else "ports.https",
                       "plain http " + str(http) + " still enabled next to https " + str(https),
                       severity="medium", title="Plain HTTP API still enabled next to HTTPS"))
    out.extend(check_cors(d, "http_config.response_headers"))
    grpc = _port(d.get("ports.grpc"), -1)
    if grpc > 0 and net and _port(d.get("ports.grpc_tls"), -1) <= 0:
        out.append(d.f("OCX-022", "ports.grpc", "grpc " + str(grpc) + " on " + " ".join(net)))
    return out


def check_consul_secrets(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    done: Set[str] = set()
    for path, kind in _CONSUL_TOKEN_KEYS.items():
        v = d.get(path)
        if isinstance(v, str) and v.strip() and not is_reference(v):
            done.add(path)
            if path in ("acl.tokens.default", "acl_token", "acl.token"):
                continue   # reported as OCX-004
            out.append(d.f("OCX-025" if kind == "mgmt" else "OCX-026", path, path + " = " + mask_secret(v)))
    for path, val in d.walk():
        if path in done or not isinstance(val, str) or not val.strip() or is_reference(val):
            continue
        leaf = path.rsplit(".", 1)[-1]
        if leaf == "token" or (leaf == "secret_id"):
            out.append(d.f("OCX-026", path, path + " = " + mask_secret(val),
                           severity="medium" if path.startswith(("service", "check")) else "high"))
    pk = d.get("connect.ca_config.private_key")
    if isinstance(pk, str) and pk.strip() and not is_reference(pk):
        out.append(d.f("OCX-027", "connect.ca_config.private_key", "private_key = " + mask_secret(pk)))
    ttl = duration_hours(d.get("connect.ca_config.leaf_cert_ttl"))
    if ttl is not None and ttl > float(CONFIG.get("max_leaf_ttl_h", 72)):
        out.append(d.f("OCX-028", "connect.ca_config.leaf_cert_ttl",
                       "leaf_cert_ttl = " + str(d.get("connect.ca_config.leaf_cert_ttl"))))
    return out


def check_consul_misc(d: Doc) -> List[Dict[str, Any]]:
    out = check_log_debug(d, "enable_debug", "log_level")
    if tb(d.get("server")):
        if tb(d.get("bootstrap")) or _port(d.get("bootstrap_expect"), 3) == 1:
            bp = "bootstrap" if tb(d.get("bootstrap")) else "bootstrap_expect"
            out.append(d.f("OCX-030", bp, bp + " = " + str(d.get(bp)).lower()))
    out.extend(check_data_dir(d, "data_dir", d.get("data_dir"), strict=False))
    return out


def consul_summary(d: Doc) -> Dict[str, Any]:
    en, pol = consul_acl_state(d)
    _p, vi = consul_tls(d, "verify_incoming")
    _p, vo = consul_tls(d, "verify_outgoing")
    _p, ui = d.first("ui_config.enabled", "ui")
    return {
        "role": "Consul " + ("server" if tb(d.get("server")) else "client") + (" agent" if consul_is_agent(d)
                                                                               else " service definitions"),
        "datacenter": d.get("datacenter", "-"),
        "acl": ("enabled, default " + pol) if en else "disabled",
        "gossip": "encrypted" if d.get("encrypt") else "plaintext",
        "tls": "in=" + str(tb(vi)) + " out=" + str(tb(vo)),
        "client_addr": " ".join(consul_client_hosts(d)),
        "ports": "http=" + str(_port(d.get("ports.http"), 8500)) + " https=" + str(_port(d.get("ports.https"), -1)),
        "ui": str(bool(tb(ui))),
        "script_checks": str(bool(tb(d.get("enable_script_checks")))),
        "files": str(len(d.paths)) + " (" + ",".join(sorted(d.formats)) + ")",
    }


def audit_consul(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if consul_is_agent(d):
        for fn in (check_consul_acl, check_consul_exec, check_consul_gossip, check_consul_tls,
                   check_consul_exposure, check_consul_secrets, check_consul_misc):
            _safe_run(ff, lambda fn=fn: fn(d), d.display)
    else:
        _safe_run(ff, lambda: check_consul_exec(d), d.display)
        _safe_run(ff, lambda: check_consul_secrets(d), d.display)
    _safe_run(ff, lambda: check_hygiene(d, CONSUL_KEYS), d.display)
    return ff


from typing import Any, Dict, List, Optional, Tuple

from .access import check_data_dir, check_hygiene, check_tls_files, check_tls_params
from .knowledge_base import ETCD_KEYS
from .value_helpers import addr_list, is_network, parse_url, tb

def etcd_urls(d: Doc, key: str, default: str) -> List[Tuple[str, str, Optional[int], str]]:
    out = []
    for u in addr_list(d.get(key, default)):
        sch, host, port = parse_url(u)
        out.append((sch, host, port, u))
    return out


def check_etcd_transport(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    cl = etcd_urls(d, "listen-client-urls", "http://localhost:2379")
    pe = etcd_urls(d, "listen-peer-urls", "http://localhost:2380")
    cpath = "listen-client-urls" if d.has("listen-client-urls") else None
    ppath = "listen-peer-urls" if d.has("listen-peer-urls") else None
    plain_c = [u for s, h, _p, u in cl if s in ("http", "unix") and s == "http" and is_network(h)]
    tls_c = [u for s, _h, _p, u in cl if s in ("https", "unixs")]
    if plain_c:
        out.append(d.f("OCX-040", cpath, "listen-client-urls = " + ",".join(plain_c)))
    cca = tb(d.get("client-cert-auth"))
    if tls_c and not cca:
        out.append(d.f("OCX-041", "client-cert-auth" if d.has("client-cert-auth") else cpath,
                       "client-cert-auth = " + ("unset" if cca is None else "false") + " on " + ",".join(tls_c)))
    if cca and not d.get("trusted-ca-file"):
        out.append(d.f("OCX-045", "client-cert-auth", "client-cert-auth = true, trusted-ca-file unset"))
    plain_p = [u for s, h, _p, u in pe if s == "http" and is_network(h)]
    tls_p = [u for s, _h, _p, u in pe if s == "https"]
    if plain_p:
        out.append(d.f("OCX-042", ppath, "listen-peer-urls = " + ",".join(plain_p)))
    pcca = tb(d.get("peer-client-cert-auth"))
    if tls_p and not pcca:
        out.append(d.f("OCX-043", "peer-client-cert-auth" if d.has("peer-client-cert-auth") else ppath,
                       "peer client-cert-auth = " + ("unset" if pcca is None else "false")))
    elif plain_p and d.has("peer-client-cert-auth") and pcca is False:
        out.append(d.f("OCX-043", "peer-client-cert-auth", "peer client-cert-auth = false (and plaintext peers)"))
    if pcca and not d.get("peer-trusted-ca-file"):
        out.append(d.f("OCX-045", "peer-client-cert-auth", "peer client-cert-auth = true, trusted-ca-file unset"))
    for k in ("auto-tls", "peer-auto-tls"):
        if tb(d.get(k)):
            out.append(d.f("OCX-044", k, k + " = true"))
    if tls_p and not plain_p and pcca and not (d.get("peer-cert-allowed-cn") or d.get("peer-cert-allowed-hostname")):
        out.append(d.f("OCX-054", "peer-client-cert-auth", "no peer-cert-allowed-cn / peer-cert-allowed-hostname"))
    if tls_c and not plain_c and cca and tls_p and not plain_p and pcca:
        out.append(d.f("OCX-055", cpath, "https + client-cert-auth on client and peer transport"))
    out.extend(check_tls_params(d, ["tls-min-version"], ["cipher-suites"]))
    out.extend(check_tls_files(d, [(k, d.get(k), k.endswith("key-file")) for k in
                                   ("cert-file", "key-file", "trusted-ca-file", "peer-cert-file",
                                    "peer-key-file", "peer-trusted-ca-file", "client-cert-file", "client-key-file")
                                   if d.has(k)]))
    return out


def check_etcd_api(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    at = str(d.get("auth-token") or "").strip()
    if at.lower().startswith("simple"):
        out.append(d.f("OCX-046", "auth-token", "auth-token = simple"))
    elif not at:
        out.append(d.f("OCX-046", None, "auth-token unset (defaults to simple)", severity="low"))
    out.append(d.f("OCX-056", None, "verify with: etcdctl auth status"))
    if tb(d.get("enable-pprof")):
        out.append(d.f("OCX-023", "enable-pprof", "enable-pprof = true"))
    lv = str(d.get("log-level") or "").lower()
    if lv == "debug" or tb(d.get("debug")):
        k = "log-level" if lv == "debug" else "debug"
        out.append(d.f("OCX-024", k, k + " = " + str(d.get(k)).lower()))
    for k in ("enable-v2", "experimental-enable-v2v3"):
        v = d.get(k)
        if v not in (None, False) and tb(v) is not False:
            out.append(d.f("OCX-047", k, k + " = " + str(v).lower()))
    for s, h, _p, u in etcd_urls(d, "listen-metrics-urls", ""):
        if s == "http" and is_network(h):
            out.append(d.f("OCX-048", "listen-metrics-urls", "listen-metrics-urls = " + u))
    cors = d.get("cors")
    if cors is not None and "*" in addr_list(cors):
        out.append(d.f("OCX-021", "cors", "cors = *"))
    hw = d.get("host-whitelist")
    if hw is not None and "*" in addr_list(hw):
        out.append(d.f("OCX-049", "host-whitelist", "host-whitelist = *"))
    return out


def check_etcd_storage(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    q = d.get("quota-backend-bytes")
    try:
        qn = int(q) if q is not None else 0
    except (TypeError, ValueError):
        qn = 0
    if qn <= 0:
        out.append(d.f("OCX-050", "quota-backend-bytes" if d.has("quota-backend-bytes") else None,
                       "quota-backend-bytes = " + (str(q) if q is not None else "unset") + " (2 GiB default, no sizing)",
                       severity="low", title="etcd backend quota not explicitly sized"))
    elif qn > 8 * 1024 ** 3:
        out.append(d.f("OCX-050", "quota-backend-bytes", "quota-backend-bytes = " + str(qn) + " (> 8 GiB)",
                       title="etcd backend quota above the 8 GiB recommendation"))
    if str(d.get("initial-cluster-token") or "") == "etcd-cluster":
        out.append(d.f("OCX-053", "initial-cluster-token", "initial-cluster-token = etcd-cluster"))
    dd = d.get("data-dir") or (str(d.get("name", "default")) + ".etcd")
    out.extend(check_data_dir(d, "data-dir", dd, strict=True))
    out.extend(check_data_dir(d, "wal-dir", d.get("wal-dir"), strict=True))
    return out


def etcd_summary(d: Doc) -> Dict[str, Any]:
    return {
        "role": "etcd member",
        "name": d.get("name", "default"),
        "client_urls": ",".join(addr_list(d.get("listen-client-urls", "http://localhost:2379")))[:70],
        "peer_urls": ",".join(addr_list(d.get("listen-peer-urls", "http://localhost:2380")))[:70],
        "client_mtls": str(bool(tb(d.get("client-cert-auth")))),
        "peer_mtls": str(bool(tb(d.get("peer-client-cert-auth")))),
        "auth_token": str(d.get("auth-token") or "simple (default)").split(",")[0],
        "data_dir": str(d.get("data-dir") or "-"),
        "format": ",".join(sorted(d.formats)) or "-",
    }


def audit_etcd(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for fn in (check_etcd_transport, check_etcd_api, check_etcd_storage):
        _safe_run(ff, lambda fn=fn: fn(d), d.display)
    known = ETCD_KEYS if "envflags" not in d.formats else set(d.data)
    _safe_run(ff, lambda: check_hygiene(d, known), d.display)
    return ff


from typing import Any, Dict, List

from .knowledge_base import NOMAD_KEYS, _DANGEROUS_CAPS, _SENSITIVE_HOST_PATHS
from .value_helpers import addr_list, host_scope, is_network, is_reference, mask_secret, parse_url, tb

def nomad_http_hosts(d: Doc) -> List[str]:
    _p, h = d.first("addresses.http")
    if h:
        return addr_list(h)
    return addr_list(d.get("bind_addr", "0.0.0.0")) or ["0.0.0.0"]


def check_nomad_acl_tls(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    acl = tb(d.get("acl.enabled"))
    if not acl:
        out.append(d.f("OCX-070", "acl.enabled" if d.has("acl.enabled") else "acl",
                       "acl.enabled = " + ("unset" if d.get("acl.enabled") is None else str(d.get("acl.enabled")).lower())))
    th, tr = tb(d.get("tls.http")), tb(d.get("tls.rpc"))
    if not th:
        out.append(d.f("OCX-071", "tls.http" if d.has("tls.http") else "tls", "tls.http = " + ("unset" if th is None else str(th).lower())))
    if not tr:
        out.append(d.f("OCX-072", "tls.rpc" if d.has("tls.rpc") else "tls", "tls.rpc = " + ("unset" if tr is None else str(tr).lower())))
    if tr and tb(d.get("tls.verify_server_hostname")) is not True:
        out.append(d.f("OCX-014", "tls.verify_server_hostname" if d.has("tls.verify_server_hostname") else "tls",
                       "tls.verify_server_hostname = " + str(d.get("tls.verify_server_hostname", "unset")).lower(),
                       severity="medium"))
    if th and tb(d.get("tls.verify_https_client")) is not True:
        out.append(d.f("OCX-074", "tls.verify_https_client" if d.has("tls.verify_https_client") else "tls",
                       "verify_https_client = " + str(d.get("tls.verify_https_client", "unset")).lower()))
    if tb(d.get("tls.rpc_upgrade_mode")):
        out.append(d.f("OCX-075", "tls.rpc_upgrade_mode", "rpc_upgrade_mode = true"))
    if acl and th and tr:
        out.append(d.f("OCX-086", "acl.enabled", "acl.enabled + tls.http + tls.rpc"))
    out.extend(check_tls_params(d, ["tls.tls_min_version"], ["tls.tls_cipher_suites"]))
    out.extend(check_tls_files(d, [("tls.ca_file", d.get("tls.ca_file"), False),
                                   ("tls.cert_file", d.get("tls.cert_file"), False),
                                   ("tls.key_file", d.get("tls.key_file"), True)]))
    return out


def check_nomad_gossip(d: Doc) -> List[Dict[str, Any]]:
    if not tb(d.get("server.enabled")):
        return []
    return check_gossip(d, "server.encrypt", required=True)


def _caps(v: Any) -> List[str]:
    return [c.upper().replace("CAP_", "") for c in addr_list(v)]


def check_nomad_drivers(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    opts = d.get("client.options") or {}
    if not isinstance(opts, dict):
        opts = {}
    if tb(d.get("plugin.raw_exec.config.enabled")):
        out.append(d.f("OCX-076", "plugin.raw_exec.config.enabled", 'plugin "raw_exec" { config { enabled = true } }'))
    elif tb(opts.get("driver.raw_exec.enable")):
        out.append(d.f("OCX-076", "client.options.driver.raw_exec.enable",
                       'client.options "driver.raw_exec.enable" = "' + str(opts.get("driver.raw_exec.enable")) + '"'))
    if tb(d.get("plugin.docker.config.allow_privileged")):
        out.append(d.f("OCX-077", "plugin.docker.config.allow_privileged", "docker allow_privileged = true"))
    elif tb(opts.get("docker.privileged.enabled")):
        out.append(d.f("OCX-077", "client.options.docker.privileged.enabled",
                       'client.options "docker.privileged.enabled" = true'))
    if tb(d.get("plugin.docker.config.volumes.enabled")) or tb(opts.get("docker.volumes.enabled")):
        out.append(d.f("OCX-078", "plugin.docker.config.volumes.enabled", "docker volumes.enabled = true"))
    caps = _caps(d.get("plugin.docker.config.allow_caps"))
    bad = sorted(set(caps) & _DANGEROUS_CAPS)
    if bad:
        out.append(d.f("OCX-079", "plugin.docker.config.allow_caps", "allow_caps includes " + ", ".join(bad)))
    hv = d.get("client.host_volume")
    if isinstance(hv, dict):
        for name, spec in hv.items():
            if not isinstance(spec, dict):
                continue
            hp = str(spec.get("path", "")).rstrip("/") or "/"
            ro = bool(tb(spec.get("read_only")))
            sens = [s for s in _SENSITIVE_HOST_PATHS if hp == s or (s != "/" and hp.startswith(s + "/")
                                                                     and s in ("/etc", "/root", "/proc", "/sys"))]
            if not sens:
                continue
            sev = "critical" if ("docker.sock" in hp and not ro) or (hp == "/" and not ro) else (
                "medium" if ro else "high")
            out.append(d.f("OCX-080", "client.host_volume." + name,
                           'host_volume "' + name + '" path=' + hp + (" (read_only)" if ro else " (writable)"),
                           severity=sev))
    return out


def check_nomad_exposure(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    hosts = nomad_http_hosts(d)
    hp = "addresses.http" if d.has("addresses.http") else ("bind_addr" if d.has("bind_addr") else None)
    acl = bool(tb(d.get("acl.enabled")))
    wild = [h for h in hosts if host_scope(h) == "wildcard"]
    if wild:
        out.append(d.f("OCX-081", hp, (hp or "bind_addr") + " = " + " ".join(hosts) +
                       ("" if hp else " (Nomad default)"), severity="medium" if acl else "high"))
    ui = d.get("ui.enabled")
    ui_on = tb(ui) is not False   # Nomad UI defaults to enabled
    if ui_on and any(is_network(h) for h in hosts) and not acl:
        out.append(d.f("OCX-019", "ui.enabled" if d.has("ui.enabled") else hp,
                       "Nomad UI " + ("enabled" if ui is not None else "enabled by default") + " without ACLs on " +
                       " ".join(hosts)))
    out.extend(check_cors(d, "http_api_response_headers"))
    return out


def check_nomad_integration(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    vt = d.get("vault.token")
    if isinstance(vt, str) and vt.strip() and not is_reference(vt):
        out.append(d.f("OCX-082", "vault.token", "vault.token = " + mask_secret(vt)))
    ct = d.get("consul.token")
    if isinstance(ct, str) and ct.strip() and not is_reference(ct):
        out.append(d.f("OCX-083", "consul.token", "consul.token = " + mask_secret(ct)))
    if tb(d.get("vault.tls_skip_verify")):
        out.append(d.f("OCX-084", "vault.tls_skip_verify", "vault.tls_skip_verify = true"))
    if d.has("consul.verify_ssl") and tb(d.get("consul.verify_ssl")) is False:
        out.append(d.f("OCX-084", "consul.verify_ssl", "consul.verify_ssl = false"))
    va = d.get("vault.address")
    if isinstance(va, str) and va and tb(d.get("vault.enabled")) is not False:
        sch, host, _pt = parse_url(va)
        if sch == "http" and is_network(host):
            out.append(d.f("OCX-085", "vault.address", "vault.address = " + va))
    ca = d.get("consul.address")
    if isinstance(ca, str) and ca and not tb(d.get("consul.ssl")):
        _s, host, _pt = parse_url(ca)
        if is_network(host) and host_scope(host) != "template":
            out.append(d.f("OCX-085", "consul.address", "consul.address = " + ca + " (ssl not enabled)"))
    return out


def check_nomad_misc(d: Doc) -> List[Dict[str, Any]]:
    out = check_log_debug(d, "enable_debug", "log_level")
    if tb(d.get("server.enabled")) and _port(d.get("server.bootstrap_expect"), 3) == 1:
        out.append(d.f("OCX-030", "server.bootstrap_expect", "server.bootstrap_expect = 1"))
    out.extend(check_data_dir(d, "data_dir", d.get("data_dir"), strict=False))
    return out


def nomad_summary(d: Doc) -> Dict[str, Any]:
    roles = [r for r, k in (("server", "server.enabled"), ("client", "client.enabled")) if tb(d.get(k))]
    drivers = [p for p in ("raw_exec", "docker", "exec", "java", "podman") if d.has("plugin." + p)]
    return {
        "role": "Nomad " + ("+".join(roles) or "agent"),
        "region/dc": str(d.get("region", "global")) + "/" + str(d.get("datacenter", "dc1")),
        "acl": "enabled" if tb(d.get("acl.enabled")) else "disabled",
        "tls": "http=" + str(bool(tb(d.get("tls.http")))) + " rpc=" + str(bool(tb(d.get("tls.rpc")))),
        "bind": " ".join(nomad_http_hosts(d)),
        "gossip": "encrypted" if d.get("server.encrypt") else ("plaintext" if tb(d.get("server.enabled")) else "-"),
        "plugins": ", ".join(drivers) or "-",
        "host_volumes": str(len(d.get("client.host_volume") or {})),
        "vault": "token inline" if d.get("vault.token") else ("on" if tb(d.get("vault.enabled")) else "-"),
        "files": str(len(d.paths)) + " (" + ",".join(sorted(d.formats)) + ")",
    }


def audit_nomad(d: Doc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for fn in (check_nomad_acl_tls, check_nomad_gossip, check_nomad_drivers, check_nomad_exposure,
               check_nomad_integration, check_nomad_misc):
        _safe_run(ff, lambda fn=fn: fn(d), d.display)
    _safe_run(ff, lambda: check_hygiene(d, NOMAD_KEYS), d.display)
    return ff


_AUDITORS: Dict[str, Tuple[Any, Any]] = {
    "consul": (audit_consul, consul_summary),
    "nomad":  (audit_nomad, nomad_summary),
    "etcd":   (audit_etcd, etcd_summary),
}
