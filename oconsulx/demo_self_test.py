from __future__ import annotations

import base64
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .audit_orchestration_scoring import audit_targets
from .configuration import CONFIG
from .hardened_templates import HARDENED_TEMPLATES
from .path_helpers_root_aware import Ctx
from .rendering import EXPORTERS, render_result
from .rule_catalogue import RULES
from .ui_primitives import err, info, ok, print_header, section
from .value_helpers import mask_secret

_DEMO_SECRETS: List[str] = [
    "b1gs33cr3t-0000-1111-2222-333344445555", "agent-token-plaintext-1234567",
    "repl-token-9f8e7d6c5b4a39281706", "MHcCAQEEIDEMOKEYMATERIALDONOTUSE", "svc-token-abcdef0123456789",
    "s.WeakVaultTok3nDemo1234567", "c0nsul-tok-demo-98765432100", "cg8StVXbQJ0gPvMd9o7yrg==",
]


_DEMO_CONSUL_WEAK = """# OConsulX demo — deliberately insecure Consul server agent
datacenter = "dc1", data_dir = "@D@/consul-data", server = true, bootstrap_expect = 1
log_level = "INFO"
client_addr = "0.0.0.0"
ui_config { enabled = true }
enable_script_checks = true, enable_local_script_checks = true
disable_remote_exec = false, enable_debug = true
encrypt = "cg8StVXbQJ0gPvMd9o7yrg=="
encrypt_verify_incoming = false
verify_incomming = true   // typo: never applied
acl {
  enabled = true, default_policy = "allow", down_policy = "allow"
  tokens {
    initial_management = "b1gs33cr3t-0000-1111-2222-333344445555"
    agent              = "agent-token-plaintext-1234567"
    replication        = "repl-token-9f8e7d6c5b4a39281706"
  }
}
verify_incoming = false, verify_outgoing = false, verify_server_hostname = false
tls_min_version        = "tls10"
tls_cipher_suites      = "TLS_RSA_WITH_RC4_128_SHA,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
ports { http = 8500, https = -1, grpc = 8502 }
http_config { response_headers { "Access-Control-Allow-Origin" = "*" } }
connect {
  enabled = true
  ca_config { leaf_cert_ttl = "720h", private_key = <<EOT
-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIDEMOKEYMATERIALDONOTUSE
-----END EC PRIVATE KEY-----
EOT
  }
}
/* duplicate key: the second value wins */
log_level = "TRACE"
"""


_DEMO_CONSUL_SVC = """{"service": {"name": "web", "port": 80, "token": "svc-token-abcdef0123456789",
  "check": {"id": "web-script", "args": ["/usr/local/bin/check_web.sh", "-q"], "interval": "10s"}}}
"""


_DEMO_CONSUL_NOACL = """# OConsulX demo — client agent without ACLs and with a truncated gossip key
datacenter  = "dc1"
data_dir    = "/opt/consul"
server      = false
client_addr = "127.0.0.1"
encrypt     = "c2hvcnQ="
retry_join  = ["10.0.0.10", "10.0.0.11"]
"""


_DEMO_ETCD_WEAK = """# OConsulX demo — insecure etcd.conf.yml
name: etcd-demo
data-dir: @D@/etcd-data
listen-client-urls: http://0.0.0.0:2379
advertise-client-urls: http://10.0.0.5:2379
listen-peer-urls: http://0.0.0.0:2380
initial-advertise-peer-urls: http://10.0.0.5:2380
initial-cluster: etcd-demo=http://10.0.0.5:2380
initial-cluster-token: etcd-cluster
initial-cluster-state: new
listen-metrics-urls: http://0.0.0.0:2381
quota-backend-bytes: 0
enable-v2: true
enable-pprof: true
log-level: debug
cors: "*"
host-whitelist: "*"
auth-token: simple
tls-min-version: TLS1.0
cipher-suites: [TLS_RSA_WITH_3DES_EDE_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256]
client-transport-security:
  client-cert-auth: false
  auto-tls: true
peer-transport-security:
  client-cert-auth: false
  auto-tls: true
"""


_DEMO_ETCD_ENV = """# OConsulX demo — /etc/default/etcd style environment file
ETCD_NAME="etcd-env"
ETCD_DATA_DIR="/var/lib/etcd"
ETCD_LISTEN_CLIENT_URLS="https://0.0.0.0:2379"
ETCD_CERT_FILE="@D@/etcd-env.crt"
ETCD_CLIENT_CERT_AUTH="false"
ETCD_LISTEN_PEER_URLS="https://10.0.0.6:2380"
ETCD_PEER_CLIENT_CERT_AUTH="true"
ETCD_AUTH_TOKEN="jwt,pub-key=/etc/etcd/jwt.pub,priv-key=/etc/etcd/jwt.key,sign-method=RS256"
ETCD_QUOTA_BACKEND_BYTES="4294967296"
"""


_DEMO_NOMAD_WEAK = """# OConsulX demo — insecure Nomad agent (server + client)
datacenter = "dc1"
data_dir = "@D@/nomad-data"
bind_addr = "0.0.0.0"
enable_debug = true
log_level = "TRACE"
server { enabled = true, bootstrap_expect = 1, encrypt = "" }
client {
  enabled = true
  options = { "driver.raw_exec.enable" = "1" }
  host_volume "rootfs" { path = "/", read_only = false }
  host_volume "docker-sock" { path = "/var/run/docker.sock" }
}
acl { enabled = false }
tls { http = false, rpc = false }
ui { enabled = true }
plugin "raw_exec" { config { enabled = true } }
plugin "docker" {
  config {
    allow_privileged = true
    allow_caps = ["all"]
    volumes { enabled = true }
  }
}
vault {
  enabled = true
  address = "http://vault.internal:8200"
  token = "s.WeakVaultTok3nDemo1234567"
  tls_skip_verify = true
}
consul { address = "10.0.0.10:8500", token = "c0nsul-tok-demo-98765432100", verify_ssl = false }
"""


_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    'consul.d': [('OCX-002', 'ACL default_policy allow'), ('OCX-003', 'down_policy allow'),
        ('OCX-005', 'enable_script_checks RCE'), ('OCX-006', 'local script checks'),
        ('OCX-007', 'remote exec enabled'), ('OCX-009', 'documentation gossip key'),
        ('OCX-011', 'encrypt_verify_incoming=false'), ('OCX-012', 'verify_incoming=false'),
        ('OCX-013', 'verify_outgoing=false'), ('OCX-014', 'verify_server_hostname=false'),
        ('OCX-015', 'TLS 1.0 allowed'), ('OCX-016', 'RC4 cipher'), ('OCX-018', 'client_addr 0.0.0.0'),
        ('OCX-019', 'UI on network'), ('OCX-020', 'HTTP API without TLS'), ('OCX-021', 'CORS *'),
        ('OCX-022', 'plaintext gRPC'), ('OCX-023', 'enable_debug'), ('OCX-024', 'TRACE logging'),
        ('OCX-025', 'initial_management token'), ('OCX-026', 'agent / service token'),
        ('OCX-027', 'inline Connect CA key'), ('OCX-028', '720h leaf TTL'), ('OCX-029', 'script check in service'),
        ('OCX-030', 'bootstrap_expect=1'), ('OCX-051', 'data_dir 0755'), ('OCX-052', 'world-readable raft.db'),
        ('OCX-100', 'world-readable config with tokens'), ('OCX-104', 'duplicate log_level'),
        ('OCX-105', 'verify_incomming typo')],
    'consul-noacl': [('OCX-001', 'ACLs disabled'), ('OCX-010', 'short gossip key')],
    'etcd.conf.yml': [('OCX-040', 'client API http://0.0.0.0'), ('OCX-042', 'peer http'), ('OCX-044', 'auto-tls'),
        ('OCX-046', 'simple auth-token'), ('OCX-047', 'v2 API'), ('OCX-048', 'metrics on 0.0.0.0'),
        ('OCX-049', 'host-whitelist *'), ('OCX-050', 'quota 0'), ('OCX-053', 'default cluster token'),
        ('OCX-021', 'cors *'), ('OCX-023', 'pprof'), ('OCX-024', 'debug log'), ('OCX-015', 'TLS1.0'),
        ('OCX-016', '3DES cipher'), ('OCX-051', 'data-dir not 0700'), ('OCX-052', 'world-readable member/snap/db'),
        ('OCX-043', 'peer client-cert-auth false')],
    'etcd.env': [('OCX-041', 'https without client-cert-auth'), ('OCX-045', 'peer cert auth without CA'),
        ('OCX-035', 'missing cert file')],
    'nomad.d': [('OCX-070', 'ACLs disabled'), ('OCX-071', 'HTTP without TLS'), ('OCX-072', 'RPC without TLS'),
        ('OCX-076', 'raw_exec'), ('OCX-077', 'privileged docker'), ('OCX-078', 'docker volumes'),
        ('OCX-079', 'allow_caps all'), ('OCX-080', 'host_volume / and docker.sock'), ('OCX-081', 'bind 0.0.0.0'),
        ('OCX-019', 'UI without ACL'), ('OCX-082', 'vault token'), ('OCX-083', 'consul token'),
        ('OCX-084', 'tls_skip_verify'), ('OCX-085', 'vault over http'), ('OCX-023', 'enable_debug'),
        ('OCX-024', 'TRACE'), ('OCX-030', 'bootstrap_expect=1'), ('OCX-008', 'empty server.encrypt'),
        ('OCX-101', 'world-writable config'), ('OCX-100', 'world-readable config with tokens')],
}


_DEMO_EXPECT_PASS: Dict[str, List[str]] = {
    "consul": ["OCX-031", "OCX-032", "OCX-033"], "etcd": ["OCX-055"], "nomad": ["OCX-086", "OCX-033"],
}


def _demo_hardened(product: str) -> str:
    """The hardened demo set IS the shipped template, rewritten to point at temp paths."""
    t = HARDENED_TEMPLATES[product][1]
    for a, b in (("/etc/consul.d/tls", "@D@/tls"), ("/etc/nomad.d/tls", "@D@/tls"), ("/etc/etcd/pki", "@D@/tls"),
                 ("/etc/etcd/jwt", "@D@/tls/jwt"), ('"/opt/consul"', '"@D@/consul-data"'),
                 ('"/opt/nomad"', '"@D@/nomad-data"'), ("/var/lib/etcd", "@D@/etcd-data"),
                 ("<consul keygen output>", "@KEY@"), ("<nomad operator gossip keyring generate>", "@KEY@"),
                 ("<unique-per-cluster>", "prod-etcd-7f3a9c41")):
        t = t.replace(a, b)
    return t.replace("{{ GetPrivateIP }}", "10.0.0.10" if product == "consul" else "10.0.0.20")


def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p


def _demo_dir(p: Path, mode: int, files: Dict[str, int]) -> None:
    p.mkdir(parents=True, exist_ok=True)
    for rel, fm in files.items():
        _demo_write(p / rel, "DEMO-DATA\n", fm)
    for dp, _dn, _fn in os.walk(p):
        os.chmod(dp, mode)


def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)


def _demo_build(tmp: Path) -> Dict[str, Any]:
    w, h = tmp / "weak", tmp / "hard"
    key1 = base64.b64encode(os.urandom(32)).decode()
    key2 = base64.b64encode(os.urandom(32)).decode()
    _DEMO_SECRETS.extend([key1, key2])
    sub = lambda t, base, key="": t.replace("@D@", str(base)).replace("@KEY@", key)  # noqa: E731
    # weak
    _demo_dir(w / "consul-data", 0o755, {"raft/raft.db": 0o644, "serf/local.keyring": 0o644})
    _demo_dir(w / "etcd-data", 0o755, {"member/snap/db": 0o644})
    _demo_dir(w / "nomad-data", 0o755, {"server/raft/raft.db": 0o600})
    paths = {
        "consul.d": [_demo_write(w / "consul.d" / "consul.hcl", sub(_DEMO_CONSUL_WEAK, w), 0o644),
                     _demo_write(w / "consul.d" / "web-service.json", _DEMO_CONSUL_SVC, 0o644)],
        "consul-noacl": _demo_write(w / "consul-noacl.hcl", _DEMO_CONSUL_NOACL, 0o640),
        "etcd.conf.yml": _demo_write(w / "etcd.conf.yml", sub(_DEMO_ETCD_WEAK, w), 0o644),
        "etcd.env": _demo_write(w / "etcd.env", sub(_DEMO_ETCD_ENV, w), 0o640),
        "nomad.d": [_demo_write(w / "nomad.d" / "nomad.hcl", sub(_DEMO_NOMAD_WEAK, w), 0o666)],
    }
    # hardened
    for fn in ("consul-agent-ca.pem", "dc1-server-consul-0.pem", "server.crt", "peer.crt", "ca.crt",
               "nomad-agent-ca.pem", "global-server-nomad.pem", "jwt.pub"):
        _demo_write(h / "tls" / fn, "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    for fn in ("dc1-server-consul-0-key.pem", "server.key", "peer.key", "global-server-nomad-key.pem", "jwt.key"):
        _demo_write(h / "tls" / fn, "DEMO PRIVATE KEY PLACEHOLDER\n", 0o600)
    _demo_dir(h / "consul-data", 0o700, {"raft/raft.db": 0o600})
    _demo_dir(h / "etcd-data", 0o700, {"member/snap/db": 0o600})
    _demo_dir(h / "nomad-data", 0o700, {"server/raft/raft.db": 0o600})
    hard = {
        "consul": _demo_write(h / "consul.d" / "consul.hcl", sub(_demo_hardened("consul"), h, key1), 0o640),
        "etcd": _demo_write(h / "etcd.conf.yml", sub(_demo_hardened("etcd"), h), 0o640),
        "nomad": _demo_write(h / "nomad.d" / "nomad.hcl", sub(_demo_hardened("nomad"), h, key2), 0o640),
    }
    return {"weak": paths, "hard": hard}


def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="oconsulx-demo-"))
    rc = 0
    n_secrets = len(_DEMO_SECRETS)
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        wp, hp = built["weak"], built["hard"]
        ctx = Ctx(None)
        res_w = audit_targets({"consul": wp["consul.d"] + [wp["consul-noacl"]],
                               "etcd": [wp["etcd.conf.yml"], wp["etcd.env"]], "nomad": wp["nomad.d"]}, ctx)
        res_h = audit_targets({"consul": [hp["consul"]], "etcd": [hp["etcd"]], "nomad": [hp["nomad"]]}, ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by: Dict[str, Dict[str, Any]] = {}
        for r in res_w["reports"]:
            for key in _DEMO_EXPECT:
                rp = Path(r["path"])
                if key in rp.parts or rp.name.startswith(key):
                    by[key] = r
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            _demo_check(by.get(key), exp, missed)
            r = by.get(key)
            if r and key in ("consul.d", "etcd.conf.yml", "nomad.d") and r["score"]["grade"] not in ("E", "F"):
                err(key + " graded " + r["score"]["grade"] + " (expected E/F)")
                missed.append("grade-" + key)
        section("hardened set (Consul + etcd + Nomad)")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp-" + r["kind"])
            else:
                ok("hardened " + r["kind"].ljust(6) + " no medium/high/critical findings (grade " +
                   r["score"]["grade"] + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS.get(r["kind"], []):
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened sets clean.")
    finally:
        del _DEMO_SECRETS[n_secrets:]
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
