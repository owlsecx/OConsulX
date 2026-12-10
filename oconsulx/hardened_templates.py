from __future__ import annotations

import re
import textwrap
from typing import Dict, Optional, Tuple

from .finding_model import CATEGORIES, PRODUCTS
from .rule_catalogue import RULES

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "consul": ("consul-hardened.hcl", """# ── OConsulX hardened baseline — Consul server agent (1.15+) ──
datacenter       = "dc1"
data_dir         = "/opt/consul"           # chmod 0750 consul:consul
server           = true
bootstrap_expect = 3
bind_addr        = "{{ GetPrivateIP }}"
client_addr      = "127.0.0.1"
log_level        = "INFO"

ui_config { enabled = false }              # enable only behind an authenticating proxy

enable_script_checks       = false
enable_local_script_checks = false
disable_remote_exec        = true

# gossip — `consul keygen`; prefer -encrypt via a 0600 file / env
encrypt                 = "<consul keygen output>"
encrypt_verify_incoming = true
encrypt_verify_outgoing = true

acl {
  enabled                  = true
  default_policy           = "deny"
  down_policy              = "extend-cache"
  enable_token_persistence = true
  # tokens are set at runtime: consul acl set-agent-token agent <token>
}

tls {
  defaults {
    ca_file         = "/etc/consul.d/tls/consul-agent-ca.pem"
    cert_file       = "/etc/consul.d/tls/dc1-server-consul-0.pem"
    key_file        = "/etc/consul.d/tls/dc1-server-consul-0-key.pem"   # 0600
    verify_incoming = true
    verify_outgoing = true
    tls_min_version = "TLSv1_2"
  }
  internal_rpc { verify_server_hostname = true }
}
auto_encrypt { allow_tls = true }

ports { http = -1, https = 8501, grpc = -1, grpc_tls = 8503 }

connect {
  enabled = true
  ca_provider = "vault"                    # keep the CA key out of this file
  ca_config { leaf_cert_ttl = "72h" }
}
"""),
    "etcd": ("etcd-hardened.conf.yml", """# ── OConsulX hardened baseline — etcd 3.5+ member ──
name: etcd-1
data-dir: /var/lib/etcd                    # chmod 0700 etcd:etcd
listen-client-urls: https://10.0.0.5:2379,https://127.0.0.1:2379
advertise-client-urls: https://10.0.0.5:2379
listen-peer-urls: https://10.0.0.5:2380
initial-advertise-peer-urls: https://10.0.0.5:2380
initial-cluster-token: <unique-per-cluster>
listen-metrics-urls: http://127.0.0.1:2381
quota-backend-bytes: 8589934592
auth-token: jwt,pub-key=/etc/etcd/jwt.pub,priv-key=/etc/etcd/jwt.key,sign-method=RS256,ttl=10m
log-level: info
enable-pprof: false
enable-v2: false
tls-min-version: TLS1.2
cipher-suites: [TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384]
client-transport-security:
  cert-file: /etc/etcd/pki/server.crt
  key-file: /etc/etcd/pki/server.key
  client-cert-auth: true
  trusted-ca-file: /etc/etcd/pki/ca.crt
  auto-tls: false
peer-transport-security:
  cert-file: /etc/etcd/pki/peer.crt
  key-file: /etc/etcd/pki/peer.key
  client-cert-auth: true
  trusted-ca-file: /etc/etcd/pki/ca.crt
  allowed-cn: etcd-peer
  auto-tls: false
# after start: etcdctl user add root && etcdctl auth enable
"""),
    "nomad": ("nomad-hardened.hcl", """# ── OConsulX hardened baseline — Nomad agent (1.7+) ──
datacenter = "dc1"
data_dir   = "/opt/nomad"                  # chmod 0700
bind_addr  = "{{ GetPrivateIP }}"
log_level  = "INFO"

server {
  enabled          = true
  bootstrap_expect = 3
  encrypt          = "<nomad operator gossip keyring generate>"
}

client {
  enabled = true
  host_volume "app-data" { path = "/srv/app-data", read_only = true }
}

acl { enabled = true }

tls {
  http                   = true
  rpc                    = true
  ca_file                = "/etc/nomad.d/tls/nomad-agent-ca.pem"
  cert_file              = "/etc/nomad.d/tls/global-server-nomad.pem"
  key_file               = "/etc/nomad.d/tls/global-server-nomad-key.pem"
  verify_server_hostname = true
  verify_https_client    = true
  tls_min_version        = "tls12"
}

plugin "docker" { config { allow_privileged = false, volumes { enabled = false } } }
# raw_exec intentionally not enabled

vault {
  enabled = true
  address = "https://vault.service.consul:8200"
  # workload identity — no vault.token here
}

consul { address = "127.0.0.1:8501", ssl = true }
"""),
}


def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in ("consul", "etcd", "nomad"))


def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OCX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  product     : " + {"all": "Consul / etcd / Nomad"}.get(r["product"], PRODUCTS.get(r["product"], r["product"])),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
