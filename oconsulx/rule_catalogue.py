from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

from .finding_model import _SEV_PENALTY

def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str, prod: str = "all") -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix,
                 "product": prod}


RULES: Dict[str, Dict[str, str]] = dict([
    _rule('OCX-001', 'acl', 'critical', 'Consul ACL system disabled', 'CWE-306', 'T1078',
          'acl.enabled is false or absent. Every client that can reach the HTTP/DNS/gRPC API can read and write the'
          ' KV store, register or deregister services, read intentions and manipulate the catalog anonymously.',
          'Set acl { enabled = true, default_policy = "deny", enable_token_persistence = true } and bootstrap the'
          ' ACL system with `consul acl bootstrap`.', 'consul'),
    _rule('OCX-002', 'acl', 'high', 'ACL default_policy is "allow"', 'CWE-276', 'T1078',
          'With default_policy = "allow" (which is also the built-in default when acl.enabled is set without a'
          ' policy) ACLs act as a deny-list: any operation not explicitly denied is permitted to the anonymous'
          ' token.',
          'Set acl.default_policy = "deny" and grant least-privilege policies per service / operator.', 'consul'),
    _rule('OCX-003', 'acl', 'medium', 'ACL down_policy is "allow"', 'CWE-636', 'T1078',
          'When the leader / ACL datacenter is unreachable the agent fails open and allows every request.',
          'Use down_policy = "extend-cache" (default) or "deny".', 'consul'),
    _rule('OCX-004', 'acl', 'medium', 'Default token configured for anonymous requests', 'CWE-284', 'T1078',
          'acl.tokens.default (acl_token) is used for every request that carries no token, silently granting its'
          ' privileges to anonymous callers.',
          'Remove the default token; give the anonymous token a minimal DNS / service-discovery read policy instead.', 'consul'),
    _rule('OCX-005', 'exec', 'critical', 'enable_script_checks — remote code execution via the HTTP API', 'CWE-78', 'T1059.004',
          'enable_script_checks allows script / args health checks to be registered through the HTTP API. Combined'
          ' with a reachable API (and especially without default-deny ACLs) this is a well-known, actively exploited'
          ' unauthenticated RCE (Metasploit exploit/multi/misc/consul_service_exec).',
          'Set enable_script_checks = false. If scripts are required use enable_local_script_checks (config files'
          ' only) together with ACL default deny.', 'consul'),
    _rule('OCX-006', 'exec', 'medium', 'enable_local_script_checks enabled', 'CWE-78', 'T1059.004',
          'Script checks may be defined in local configuration files. Anyone able to write to the config directory'
          ' (or reload the agent) gains command execution as the consul user.',
          'Prefer HTTP/TCP/gRPC checks; restrict config directory ownership to root:consul 0750.', 'consul'),
    _rule('OCX-007', 'exec', 'high', 'Remote exec enabled (disable_remote_exec = false)', 'CWE-78', 'T1072',
          '`consul exec` lets any token with write on the _rexec KV prefix run arbitrary commands on every agent.',
          'Set disable_remote_exec = true (default since Consul 0.8) and use a proper orchestration tool.', 'consul'),
    _rule('OCX-029', 'exec', 'low', 'Service definition embeds a script / args health check', 'CWE-78', 'T1059.004',
          'A service or check definition runs a local command. It only executes when script checks are enabled and'
          ' grows the command-execution surface of the agent.',
          'Replace script checks with http / tcp / grpc checks where possible.', 'consul'),
    _rule('OCX-008', 'gossip', 'high', 'Gossip (Serf) encryption disabled', 'CWE-319', 'T1040',
          'No encrypt key is configured, so LAN/WAN gossip is unencrypted and unauthenticated: an attacker on the'
          ' network can join the pool, inject members, read membership and trigger user events.',
          'Generate a key with `consul keygen` / `nomad operator gossip keyring generate` and set encrypt (Consul)'
          ' or server.encrypt (Nomad) on every agent.'),
    _rule('OCX-009', 'gossip', 'critical', 'Gossip key is a public documentation example', 'CWE-798', 'T1552.001',
          'The encrypt key is copied from official HashiCorp documentation / tutorials and must be considered'
          ' public.',
          'Rotate the keyring immediately (keyring -install / -use / -remove) with a freshly generated key.'),
    _rule('OCX-010', 'gossip', 'high', 'Gossip key malformed or weak', 'CWE-326', 'T1600',
          'The encrypt value is not valid base64 of 16/24/32 random bytes or decodes to low-entropy material.',
          'Use a 32-byte key from `consul keygen` (AES-256).'),
    _rule('OCX-011', 'gossip', 'medium', 'Gossip encryption verification disabled', 'CWE-319', 'T1557',
          'encrypt_verify_incoming / encrypt_verify_outgoing = false is meant only for key roll-out; left in place'
          ' it accepts or sends unencrypted gossip.', 'Set both to true once the key is distributed.', 'consul'),
    _rule('OCX-033', 'gossip', 'pass', 'Gossip encryption enabled with a strong key', '', '',
          'A well-formed, high-entropy gossip key is configured.', '—'),
    _rule('OCX-012', 'tls', 'high', 'verify_incoming disabled — no mutual TLS', 'CWE-295', 'T1557',
          'Incoming RPC / HTTPS connections are not required to present a certificate signed by the cluster CA, so'
          ' any host can talk to the agent RPC port.',
          'Set tls.defaults.verify_incoming = true (or tls.internal_rpc.verify_incoming) on servers; use'
          ' auto_encrypt to distribute client certificates.', 'consul'),
    _rule('OCX-013', 'tls', 'high', 'verify_outgoing disabled — agent RPC may be cleartext', 'CWE-319', 'T1040',
          'Outgoing RPC is not required to use TLS, so server ↔ client traffic (including tokens and KV data) may'
          ' cross the network in clear text.',
          'Set tls.defaults.verify_outgoing = true and configure ca_file.', 'consul'),
    _rule('OCX-014', 'tls', 'high', 'Server hostname verification disabled', 'CWE-297', 'T1557',
          'verify_server_hostname is false, so any certificate signed by the CA (e.g. a client certificate) can'
          ' impersonate a server and capture replication / ACL traffic.',
          'Set tls.internal_rpc.verify_server_hostname = true (Consul) or tls.verify_server_hostname = true (Nomad).'),
    _rule('OCX-015', 'tls', 'medium', 'Legacy TLS protocol version allowed', 'CWE-327', 'T1600',
          'TLS 1.0 / 1.1 is permitted as minimum version.', 'Use TLS 1.2 or TLS 1.3 as minimum.'),
    _rule('OCX-016', 'tls', 'medium', 'Weak TLS cipher suites enabled', 'CWE-327', 'T1600',
          'RC4, 3DES, CBC-SHA1, NULL, EXPORT or static-RSA key exchange suites are allowed.',
          'Restrict to ECDHE + AEAD (AES-GCM / CHACHA20-POLY1305) suites.'),
    _rule('OCX-017', 'tls', 'medium', 'auto_encrypt.allow_tls without verify_incoming', 'CWE-295', 'T1557',
          'Servers hand out client certificates via auto_encrypt but do not require them on incoming RPC, so the'
          ' certificates provide encryption without authentication.',
          'Enable verify_incoming on servers when using auto_encrypt.', 'consul'),
    _rule('OCX-032', 'tls', 'pass', 'Mutual TLS enforced', '', '',
          'verify_incoming, verify_outgoing and server hostname verification are all enabled.', '—'),
    _rule('OCX-034', 'tls', 'high', 'TLS private key file readable by other users', 'CWE-732', 'T1552.004',
          'The key_file referenced by the configuration is group/world-readable.',
          'chown root:<service> and chmod 0600 / 0640 the private key.'),
    _rule('OCX-035', 'tls', 'medium', 'Referenced TLS file missing', 'CWE-295', '',
          'A ca_file / cert_file / key_file path does not exist (inside --root if given); the agent will fail or'
          ' fall back to weaker behaviour.', 'Fix the path or deploy the certificate material.'),
    _rule('OCX-018', 'exposure', 'high', 'Consul HTTP API bound to all interfaces', 'CWE-1327', 'T1190',
          'client_addr / addresses.http is 0.0.0.0 (or ::), exposing the HTTP, DNS and gRPC interfaces on every'
          ' network the host is attached to.',
          'Bind client_addr to 127.0.0.1 or a dedicated management interface and firewall 8500/8501.', 'consul'),
    _rule('OCX-019', 'exposure', 'high', 'Web UI exposed on a network interface', 'CWE-284', 'T1190',
          'The built-in web UI is enabled and the HTTP listener is reachable from the network.',
          'Disable the UI on servers (ui_config.enabled = false) or bind it to loopback behind an authenticating'
          ' proxy.'),
    _rule('OCX-020', 'exposure', 'high', 'HTTP API served without TLS', 'CWE-319', 'T1040',
          'The plain HTTP port is enabled and HTTPS is not, so ACL tokens (X-Consul-Token) and KV values travel in'
          ' clear text.', 'Set ports { http = -1, https = 8501 } and configure tls.https.'),
    _rule('OCX-021', 'exposure', 'medium', 'Wildcard CORS on the HTTP API', 'CWE-942', 'T1189',
          'Access-Control-Allow-Origin "*" (Consul http_config.response_headers / etcd cors) lets any web page the'
          ' operator visits issue cross-origin requests to the API.', 'Remove the header or restrict origins.'),
    _rule('OCX-022', 'exposure', 'low', 'gRPC plaintext port exposed', 'CWE-319', 'T1040',
          'ports.grpc (plaintext xDS) is enabled while the client address is reachable from the network.',
          'Use ports.grpc_tls and set ports.grpc = -1.', 'consul'),
    _rule('OCX-081', 'exposure', 'medium', 'Nomad API / UI bound to all interfaces', 'CWE-1327', 'T1190',
          'bind_addr / addresses.http is 0.0.0.0 so the HTTP API (job submission) and UI are reachable from every'
          ' network.', 'Bind the HTTP address to a management interface; keep ACL + TLS mandatory.', 'nomad'),
    _rule('OCX-048', 'exposure', 'medium', 'etcd metrics endpoint exposed on the network', 'CWE-200', 'T1082',
          'listen-metrics-urls is an unauthenticated plain-HTTP listener on a non-loopback address; /metrics and'
          ' /health leak cluster topology and key-space statistics.',
          'Bind metrics to 127.0.0.1 or protect it.', 'etcd'),
    _rule('OCX-049', 'exposure', 'low', 'etcd host-whitelist wildcard', 'CWE-350', 'T1189',
          'host-whitelist "*" disables Host-header checks that mitigate DNS-rebinding against insecure listeners.',
          'Set host-whitelist to the expected hostnames.', 'etcd'),
    _rule('OCX-023', 'debug', 'medium', 'Profiling endpoints enabled (pprof)', 'CWE-215', 'T1082',
          'enable_debug (Consul / Nomad) or enable-pprof (etcd) exposes /debug/pprof which leaks memory contents,'
          ' goroutine stacks and enables resource-exhaustion attacks.', 'Disable in production.'),
    _rule('OCX-024', 'debug', 'low', 'Verbose log level (DEBUG / TRACE)', 'CWE-532', 'T1005',
          'Debug / trace logging can record request bodies, tokens and KV values.', 'Use INFO or WARN.'),
    _rule('OCX-025', 'secrets', 'critical', 'Management / bootstrap token in plaintext', 'CWE-798', 'T1552.001',
          'acl.tokens.initial_management (master / acl_master_token) or agent_recovery grants global-management'
          ' privileges and is stored in clear text in the agent configuration.',
          'Remove it from the file after bootstrap; store tokens in Vault or use `consul acl set-agent-token` with'
          ' enable_token_persistence.', 'consul'),
    _rule('OCX-026', 'secrets', 'high', 'ACL token stored in plaintext', 'CWE-256', 'T1552.001',
          'An agent / replication / service token is written into a configuration file.',
          'Load tokens at runtime (consul acl set-agent-token, CONSUL_HTTP_TOKEN_FILE, Vault agent templating) and'
          ' restrict file permissions to 0640.'),
    _rule('OCX-027', 'connect', 'high', 'Connect CA private key embedded in config', 'CWE-321', 'T1552.004',
          'connect.ca_config.private_key contains the service-mesh root CA key in clear text; whoever reads the file'
          ' can mint certificates for any service.',
          'Use the Vault CA provider or a file readable only by consul.', 'consul'),
    _rule('OCX-028', 'connect', 'low', 'Long Connect leaf certificate TTL', 'CWE-324', '',
          'Leaf certificates live longer than the configured threshold, extending the window for stolen credentials.',
          'Keep leaf_cert_ttl at 72h or lower.', 'consul'),
    _rule('OCX-030', 'storage', 'low', 'Single-server bootstrap (no quorum)', 'CWE-654', 'T1499',
          'bootstrap_expect / bootstrap is set for a single server: no fault tolerance and a single node holds all'
          ' Raft state.', 'Run 3 or 5 servers with bootstrap_expect = 3/5.'),
    _rule('OCX-031', 'acl', 'pass', 'ACLs enabled with default-deny', '', '',
          'ACLs are enabled and default_policy is "deny".', '—'),
    _rule('OCX-040', 'etcd', 'critical', 'etcd client API over plaintext HTTP on the network', 'CWE-319', 'T1040',
          'listen-client-urls contains http:// on a non-loopback address: no encryption and no client certificate'
          ' authentication. For Kubernetes this exposes every Secret in the cluster.',
          'Use https:// client URLs with cert-file / key-file, client-cert-auth: true and trusted-ca-file.', 'etcd'),
    _rule('OCX-041', 'etcd', 'high', 'etcd client certificate authentication disabled', 'CWE-306', 'T1078',
          'Clients connect over TLS but are not required to present a certificate (client-cert-auth false) — any'
          ' host reaching port 2379 talks to the key-value store.',
          'Set client-transport-security.client-cert-auth: true with a trusted-ca-file.', 'etcd'),
    _rule('OCX-042', 'etcd', 'high', 'etcd peer traffic over plaintext HTTP', 'CWE-319', 'T1557',
          'listen-peer-urls uses http:// on a non-loopback address; Raft replication of the entire key space is'
          ' unencrypted and an attacker can join as a member.',
          'Use https:// peer URLs with peer certificates.', 'etcd'),
    _rule('OCX-043', 'etcd', 'high', 'etcd peer client-cert-auth disabled', 'CWE-306', 'T1557',
          'Peers are not required to authenticate with a certificate signed by the peer CA.',
          'Set peer-transport-security.client-cert-auth: true and peer trusted-ca-file.', 'etcd'),
    _rule('OCX-044', 'etcd', 'medium', 'auto-tls / peer-auto-tls self-signed certificates', 'CWE-295', 'T1557',
          'auto-tls generates throw-away self-signed certificates that cannot be verified, giving encryption without'
          ' authentication.', 'Provision CA-signed certificates and disable auto-tls.', 'etcd'),
    _rule('OCX-045', 'etcd', 'high', 'client-cert-auth without trusted-ca-file', 'CWE-295', '',
          'Client / peer certificate authentication is requested but no trusted CA is configured.',
          'Point trusted-ca-file / peer trusted-ca-file at the issuing CA.', 'etcd'),
    _rule('OCX-046', 'etcd', 'medium', 'etcd simple token authentication', 'CWE-613', 'T1550',
          'auth-token "simple" issues stateful, non-expiring-until-TTL bearer tokens unsuitable for production.',
          'Use auth-token: jwt,pub-key=…,priv-key=…,sign-method=RS256/ES256.', 'etcd'),
    _rule('OCX-047', 'etcd', 'medium', 'etcd v2 API / v2v3 emulation enabled', 'CWE-477', 'T1190',
          'enable-v2 exposes the deprecated v2 key-space API with a separate (often unconfigured) auth model.',
          'Disable enable-v2 / experimental-enable-v2v3.', 'etcd'),
    _rule('OCX-053', 'etcd', 'low', 'Default initial-cluster-token', 'CWE-1188', '',
          'initial-cluster-token "etcd-cluster" is the documented default; members of unrelated clusters can'
          ' cross-talk during bootstrap.', 'Use a unique token per cluster.', 'etcd'),
    _rule('OCX-054', 'etcd', 'low', 'Peer certificates not restricted by CN / hostname', 'CWE-297', 'T1557',
          'peer-cert-allowed-cn / peer-cert-allowed-hostname is not set, so any certificate from the peer CA can'
          ' join as a member.', 'Set peer-cert-allowed-cn to the dedicated peer certificate CN.', 'etcd'),
    _rule('OCX-055', 'etcd', 'pass', 'etcd mTLS enforced for clients and peers', '', '',
          'HTTPS with client-cert-auth on both the client and peer transport.', '—'),
    _rule('OCX-056', 'etcd', 'info', 'etcd RBAC state must be verified at runtime', '', '',
          'Role-based authentication (etcdctl auth enable) is stored in the data directory, not in the configuration'
          ' file, and cannot be verified offline.', 'Run `etcdctl auth status` on the cluster.', 'etcd'),
    _rule('OCX-050', 'storage', 'medium', 'etcd backend quota not set', 'CWE-770', 'T1499',
          'quota-backend-bytes is 0 / unset or larger than 8 GiB; a client flooding writes can exhaust the disk or'
          ' degrade the cluster.', 'Set quota-backend-bytes between 2 and 8 GiB and alert on NOSPACE.', 'etcd'),
    _rule('OCX-051', 'storage', 'high', 'Data directory permissions too open', 'CWE-732', 'T1005',
          'The data-dir is accessible to group / other. etcd ≥3.4.10 expects 0700 — the bbolt database holds every'
          ' key, including Kubernetes Secrets.', 'chmod 0700 the data directory.'),
    _rule('OCX-052', 'storage', 'critical', 'Snapshot / database file readable by other users', 'CWE-552', 'T1005',
          'A member/snap/db, *.snap, raft.db or state snapshot file is world-readable — a full copy of the key space'
          ' (and every secret) for any local user.', 'chmod 0600 all database and snapshot files.'),
    _rule('OCX-070', 'acl', 'critical', 'Nomad ACL system disabled', 'CWE-306', 'T1078',
          'acl.enabled is false/absent: anyone reaching the HTTP API can submit jobs — i.e. run arbitrary code on'
          ' every client node.', 'Set acl { enabled = true } and bootstrap with `nomad acl bootstrap`.', 'nomad'),
    _rule('OCX-071', 'tls', 'high', 'Nomad HTTP API without TLS', 'CWE-319', 'T1040',
          'tls.http is false, so ACL tokens and job specs (including templated secrets) travel in clear text.',
          'Set tls { http = true, ca_file, cert_file, key_file }.', 'nomad'),
    _rule('OCX-072', 'tls', 'high', 'Nomad RPC without TLS', 'CWE-319', 'T1557',
          'tls.rpc is false: server ↔ client RPC is unauthenticated and unencrypted; a rogue node can register as a'
          ' client and receive allocations (and their secrets).', 'Set tls.rpc = true with mutual TLS.', 'nomad'),
    _rule('OCX-074', 'tls', 'low', 'HTTPS client certificates not required', 'CWE-295', '',
          'verify_https_client is false — acceptable with ACLs, but mTLS on the API is defence in depth.',
          'Set tls.verify_https_client = true where clients have certificates.', 'nomad'),
    _rule('OCX-075', 'tls', 'medium', 'Nomad rpc_upgrade_mode left enabled', 'CWE-319', 'T1557',
          'rpc_upgrade_mode accepts both TLS and plaintext RPC; it is a migration aid only.',
          'Remove rpc_upgrade_mode after all agents run TLS.', 'nomad'),
    _rule('OCX-076', 'drivers', 'critical', 'raw_exec driver enabled', 'CWE-250', 'T1610',
          'raw_exec runs tasks without any isolation as the Nomad client user (usually root). Any job submitter gets'
          ' root on every client node.',
          'Disable raw_exec; use exec / docker with ACL namespace restrictions.', 'nomad'),
    _rule('OCX-077', 'drivers', 'high', 'Docker driver allows privileged containers', 'CWE-250', 'T1611',
          'allow_privileged = true (or docker.privileged.enabled) lets jobs request privileged containers, a trivial'
          ' host escape.', 'Set allow_privileged = false.', 'nomad'),
    _rule('OCX-078', 'drivers', 'medium', 'Docker driver host bind-mounts enabled', 'CWE-668', 'T1611',
          'volumes.enabled = true allows jobs to bind-mount arbitrary host paths (e.g. /etc, docker.sock).',
          'Disable docker volumes; expose specific host_volume entries instead.', 'nomad'),
    _rule('OCX-079', 'drivers', 'high', 'Docker driver allows dangerous capabilities', 'CWE-250', 'T1611',
          'allow_caps includes ALL / SYS_ADMIN / SYS_PTRACE / NET_ADMIN / SYS_MODULE / DAC_READ_SEARCH.',
          'Restrict allow_caps to the Docker default set.', 'nomad'),
    _rule('OCX-080', 'drivers', 'high', 'Sensitive host_volume exposed to jobs', 'CWE-668', 'T1611',
          'A client host_volume exposes /, /etc, /root, /var/run/docker.sock, /proc, /sys or similar to jobs'
          ' (writable unless read_only = true).',
          'Remove the volume or make it read_only and ACL-restricted.', 'nomad'),
    _rule('OCX-082', 'integration', 'critical', 'Vault token in plaintext', 'CWE-798', 'T1552.001',
          'vault.token stores a (typically periodic, highly privileged) Vault token in the Nomad configuration.',
          'Use workload identity (Nomad 1.7+) or VAULT_TOKEN from a protected environment file.', 'nomad'),
    _rule('OCX-083', 'integration', 'high', 'Consul token embedded in Nomad config', 'CWE-256', 'T1552.001',
          'consul.token is stored in clear text in the Nomad agent configuration.',
          'Use Consul workload identity or CONSUL_HTTP_TOKEN_FILE with 0600 permissions.', 'nomad'),
    _rule('OCX-084', 'integration', 'high', 'TLS verification disabled toward Vault / Consul', 'CWE-295', 'T1557',
          'tls_skip_verify = true / verify_ssl = false lets a network attacker impersonate Vault or Consul and'
          ' harvest tokens.', 'Enable verification and configure ca_file.', 'nomad'),
    _rule('OCX-085', 'integration', 'medium', 'Vault / Consul address over plaintext HTTP', 'CWE-319', 'T1040',
          'The integration address uses http:// on a non-loopback host; tokens are sent unencrypted.',
          'Use https:// addresses (ssl = true for Consul).', 'nomad'),
    _rule('OCX-086', 'acl', 'pass', 'Nomad ACLs and TLS enforced', '', '',
          'ACLs are enabled and both HTTP and RPC use TLS.', '—', 'nomad'),
    _rule('OCX-100', 'perms', 'high', 'Configuration containing secrets is world-readable', 'CWE-538', 'T1552.001',
          'The file holds tokens / keys and is readable by every local user.',
          'chmod 0640 (owner root, group = service) or move secrets out of the file.'),
    _rule('OCX-101', 'perms', 'high', 'Configuration file world-writable', 'CWE-732', 'T1574',
          'Any local user can rewrite the agent configuration (e.g. enable script checks or raw_exec).',
          'chmod o-w; owner root.'),
    _rule('OCX-102', 'perms', 'medium', 'Configuration file group-writable', 'CWE-732', 'T1574',
          'Group members can modify the agent configuration.', 'chmod g-w unless strictly required.'),
    _rule('OCX-103', 'parser', 'low', 'Syntax error', 'CWE-1286', '',
          'The file could not be fully parsed; checks may be incomplete and the agent may refuse to start.',
          'Fix the syntax (consul validate / nomad config validate / yamllint).'),
    _rule('OCX-104', 'parser', 'low', 'Duplicate key', 'CWE-1286', '',
          'A key is defined more than once; only the last value is effective, which hides intended settings.',
          'Remove the duplicate.'),
    _rule('OCX-105', 'parser', 'low', 'Unknown / misspelled security key', 'CWE-1286', '',
          'The key is not recognised but is very close to a security-relevant key, so the intended control is'
          ' silently not applied.', 'Fix the spelling.'),
    _rule('OCX-106', 'parser', 'info', 'Configuration summary', '', '',
          'Parsed configuration overview.', '—'),
    _rule('OCX-107', 'parser', 'info', 'Internal check error', '', '',
          'A check raised an unexpected exception.', 'Report this to owlsec.org.'),
    _rule('OCX-108', 'parser', 'info', 'File could not be read', '', '',
          'I/O error reading a configuration file.', 'Check path and permissions.'),
])


def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
