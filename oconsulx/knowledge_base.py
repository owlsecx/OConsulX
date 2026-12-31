from __future__ import annotations

import re
from typing import Dict, Set, Tuple

_DOC_GOSSIP_KEYS: Set[str] = {"cg8StVXbQJ0gPvMd9o7yrg==", "pUqJrVyVRj5jsiYEkM/tFQYfWyJIv4s3XkvDAy7Cxv8="}


_CONSUL_TOKEN_KEYS: Dict[str, str] = {
    # dotted path → kind ("mgmt" = global management, "token" = other)
    "acl.tokens.initial_management": "mgmt", "acl.tokens.master": "mgmt",
    "acl.tokens.agent_recovery": "mgmt", "acl.tokens.agent_master": "mgmt",
    "acl_master_token": "mgmt", "acl_agent_master_token": "mgmt",
    "acl.tokens.agent": "token", "acl.tokens.default": "token", "acl.tokens.replication": "token",
    "acl.tokens.config_file_service_registration": "token", "acl.tokens.dns": "token",
    "acl_token": "token", "acl_agent_token": "token", "acl_replication_token": "token",
    "acl.master_token": "mgmt", "acl.agent_master_token": "mgmt", "acl.agent_token": "token",
    "acl.token": "token", "acl.replication_token": "token",
}


CONSUL_KEYS: Set[str] = set("""
acl acl_datacenter acl_default_policy acl_down_policy acl_master_token acl_token acl_agent_token
acl_agent_master_token acl_replication_token acl_ttl addresses advertise_addr advertise_addr_wan
advertise_addr_ipv4 advertise_addr_ipv6 alt_domain audit auto_config auto_encrypt auto_reload_config
autopilot bind_addr bootstrap bootstrap_expect ca_file ca_path cert_file check check_update_interval checks
client_addr config_entries connect data_dir datacenter disable_anonymous_signature disable_host_node_id
disable_keyring_file disable_remote_exec disable_update_check discovery_max_stale dns_config domain
enable_agent_tls_for_checks enable_central_service_config enable_debug enable_local_script_checks
enable_script_checks enable_syslog encrypt encrypt_verify_incoming encrypt_verify_outgoing http_config
key_file leave_on_terminate license_path limits log_file log_json log_level log_rotate_bytes
log_rotate_duration log_rotate_max_files node_id node_meta node_name performance pid_file ports
primary_datacenter primary_gateways raft_protocol read_replica reconnect_timeout recursors retry_interval
retry_join retry_join_wan retry_max rpc segment segments server server_name serf_lan serf_lan_allowed_cidrs
serf_wan service services session_ttl_min skip_leave_on_interrupt start_join start_join_wan syslog_facility
telemetry tls tls_cipher_suites tls_min_version tls_prefer_server_cipher_suites translate_wan_addrs ui
ui_config ui_dir unix_sockets verify_incoming verify_incoming_https verify_incoming_rpc verify_outgoing
verify_server_hostname watches peering experiments cloud locality reporting
""".split())


NOMAD_KEYS: Set[str] = set("""
acl addresses advertise audit autopilot bind_addr client consul data_dir datacenter disable_anonymous_signature
disable_update_check enable_debug enable_syslog http_api_response_headers keyring leave_on_interrupt
leave_on_terminate limits log_file log_json log_level log_rotate_bytes log_rotate_duration log_rotate_max_files
name plugin plugin_dir ports region reporting sentinel server syslog_facility telemetry tls ui vault
log_include_location
""".split())


ETCD_KEYS: Set[str] = set("""
name data-dir wal-dir snapshot-count heartbeat-interval election-timeout quota-backend-bytes listen-peer-urls
listen-client-urls listen-client-http-urls max-snapshots max-wals cors initial-advertise-peer-urls
initial-cluster initial-cluster-token initial-cluster-state strict-reconfig-check enable-v2 enable-pprof
proxy proxy-failure-wait proxy-refresh-interval proxy-dial-timeout proxy-write-timeout proxy-read-timeout
client-transport-security peer-transport-security debug log-level logger log-outputs force-new-cluster
auto-compaction-mode auto-compaction-retention discovery discovery-fallback discovery-proxy discovery-srv
advertise-client-urls listen-metrics-urls metrics auth-token auth-token-ttl bcrypt-cost host-whitelist
cipher-suites tls-min-version tls-max-version max-request-bytes max-txn-ops grpc-keepalive-min-time
cert-file key-file client-cert-auth trusted-ca-file auto-tls client-crl-file client-cert-file client-key-file
peer-cert-file peer-key-file peer-client-cert-auth peer-trusted-ca-file peer-auto-tls peer-crl-file
peer-cert-allowed-cn peer-cert-allowed-hostname self-signed-cert-validity experimental-enable-v2v3
experimental-initial-corrupt-check experimental-compact-hash-check-enabled unsafe-no-fsync
enable-grpc-gateway socket-reuse-port socket-reuse-address experimental-peer-skip-client-san-verification
allowed-cn allowed-hostname
""".split())


_SECURITY_KEYS: Dict[str, Set[str]] = {
    "consul": {"enable_script_checks", "enable_local_script_checks", "disable_remote_exec", "encrypt",
               "encrypt_verify_incoming", "encrypt_verify_outgoing", "verify_incoming", "verify_outgoing",
               "verify_server_hostname", "client_addr", "enable_debug", "acl", "tls", "auto_encrypt"},
    "nomad": {"acl", "tls", "enable_debug", "bind_addr", "vault", "consul", "plugin"},
    "etcd": {"client-cert-auth", "peer-client-cert-auth", "auto-tls", "peer-auto-tls", "listen-client-urls",
             "listen-peer-urls", "trusted-ca-file", "peer-trusted-ca-file", "enable-pprof", "enable-v2",
             "quota-backend-bytes", "auth-token", "listen-metrics-urls", "tls-min-version", "cipher-suites"},
}


_WEAK_CIPHER_RE = re.compile(
    r"(NULL|EXPORT|_anon_|ANON|RC4|_DES_|DES40|3DES|DES_EDE|_MD5|IDEA|SEED|"
    r"^TLS_RSA_WITH_|^SSL_RSA_|_CBC_SHA$|PSK)", re.I)


_LEGACY_TLS_RE = re.compile(r"^(tls_?v?1(_|\.)?[01]?|tlsv?1(\.[01])?|tls10|tls11|ssl.*|1\.[01])$", re.I)


_SENSITIVE_HOST_PATHS: Tuple[str, ...] = (
    "/", "/etc", "/root", "/home", "/var/run/docker.sock", "/run/docker.sock", "/var/run", "/run",
    "/proc", "/sys", "/dev", "/boot", "/var/lib/docker", "/var/lib/kubelet", "/var/lib/nomad",
    "/var/lib/consul", "/var/lib/etcd", "/usr", "/bin", "/sbin", "/lib",
)


_DANGEROUS_CAPS: Set[str] = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "DAC_READ_SEARCH",
                             "SYS_RAWIO", "SYS_BOOT", "BPF", "PERFMON", "SYS_TIME", "MAC_ADMIN"}
