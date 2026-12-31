# OConsulX — Service-Discovery / Distributed KV Config Auditor
# Offline audit of HashiCorp Consul, etcd and HashiCorp Nomad agent
# configs: ACL default policy, gossip key strength, mTLS (verify_*),
# script-check / raw_exec / remote-exec RCE paths, UI/API exposure,
# CORS, plaintext tokens, Connect CA, etcd client/peer TLS and auth,
# Nomad drivers. CWE / MITRE ATT&CK, scoring and SARIF. Stdlib only.

from .identity import __author__, __license__, __version__, __website__
