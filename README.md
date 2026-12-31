<h1 align="center">🦉 OConsulX</h1>

<p align="center"><b>Consul / etcd / Nomad Configuration Auditor</b><br/>
ACLs · gossip encryption · mTLS · script-check / raw_exec RCE · exposure · SARIF</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OConsulX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only configurations you own or are authorised to assess. OConsulX is offline and read-only. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OConsulX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OConsulX audits the configuration of **HashiCorp Consul, etcd and HashiCorp Nomad**
agents — the service-discovery and distributed-KV layer that, when misconfigured,
hands an attacker the keys to a whole cluster. It parses HCL, JSON, YAML-lite, `ETCD_*`
env files and command-line flags with its own stdlib parsers, runs the checks offline,
and maps every finding to **CWE and MITRE ATT&CK** with a score and SARIF output.

---

## 💭 Why I built this

Service-discovery and KV stores are the soft underbelly of a cluster: a Consul agent with
`default_policy = "allow"` and script checks enabled is remote code execution waiting to
happen, an etcd without client-cert-auth is a free copy of every secret, and Nomad with
`raw_exec` is a root shell with extra steps. These settings hide in HCL and env files that
nobody reviews as carefully as they review firewall rules. I wanted a reviewer that knew
the dangerous Consul/etcd/Nomad directives cold and could run against a config offline —
on a bastion, a mounted image, wherever — with no HashiCorp tooling and no dependencies.
The gossip-key strength check and the script-check / raw_exec RCE detections are the ones
that have actually changed my grade on an engagement, so they're front and centre.

---

## ✨ Features

- **Consul** — ACL default policy, script-check RCE, remote exec, gossip key strength,
  `verify_*` mTLS, UI / API exposure, CORS, plaintext tokens, Connect CA.
- **etcd** — client / peer TLS, `client-cert-auth`, `auto-tls`, pprof, metrics, v2 API,
  quota, data-dir / snapshot permissions, auth-token mode.
- **Nomad** — ACL, TLS (http / rpc), `raw_exec`, privileged drivers.
- **Own parsers** — stdlib HCL (attributes, labelled blocks, objects), JSON, YAML-lite,
  `ETCD_*` env and `--flag` parsers.
- **Shared checks** — TLS files, permissions, data dirs, hygiene.
- **Scoring** with CWE / MITRE ATT&CK references and remediation.
- **Reports** — HTML, TXT, Markdown, JSON, CSV, SARIF.
- **Discovery** — `--root` offline filesystem root and host `--scan`.
- **CI gates** — `--fail-on` / `--min-severity`.
- **`--list-rules`**, **`--explain RULE`**, **`--template`** hardened baselines.
- **Self-test** — `--demo`.
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any Consul / etcd / Nomad setting is refused instead of graded

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OConsulX` from the
[v2.0.0 release](https://github.com/owlsecx/OConsulX/releases/tag/v2.0.0):

```bash
chmod +x OConsulX
./OConsulX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OConsulX.git
cd OConsulX
python3 -m oconsulx --help        # run in place
pip install .                  # or install the `oconsulx` command
```

---

## 🚀 Usage

```bash
OConsulX                                    # interactive menu
OConsulX --consul /etc/consul.d             # Consul agent config (file or directory)
OConsulX --etcd /etc/etcd/etcd.conf.yml
OConsulX --nomad /etc/nomad.d
OConsulX --root /mnt/image --scan           # discover configs under an offline root
OConsulX --consul /etc/consul.d -f sarif -o consul.sarif --fail-on high
OConsulX --list-rules
OConsulX --explain <RULE-ID>
OConsulX --template consul                  # emit a hardened Consul baseline
OConsulX --demo                             # built-in self-test
OConsulX --version
OConsulX --root ./image -o report.html            # the file name decides the format
OConsulX --root ./image --accept accepted.json    # known exceptions, see below
OConsulX --root ./image --baseline old.json       # new and resolved findings
OConsulX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a Consul / etcd / Nomad configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OCX-046", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`oconsulx/`), standard library only:

```
LICENSE
README.md
pyproject.toml
.gitignore
OConsulX.desktop
oconsulx/
oconsulx/__init__.py
oconsulx/__main__.py
oconsulx/access.py
oconsulx/ansi_colour_system.py
oconsulx/audit_orchestration_scoring.py
oconsulx/cli_mode.py
oconsulx/configuration.py
oconsulx/demo_self_test.py
oconsulx/discovery_root_scan.py
oconsulx/entry_point.py
oconsulx/finding_model.py
oconsulx/hardened_templates.py
oconsulx/interactive_modules.py
oconsulx/json_yaml_lite_env_flag_parsers.py
oconsulx/knowledge_base.py
oconsulx/menu.py
oconsulx/path_helpers_root_aware.py
oconsulx/rendering.py
oconsulx/rule_catalogue.py
oconsulx/save_clipboard.py
oconsulx/ui_primitives.py
oconsulx/identity.py
oconsulx/accepted.py
oconsulx/compare.py
oconsulx/html_report.py
oconsulx/htmlkit.py
oconsulx/interrupt.py
oconsulx/presence.py
oconsulx/recognise.py
oconsulx/value_helpers.py
```

---

## 🔍 Transparency

OConsulX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OConsulX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
