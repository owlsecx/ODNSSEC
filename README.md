<h1 align="center">🦉 ODNSSEC</h1>

<p align="center"><b>DNSSEC Chain Validator</b><br/>
DNSKEY · DS · RRSIG · NSEC(3) · Key Tags · Trust Walk · Grade</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ODNSSEC/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Validate only zones and resolvers you own or have
> explicit permission to query. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **ODNSSEC is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

ODNSSEC is an offline DNSSEC chain-of-trust validator written in Go. It parses
`DNSKEY` / `DS` / `RRSIG` / `NSEC(3)` records from zone files or `dig +dnssec`
output, computes RFC 4034 key tags and DS digests, **cryptographically verifies**
RRSIGs (RSA, ECDSA P-256/P-384, Ed25519), and walks trust from the IANA root
anchors down to every zone in the input — classifying each as secure, insecure,
bogus or island and grading the result. It can optionally fetch a chain from a
resolver and save it for offline re-checking. Reports export as `txt`, Markdown,
JSON, CSV or SARIF. Everything runs from an interactive menu, or straight from the
command line for scripts and CI.

---

## 💭 Why I built this

DNSSEC either works or it does not, and when it does not the failure is usually
silent — a resolver returns SERVFAIL and nobody knows whether a key rolled, a DS
is stale, or a signature expired. I wanted a tool that takes a zone file or a `dig`
dump, verifies every signature *with real crypto*, and tells me in plain words
exactly where the chain of trust breaks — offline, so I can re-check a captured
chain long after the fact. That is ODNSSEC.

— Khaled.s.Haddad

---

## ✨ Features

- **Full record parsing** — `DNSKEY`, `DS`, `RRSIG`, `NSEC` / `NSEC3`, from zone
  files, `dig +dnssec` output or RFC 3597 generic form, across any number of zones
- **Real cryptographic verification** — RSA, ECDSA P-256 / P-384 and Ed25519 RRSIG
  checks, RFC 4034 key tags and DS digests (SHA-1/256/384)
- **Trust walk** — from the built-in IANA KSK-2017 / KSK-2024 anchors (or your own)
  down through DS → DNSKEY → every signed RRset, classifying each zone secure /
  insecure / bogus / island
- **Forensic time travel** — evaluate signature validity at an arbitrary `--now`
- **Optional fetch** — pull a chain from a resolver with CD + DO set and save it as
  a zone file for offline re-validation
- **Posture grading** from A+ to F with MITRE ATT&CK tagging (T1557 AiTM,
  T1584.002 DNS Server, T1600, T1590.002)
- **Reports** as `txt`, `md`, `json`, `csv`, `sarif` or `html`
- **Interactive menu** with an in-app help page, a demo and a self-test
- Standard library only — no third-party modules, a single static binary
- **HTML report** with the chain of trust
- **Comparison** of two reports: new and resolved findings

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `ODNSSEC` from the
[v2.0.0 release](https://github.com/owlsecx/ODNSSEC/releases/tag/v2.0.0):

```bash
chmod +x ODNSSEC
./ODNSSEC
```

**From source:**

```bash
git clone https://github.com/owlsecx/ODNSSEC.git
cd ODNSSEC
go build -o ODNSSEC .
./ODNSSEC
# or install it into your Go bin directory:
go install github.com/owlsecx/ODNSSEC@latest
```

---

## 🚀 Usage

Launch `ODNSSEC` with no arguments for the interactive menu, or drive it from the
command line:

```bash
# validate a zone file (or dig +dnssec output)
ODNSSEC --zone chain.zone

# feed dig output directly
dig +dnssec DNSKEY example.com > k.txt
ODNSSEC --zone k.txt --format json

# fetch a live chain, save it, then re-check it offline
ODNSSEC --fetch example.org --save chain.zone
ODNSSEC --zone chain.zone

# evaluate signatures as of a past moment (forensics)
ODNSSEC --zone chain.zone --now 2026-01-01T00:00:00Z

# see it work on a synthetic signed chain
ODNSSEC --demo

# what changed since the last check
ODNSSEC --fetch example.org --output monday.json
ODNSSEC --fetch example.org --baseline monday.json
```

Run `ODNSSEC --help` for every flag.

Exit codes: `0` done, `1` error, `2` wrong usage, `3` bogus chain.

---

---

## 🗂️ Project layout

```
main.go        command-line entry point, flag handling and CLI/demo runners
ui.go          terminal colours, banner, prompts, menu and tables
report.go      finding model, A+..F grading and txt/md/json/csv/sarif export
util.go        finding/summary tables and small formatting helpers
mitre.go       MITRE ATT&CK reference and tagging
rrtypes.go     DNSSEC algorithms, RR types and key/DS/RRSIG record structs
names.go       DNS name/label wire handling, key tags and type bitmaps
zone.go        zone-file and dig-output parsing, DS digests, canonical RDATA
verify.go      RRSIG cryptographic verification (RSA, ECDSA, Ed25519)
anchors.go     IANA root trust anchors and custom anchor parsing
chain.go       chain-of-trust validation and per-zone findings
resolver.go    DNS query building and resolver exchange for --fetch
demo.go        synthetic signed-chain generator for the demo
chainview.go   chain-of-trust table rendering
analyze.go     analysis pipeline and result classification
tui.go         interactive menu and screens
help.go        in-app help pages
selftest.go    built-in self-tests (known-answer root KSK + round-trips)
compare.go     HTML report and the comparison of two reports
html.go        the page frame of the HTML report
```

---

## 🔍 Transparency

ODNSSEC is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
By default it works entirely offline on the files you give it; it only touches the
network when you explicitly use `--fetch`, and even then only to query the resolver
you choose. Verify it yourself — read `verify.go` and `chain.go`.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ODNSSEC/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
