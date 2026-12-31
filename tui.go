package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

var tuiActions = []struct {
	name, desc string
	run        func()
}{
	{"Validate a zone / dig file", "Offline chain check from a file", func() {
		p := prompt("zone or dig output file")
		b, err := os.ReadFile(p)
		if err != nil {
			errMsg(err.Error())
			pause()
			return
		}
		rrs, warns := parseZoneText(string(b), nonEmptyStr(prompt("origin for relative names (blank = .)"), "."))
		anchors, aw, err := loadAnchorFile(prompt("extra anchor file (blank = IANA root only)"), false)
		if err != nil {
			errMsg(err.Error())
			pause()
			return
		}
		showAnalysis(analyze(p, rrs, anchors, time.Now(), append(aw, warns...)))
		pause()
	}},
	{"Fetch & validate a domain", "Query root → domain from a resolver", func() {
		n := prompt("domain name")
		if n == "" {
			return
		}
		srv := resolverAddr(prompt("resolver (blank = system)"))
		rrs, warns := fetchChain(n, tA, srv, func(s string) { info("query " + s) })
		showAnalysis(analyze(canonName(n, "."), rrs, builtinAnchors, time.Now(), warns))
		if p := prompt("save records to file (blank = skip)"); p != "" {
			if err := os.WriteFile(p, []byte(rrsToText(rrs)), 0644); err != nil {
				errMsg(err.Error())
			} else {
				okMsg("saved " + p)
			}
		}
		pause()
	}},
	{"Signature details", "Every RRSIG of the last run", func() {
		if lastAnalysis == nil {
			warnMsg("run a validation first")
			pause()
			return
		}
		sectionHeader("RRSIGs")
		var rows [][]string
		for _, s := range lastAnalysis.cr.Sigs {
			rows = append(rows, []string{truncStr(s.Owner, 28), rrTypeName(s.Covered), strconv.Itoa(int(s.Tag)), strconv.Itoa(int(s.Alg)), s.Expires.Format("2006-01-02"), s.Result})
		}
		table([]string{"OWNER", "TYPE", "KEY", "ALG", "EXPIRES", "RESULT"}, rows)
		pause()
	}},
	{"Run synthetic demo", "Signed lab hierarchy with faults", func() { runDemo(); pause() }},
	{"Algorithm catalogue", "DNSSEC algorithms + RFC 8624 status", func() {
		sectionHeader("DNSSEC algorithms (RFC 8624)")
		var rows [][]string
		for _, id := range []int{1, 3, 5, 6, 7, 8, 10, 12, 13, 14, 15, 16} {
			sev, why := dnssecAlgStatus(uint8(id))
			if sev == "" {
				why = "recommended / acceptable"
			}
			v := "yes"
			if id < 5 || id == 6 || id == 12 || id == 16 {
				v = "no"
			}
			rows = append(rows, []string{strconv.Itoa(id), dnssecAlgName(id), v, why})
		}
		table([]string{"ID", "NAME", "VERIFIED HERE", "STATUS"}, rows)
		pause()
	}},
	{"Trust anchors", "Built-in IANA root KSKs", func() {
		sectionHeader("Built-in trust anchors")
		for _, a := range builtinAnchors {
			kv(a.Source, fmt.Sprintf("%s DS %d %d %d %X", a.Zone, a.Tag, a.Alg, a.DigestType, a.Digest))
		}
		pause()
	}},
	{"Explain the checks", "What a validator verifies", func() {
		sectionHeader("Chain-of-trust checks")
		for i, s := range []string{
			"Trust anchor (IANA root KSK) → hashes to a DNSKEY of the root zone",
			"That KSK signs the DNSKEY RRset → all root keys become trusted",
			"Root ZSK signs the child's DS RRset → DS digest = SHA-256(owner|DNSKEY)",
			"Child KSK matching the DS signs the child's DNSKEY RRset → repeat downwards",
			"Every RRSIG: key tag + algorithm match, crypto verifies, now ∈ [inception, expiry]",
			"Posture: algorithms (RFC 8624), RSA size, SHA-1 DS, NSEC walking, NSEC3 params (RFC 9276)",
			"Statuses: secure · partial (parent not supplied) · island (no DS) · bogus (SERVFAIL)",
		} {
			fmt.Printf("   %s %s\n", col(fmt.Sprintf("%d.", i+1), CY+B), col(s, W))
		}
		pause()
	}},
	{"Compare two reports", "New and resolved findings of two JSON reports", uiCompare},
	{"Export last report", "txt / md / json / csv / sarif / html", func() {
		if lastAnalysis == nil {
			warnMsg("run a validation first")
			pause()
			return
		}
		f, err := chooseFormat(prompt("format txt/md/json/csv/sarif/html"), "")
		if err == nil {
			out := prompt("output file (blank = screen)")
			if err = writeOutput(out, renderReport(f, lastAnalysis.report())); err == nil && out != "" {
				okMsg("wrote " + out)
			}
		}
		if err != nil {
			errMsg(err.Error())
		}
		pause()
	}},
	{"Self-test", "Known-answer + crypto checks", func() { runSelfTest(); pause() }},
}

func interactive() {
	for {
		items := make([]menuItem, len(tuiActions))
		for i, a := range tuiActions {
			items[i] = menuItem{key: fmt.Sprintf("%02d", i+1), name: a.name, desc: a.desc, clr: CY + B}
		}
		choice := strings.TrimSpace(menu(TAGLINE, items))
		if choice == "0" || choice == "00" || strings.EqualFold(choice, "q") || strings.EqualFold(choice, "exit") {
			clear()
			banner()
			okMsg("Session closed.")
			return
		}
		if strings.EqualFold(choice, "h") || strings.EqualFold(choice, "help") || choice == "?" {
			tuiHelp()
			continue
		}
		n, err := strconv.Atoi(choice)
		if err != nil || n < 1 || n > len(tuiActions) {
			if choice != "" {
				warnMsg("unknown selection")
				pause()
			}
			continue
		}
		clear()
		banner()
		tuiActions[n-1].run()
	}
}
