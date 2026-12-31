package main

import (
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

var owlHelpAbout = []string{
	"ODNSSEC checks whether a domain's DNSSEC is correct. It walks the chain of trust from the IANA root keys down to the domain: DS records must match DNSKEYs, and every RRSIG signature is verified with real cryptography (RSA, ECDSA P-256/P-384, Ed25519). Expired or not-yet-valid signatures, broken links, weak algorithms and NSEC/NSEC3 problems are reported with a grade.",
	"It works offline on zone files or `dig +dnssec` output, or online by querying a resolver for the whole chain itself.",
}

var owlHelpFlow = []string{
	"Type the number of an option (1 or 01) and press Enter. Use [02] for a live domain or [01] for a file you already have. Options [03] and [08] then work on that last result. [H] opens this help, [0] or q quits.",
}

var owlHelpMenu = []owlHelpItem{
	{"01", "Validate a zone / dig file: enter the file path, the origin for relative names (blank = . root) and, optionally, an extra trust-anchor file for private or lab zones. The chain is checked offline."},
	{"02", "Fetch & validate a domain: enter a domain (e.g. cloudflare.com) and a resolver IP such as 1.1.1.1 (blank = system resolver). Every zone from the root down is queried and validated. Afterwards you can save the records to a file to re-check offline later with [01]."},
	{"03", "Signature details: every RRSIG of the last run, with key tag, algorithm, validity dates and verification result."},
	{"04", "Run synthetic demo: a signed lab hierarchy with deliberate faults, so you can see each kind of error."},
	{"05", "Algorithm catalogue: DNSSEC algorithm numbers and their RFC 8624 status (MUST, RECOMMENDED, NOT RECOMMENDED, MUST NOT)."},
	{"06", "Trust anchors: the built-in IANA root keys (KSK-2017 and KSK-2024)."},
	{"07", "Explain the checks: what a validator verifies at each step, in plain words."},
	{"08", "Compare two reports: what is new and what was resolved between two JSON reports."},
	{"10", "Export last report: choose txt, md, json, csv, sarif or html and an output file (blank = print to screen)."},
	{"09", "Self-test: known-answer and cryptographic checks."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "To make a file for [01]:  dig +dnssec +multi DNSKEY example.com > k.txt"},
	{"*", "For incident forensics, use --now TIME on the command line to check whether signatures were valid at a past moment."},
	{"*", "Some networks block or rewrite DNSSEC. If a fetch fails, try another resolver such as 1.1.1.1 or 9.9.9.9."},
}

func owlHelpCLI() { usage() }
