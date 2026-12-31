// ============================================================================
// ODNSSEC — DNSSEC Chain Validator
// Author  : khaled.s.haddad
// Website : owlsec.org
// Language: Go (stdlib only, CGO disabled, static build)
// Category: ONet
// ============================================================================
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

const APPNAME = "ODNSSEC"

const SUITE = "Owl DNSSEC Suite"

const TAGLINE = "DNSSEC Chain Validator"

const SUBLINE = "Parse · Key Tags · DS Digests · RRSIG Crypto · Chain of Trust · Grade"

const VERSION = "2.0.0"

const AUTHOR = "khaled.s.haddad"

const WEBSITE = "owlsec.org"

// ---- CLI ------------------------------------------------------------------------

var (
	fZone     = flag.String("zone", "", "zone file / dig output to validate")
	fAnchor   = flag.String("anchor", "", "trust anchor file (DS / DNSKEY lines)")
	fNoRoot   = flag.Bool("no-root-anchor", false, "do not use the built-in IANA root anchors")
	fName     = flag.String("origin", "", "origin for relative names in --zone")
	fFetch    = flag.String("fetch", "", "fetch the chain for NAME from a resolver, then validate")
	fType     = flag.String("type", "A", "record type to fetch with --fetch")
	fResolver = flag.String("resolver", "", "resolver for --fetch (default: /etc/resolv.conf)")
	fSave     = flag.String("save", "", "save fetched records as a zone file")
	fNow      = flag.String("now", "", "validate as of this time (RFC3339 / YYYYMMDDHHMMSS)")
	fFormat   = flag.String("format", "", "report format")
	fOutput   = flag.String("output", "", "write to FILE")
	fBaseline = flag.String("baseline", "", "compare with an earlier JSON report")
	fCompare  = flag.String("compare", "", "OLD.json,NEW.json: compare two reports")
	fNoColor  = flag.Bool("no-color", false, "disable colour")
	fDemo     = flag.Bool("demo", false, "run demonstration")
	fSelfTest = flag.Bool("selftest", false, "run self-tests")
	fVersion  = flag.Bool("version", false, "print version")
)

func usage() {
	banner()
	section := func(t string) { fmt.Println("  " + col(t, CY+B)) }
	section("USAGE")
	fmt.Println("    ODNSSEC [flags]            (no flags → interactive TUI)")
	fmt.Println()
	section("DESCRIPTION")
	fmt.Println("    DNSSEC chain-of-trust validator. Parses DNSKEY / DS / RRSIG / NSEC(3) from")
	fmt.Println("    zone files or dig output, computes RFC 4034 key tags and DS digests,")
	fmt.Println("    cryptographically verifies RRSIGs (RSA, ECDSA P-256/384, Ed25519) and walks")
	fmt.Println("    trust from the IANA root anchors down to every zone in the input.")
	fmt.Println()
	section("INPUT")
	fmt.Println("    --zone FILE         zone file or `dig +dnssec` output (any number of zones)")
	fmt.Println("    --origin ZONE       origin for relative names (default .)")
	fmt.Println("    --fetch NAME        query the chain root→NAME from a resolver (CD+DO set)")
	fmt.Println("    --type T            record type to fetch for NAME (default A)")
	fmt.Println("    --resolver IP[:P]   resolver for --fetch (default /etc/resolv.conf)")
	fmt.Println("    --save FILE         write fetched records as a zone file (re-check offline)")
	fmt.Println()
	section("TRUST")
	fmt.Println("    --anchor FILE       extra trust anchors (DS or DNSKEY lines)")
	fmt.Println("    --no-root-anchor    ignore the built-in IANA KSK-2017 / KSK-2024 anchors")
	fmt.Println("    --now TIME          evaluate signature validity at TIME (forensics)")
	fmt.Println()
	section("REPORTING")
	fmt.Println("    --format txt|md|json|csv|sarif|html   --output FILE   --no-color")
	fmt.Println("    --baseline FILE   what changed since an earlier JSON report")
	fmt.Println("    --compare A,B     compare two JSON reports")
	fmt.Println()
	section("GENERAL")
	fmt.Println("    --demo   --selftest   --version   -h")
	fmt.Println()
	section("EXAMPLES")
	fmt.Println("    ODNSSEC --fetch cloudflare.com")
	fmt.Println("    ODNSSEC --fetch example.org --save chain.zone && ODNSSEC --zone chain.zone")
	fmt.Println("    dig +dnssec DNSKEY example.com > k.txt && ODNSSEC --zone k.txt --format json")
	fmt.Println()
	fmt.Println("  " + col("EXIT CODES", CY+B) + "  0 done · 1 error · 2 wrong usage · 3 bogus chain")
	fmt.Println("  " + col("ATT&CK", CY+B) + "  T1557 Adversary-in-the-Middle · T1584.002 DNS Server · T1600 · T1590.002")
	line(66)
}

func parseNow(s string) (time.Time, error) {
	if s == "" {
		return time.Now(), nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("20060102150405", s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t, nil
	}
	return time.Time{}, fmt.Errorf("cannot parse --now %q", s)
}

func loadAnchorFile(path string, noRoot bool) ([]TrustAnchor, []string, error) {
	var anchors []TrustAnchor
	if !noRoot {
		anchors = append(anchors, builtinAnchors...)
	}
	if path == "" {
		return anchors, nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	extra, warns := parseAnchors(string(b))
	if len(extra) == 0 {
		return nil, warns, fmt.Errorf("no usable anchors in %s", path)
	}
	return append(anchors, extra...), warns, nil
}

func main() {
	flag.Usage = usage
	for _, a := range os.Args[1:] {
		if a == "-h" || a == "--help" || a == "help" {
			usage()
			return
		}
	}
	flag.Parse()
	if *fNoColor {
		noColor = true
	}
	if f, err := chooseFormat(*fFormat, *fOutput); err != nil {
		errMsg(err.Error())
		os.Exit(2)
	} else {
		*fFormat = f
	}
	if *fCompare != "" {
		os.Exit(compareFiles(*fCompare, *fFormat, *fOutput))
	}
	switch {
	case *fVersion:
		fmt.Printf("%s v%s — %s\n", APPNAME, VERSION, SUITE)
		fmt.Printf("Author : %s\nWebsite: %s\n", AUTHOR, WEBSITE)
		fmt.Println("Build  : Go stdlib, static (CGO disabled)")
		return
	case *fSelfTest:
		if !runSelfTest() {
			os.Exit(1)
		}
		return
	case *fDemo:
		runDemo()
		return
	case *fZone != "" || *fFetch != "":
		runCLI()
		return
	}
	if len(os.Args) > 1 {
		usage()
		return
	}
	interactive()
}

func runCLI() {
	now, err := parseNow(*fNow)
	if err != nil {
		errMsg(err.Error())
		os.Exit(2)
	}
	anchors, aw, err := loadAnchorFile(*fAnchor, *fNoRoot)
	if err != nil {
		errMsg(err.Error())
		os.Exit(2)
	}
	var rrs []RR
	var warns []string
	target := *fZone
	if *fFetch != "" {
		qt, ok := rrTypeNum(*fType)
		if !ok {
			errMsg("unknown --type " + *fType)
			os.Exit(2)
		}
		srv := resolverAddr(*fResolver)
		quiet := *fOutput == "" && strings.ToLower(*fFormat) != "txt"
		rrs, warns = fetchChain(*fFetch, qt, srv, func(s string) {
			if !quiet {
				fmt.Fprintln(os.Stderr, col("  [*] ", CY)+col("query "+s+" @"+srv, DIM+W))
			}
		})
		target = canonName(*fFetch, ".")
		if *fSave != "" {
			if err := os.WriteFile(*fSave, []byte("; ODNSSEC fetch of "+target+" via "+srv+" at "+time.Now().UTC().Format(time.RFC3339)+"\n"+rrsToText(rrs)), 0644); err != nil {
				errMsg(err.Error())
				os.Exit(1)
			}
		}
	} else {
		b, err := os.ReadFile(*fZone)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		rrs, warns = parseZoneText(string(b), nonEmptyStr(*fName, "."))
	}
	if len(rrs) == 0 {
		errMsg("no DNS records parsed")
		for _, w := range warns {
			warnMsg(w)
		}
		os.Exit(1)
	}
	a := analyze(target, rrs, anchors, now, append(aw, warns...))
	if *fBaseline != "" {
		os.Exit(compareWith(*fBaseline, a.report(), *fFormat, *fOutput))
	}
	if err := writeOutput(*fOutput, renderReport(*fFormat, a.report())); err != nil {
		errMsg(err.Error())
		os.Exit(1)
	}
	if a.report().Summary.Critical > 0 {
		os.Exit(3) // bogus chain: lets scripts and CI gate on the result
	}
}

// ---- demo -----------------------------------------------------------------------

func runDemo() {
	// Machine-readable output to stdout must not be mixed with the TUI view.
	if *fOutput == "" && strings.ToLower(*fFormat) != "txt" {
		now := time.Now()
		rrs, anchors := demoChain(now)
		a := analyze("lab. (synthetic)", rrs, anchors, now, nil)
		if err := writeOutput("", renderReport(*fFormat, a.report())); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		return
	}
	banner()
	okMsg("ODNSSEC demonstration — a synthetic hierarchy signed at run time")
	info("lab. is anchored; secure.lab. is fine; broken.lab. has a stale DS; stale.lab. has an expired and a tampered RRSIG; island.test. is unanchored")
	now := time.Now()
	rrs, anchors := demoChain(now)
	a := analyze("lab. (synthetic)", rrs, anchors, now, nil)
	lastAnalysis = a
	fmt.Println()
	sectionHeader("Chain of trust")
	printChain(chainRows(a.cr))
	fmt.Println()
	sectionHeader("Findings")
	r := a.report()
	printFindingsTable(r.Findings)
	printSummary(r.Summary)
	fmt.Println()
	okMsg("demo complete — export it from the menu, or re-run with --demo --format json")
	if *fOutput != "" || strings.ToLower(*fFormat) != "txt" {
		if err := writeOutput(*fOutput, renderReport(*fFormat, r)); err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
	}
}
