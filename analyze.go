package main

import (
	"fmt"
	"time"
)

// analysis bundles one validation run for display and export.
type analysis struct {
	target string
	rrs    []RR
	cr     *chainReport
	fs     []Finding
	warns  []string
}

func analyze(target string, rrs []RR, anchors []TrustAnchor, now time.Time, warns []string) *analysis {
	cr := validateChain(rrs, anchors, now)
	cr.Warnings = warns
	return &analysis{target: target, rrs: rrs, cr: cr, fs: chainFindings(cr), warns: warns}
}

func (a *analysis) report() Report {
	r := buildReport(a.target, append([]Finding{}, a.fs...))
	r.Chain = chainRows(a.cr)
	r.Records = a.cr.Records
	r.Warnings = a.warns
	return r
}

var lastAnalysis *analysis

func validateChainResult(rrs []RR, anchors []TrustAnchor, now time.Time, key string) string {
	for _, s := range validateChain(rrs, anchors, now).Sigs {
		if s.Owner+"/"+rrTypeName(s.Covered) == key {
			return s.Result
		}
	}
	return ""
}

func validateChainStatus(rrs []RR, anchors []TrustAnchor, now time.Time, zone string) string {
	for _, z := range validateChain(rrs, anchors, now).Zones {
		if z.Zone == zone {
			return z.Status
		}
	}
	return ""
}

// ---- interactive TUI -------------------------------------------------------------

func showAnalysis(a *analysis) {
	lastAnalysis = a
	sectionHeader("Chain of trust — " + a.target)
	printChain(chainRows(a.cr))
	for i, w := range a.warns {
		if i >= 6 {
			info(fmt.Sprintf("… %d more parser warnings", len(a.warns)-6))
			break
		}
		warnMsg(w)
	}
	fmt.Println()
	sectionHeader("Findings")
	r := a.report()
	printFindingsTable(r.Findings)
	printSummary(r.Summary)
}
