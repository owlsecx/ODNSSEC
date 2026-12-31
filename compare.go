package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"regexp"
	"strings"
)

// ---------------------------------------------------------------------------
// HTML report and the comparison of two JSON reports
// ---------------------------------------------------------------------------

var reportFormats = []string{"txt", "md", "json", "csv", "sarif", "html"}

// chooseFormat: --format, else the ending of the output file, else text.
func chooseFormat(format, output string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "" {
		if i := strings.LastIndex(output, "."); i >= 0 {
			f = strings.ToLower(output[i+1:])
		}
		if f == "htm" {
			f = "html"
		}
		for _, k := range reportFormats {
			if f == k {
				return f, nil
			}
		}
		return "txt", nil
	}
	if f == "markdown" {
		f = "md"
	}
	for _, k := range reportFormats {
		if f == k {
			return f, nil
		}
	}
	return "", fmt.Errorf("unknown --format %s (one of %s)", format, strings.Join(reportFormats, ", "))
}

func htmlFinding(f Finding) string {
	e := html.EscapeString
	var b strings.Builder
	head := e(f.Title)
	if f.Subject != "" {
		head += " — " + e(f.Subject)
	}
	b.WriteString(`<details class="find"><summary>` + htmlChip(strings.ToLower(f.Severity), f.Severity) + " " + e(f.ID) + " " + head + "</summary>")
	if f.Description != "" {
		b.WriteString("<p>" + e(f.Description) + "</p>")
	}
	if f.Evidence != "" {
		b.WriteString("<p><b>Evidence:</b> <code>" + e(f.Evidence) + "</code></p>")
	}
	if f.Remediation != "" {
		b.WriteString("<p><b>Fix:</b> " + e(f.Remediation) + "</p>")
	}
	refs := append([]string{}, f.ATTCK...)
	for _, x := range []string{f.CWE, f.Reference} {
		if x != "" {
			refs = append(refs, x)
		}
	}
	if len(refs) > 0 {
		b.WriteString("<p>" + e(strings.Join(refs, " / ")) + "</p>")
	}
	b.WriteString("</details>\n")
	return b.String()
}

func exportHTML(r Report) string {
	s := r.Summary
	body := htmlTiles([][3]string{
		{"Grade", s.Grade, fmt.Sprintf("risk score %.1f", s.RiskScore)},
		{"Critical", fmt.Sprint(s.Critical), "findings"}, {"High", fmt.Sprint(s.High), "findings"},
		{"Medium", fmt.Sprint(s.Medium), "findings"}, {"Low", fmt.Sprint(s.Low), "findings"},
		{"Info", fmt.Sprint(s.Info), "notes"}}) + reportExtra(r)
	if len(r.Findings) == 0 {
		body += "<h2>No findings</h2>"
	} else {
		body += "<h2>Findings</h2>" + htmlSearch("Filter by severity, name, text…")
		for _, f := range r.Findings {
			body += htmlFinding(f)
		}
	}
	return htmlPage(APPNAME, VERSION, AUTHOR+" · "+WEBSITE, TAGLINE,
		[][2]string{{"Target", r.Target}, {"Generated", r.Generated}}, body, "")
}

type diffSide struct {
	Target    string  `json:"target"`
	Generated string  `json:"generated"`
	Grade     string  `json:"grade"`
	RiskScore float64 `json:"risk_score"`
}

// Diff is what changed between two reports.
type Diff struct {
	Tool     string    `json:"tool"`
	Version  string    `json:"version"`
	Type     string    `json:"type"`
	Old      diffSide  `json:"old"`
	New      diffSide  `json:"new"`
	Added    []Finding `json:"added"`
	Resolved []Finding `json:"resolved"`
}

func readReport(path string) (Report, error) {
	var r Report
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	if json.Unmarshal(b, &r) != nil || r.Tool != APPNAME || r.Generated == "" || r.Summary.Grade == "" {
		return r, fmt.Errorf("%s: not a JSON report of %s", path, APPNAME)
	}
	return r, nil
}

// measured is the part of a title that differs from run to run.
var measured = regexp.MustCompile(` (every [0-9.]+s|— [0-9]+ attempts)$`)

// compareReports finds the new and the resolved findings. Notes (INFO) are
// left out, and measured values are no difference: a finding is the same if
// rule, subject and title are the same.
func compareReports(old, now Report) Diff {
	key := func(f Finding) string { return f.ID + "|" + f.Subject + "|" + measured.ReplaceAllString(f.Title, "") }
	missing := func(a, b []Finding) []Finding {
		seen := map[string]bool{}
		for _, f := range b {
			seen[key(f)] = true
		}
		out := []Finding{}
		for _, f := range a {
			if sevRank(f.Severity) > sevRank(SevInfo) && !seen[key(f)] {
				seen[key(f)] = true
				out = append(out, f)
			}
		}
		return out
	}
	side := func(r Report) diffSide { return diffSide{r.Target, r.Generated, r.Summary.Grade, r.Summary.RiskScore} }
	return Diff{APPNAME, VERSION, "comparison", side(old), side(now),
		missing(now.Findings, old.Findings), missing(old.Findings, now.Findings)}
}

func (d Diff) parts() []struct {
	name, title string
	list        []Finding
} {
	return []struct {
		name, title string
		list        []Finding
	}{{"added", "New since the old report", d.Added}, {"resolved", "Resolved", d.Resolved}}
}

func (d Diff) heads() []string {
	line := func(n string, s diffSide) string {
		return fmt.Sprintf("%s: %s  grade %s (risk %.1f)  %s", n, s.Generated, s.Grade, s.RiskScore, s.Target)
	}
	return []string{line("Old", d.Old), line("New", d.New)}
}

// renderDiff writes a comparison; there is no SARIF form of one.
func renderDiff(format string, d Diff) (string, error) {
	var b strings.Builder
	place := func(f Finding) string {
		if f.Subject != "" {
			return f.Subject + " — " + f.Description
		}
		return f.Description
	}
	switch format {
	case "txt":
		b.WriteString(APPNAME + " " + VERSION + " — comparison\n" + strings.Join(d.heads(), "\n") + "\n")
		if len(d.Added)+len(d.Resolved) == 0 {
			b.WriteString("\nNo differences.\n")
		}
		for _, p := range d.parts() {
			if len(p.list) > 0 {
				b.WriteString(fmt.Sprintf("\n%s (%d)\n", p.title, len(p.list)))
			}
			for _, f := range p.list {
				b.WriteString(fmt.Sprintf("  %-8s %s\n           %s\n", f.Severity, f.Title, place(f)))
			}
		}
	case "md":
		b.WriteString("# " + APPNAME + " comparison\n\n- " + strings.Join(d.heads(), "\n- ") + "\n")
		for _, p := range d.parts() {
			b.WriteString(fmt.Sprintf("\n## %s (%d)\n\n", p.title, len(p.list)))
			for _, f := range p.list {
				b.WriteString("- **" + f.Severity + "** " + mdEsc(f.Title) + " — " + mdEsc(place(f)) + "\n")
			}
		}
	case "json":
		x, err := json.MarshalIndent(d, "", "  ")
		return string(x) + "\n", err
	case "csv":
		w := csv.NewWriter(&b)
		w.Write([]string{"change", "id", "severity", "subject", "title", "description", "evidence"})
		for _, p := range d.parts() {
			for _, f := range p.list {
				w.Write([]string{p.name, f.ID, f.Severity, f.Subject, f.Title, f.Description, f.Evidence})
			}
		}
		w.Flush()
	case "html":
		body := htmlTiles([][3]string{{"Old grade", d.Old.Grade, fmt.Sprintf("risk score %.1f", d.Old.RiskScore)},
			{"New grade", d.New.Grade, fmt.Sprintf("risk score %.1f", d.New.RiskScore)},
			{"New findings", fmt.Sprint(len(d.Added)), ""}, {"Resolved", fmt.Sprint(len(d.Resolved)), ""}})
		for _, p := range d.parts() {
			if len(p.list) > 0 {
				body += "<h2>" + p.title + "</h2>"
			}
			for _, f := range p.list {
				body += htmlFinding(f)
			}
		}
		if len(d.Added)+len(d.Resolved) == 0 {
			body += "<h2>No differences</h2>"
		}
		return htmlPage(APPNAME, VERSION, AUTHOR+" · "+WEBSITE, "comparison",
			[][2]string{{"Old", d.Old.Generated + " " + d.Old.Target}, {"New", d.New.Generated + " " + d.New.Target}}, body, ""), nil
	default:
		return "", fmt.Errorf("a comparison cannot be written as %s", format)
	}
	return b.String(), nil
}

// compareFiles handles --compare OLD.json,NEW.json and returns the exit code.
func compareFiles(spec, format, output string) int {
	p := strings.SplitN(spec, ",", 2)
	if len(p) != 2 {
		fmt.Fprintln(os.Stderr, "--compare needs two JSON reports: OLD.json,NEW.json")
		return 2
	}
	now, err := readReport(strings.TrimSpace(p[1]))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return compareWith(strings.TrimSpace(p[0]), now, format, output)
}

// compareWith shows what changed since the report in `path`; 3 means that
// there is a new finding of the level that also fails a normal run.
func compareWith(path string, now Report, format, output string) int {
	old, err := readReport(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	d := compareReports(old, now)
	text, err := renderDiff(format, d)
	if err == nil {
		err = writeOutput(output, text)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	for _, f := range d.Added {
		if sevRank(f.Severity) >= sevRank(SevCritical) {
			return 3
		}
	}
	return 0
}

// uiCompare is the menu entry.
func uiCompare() {
	clear()
	banner()
	info("two JSON reports of " + APPNAME + "; measured values are no difference")
	a, b := prompt("older report (.json)"), prompt("newer report (.json)")
	old, err := readReport(a)
	if err == nil {
		var now Report
		if now, err = readReport(b); err == nil {
			d := compareReports(old, now)
			text, _ := renderDiff("txt", d)
			fmt.Println()
			fmt.Print(text)
			if out := prompt("save as page? (.html path, blank = no)"); out != "" {
				page, _ := renderDiff("html", d)
				if err := os.WriteFile(out, []byte(page), 0644); err != nil {
					errMsg(err.Error())
				} else {
					okMsg("wrote " + out)
				}
			}
			pause()
			return
		}
	}
	errMsg(err.Error())
	pause()
}

// reportExtra is the part of the page that only this tool has.
func reportExtra(r Report) string {
	e := html.EscapeString
	var rows [][]string
	for _, c := range r.Chain {
		sev := map[string]string{"bogus": "critical", "secure": "low"}[strings.ToLower(strings.Fields(c.Status + " ?")[0])]
		if sev == "" {
			sev = "info"
		}
		rows = append(rows, []string{e(c.Zone), htmlChip(c.Status, sev), e(c.Via), e(c.Keys), e(c.DS), fmt.Sprintf("%d / %d", c.SigsOK, c.SigsBad), e(c.Reason)})
	}
	out := ""
	if len(rows) > 0 {
		out = "<h2>Chain of trust</h2>" + htmlTable([]string{"Zone", "Status", "Trust from", "Keys", "DS", "Valid / failed", "Reason"}, rows, false)
	}
	for _, w := range r.Warnings {
		out += "<p>" + e(w) + "</p>"
	}
	return out
}
