package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// rrsToText renders RRs as a zone-file style listing (used by --save and the demo).
func rrsToText(rrs []RR) string {
	sorted := append([]RR{}, rrs...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Owner != sorted[j].Owner {
			return labelCount(sorted[i].Owner) < labelCount(sorted[j].Owner) || labelCount(sorted[i].Owner) == labelCount(sorted[j].Owner) && sorted[i].Owner < sorted[j].Owner
		}
		return sorted[i].Type < sorted[j].Type
	})
	var sb strings.Builder
	for _, r := range sorted {
		sb.WriteString(rrText(r) + "\n")
	}
	return sb.String()
}

// ---- report glue ----------------------------------------------------------------

type chainRow struct {
	Zone      string `json:"zone"`
	Status    string `json:"status"`
	Via       string `json:"trust_via"`
	Keys      string `json:"keys"`
	TrustKeys string `json:"trusted_keys,omitempty"`
	DS        string `json:"ds,omitempty"`
	SigsOK    int    `json:"sigs_valid"`
	SigsBad   int    `json:"sigs_failed"`
	Denial    string `json:"denial,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

func chainRows(cr *chainReport) []chainRow {
	var rows []chainRow
	for _, z := range cr.Zones {
		if len(z.Keys) == 0 && z.Status == "unsigned" && len(z.Reasons) == 0 {
			continue // bare delegation (DS only, child not supplied)
		}
		var ks, ts, ds []string
		for _, k := range z.Keys {
			ks = append(ks, fmt.Sprintf("%s:%d/%d", k.role(), k.Tag, k.Algorithm))
		}
		for _, t := range z.TrustKeys {
			ts = append(ts, strconv.Itoa(int(t)))
		}
		for _, d := range z.DS {
			ds = append(ds, fmt.Sprintf("%d/%d/%d", d.Tag, d.Algorithm, d.DigestType))
		}
		den := ""
		switch {
		case z.NSEC3:
			den = fmt.Sprintf("NSEC3 it=%d salt=%d", z.NSEC3Iter, z.NSEC3Salt)
		case z.NSEC:
			den = "NSEC"
		}
		rows = append(rows, chainRow{Zone: z.Zone, Status: z.Status, Via: z.DSVia, Keys: strings.Join(ks, " "),
			TrustKeys: strings.Join(ts, ","), DS: strings.Join(ds, " "), SigsOK: z.SigsOK, SigsBad: z.SigsBad,
			Denial: den, Reason: strings.Join(z.Reasons, "; ")})
	}
	return rows
}

func statusColor(s string) string {
	switch s {
	case "secure":
		return GRN + B
	case "partial":
		return CY
	case "island", "insecure":
		return YLW
	case "bogus":
		return R + B
	}
	return GY
}

func printChain(rows []chainRow) {
	if len(rows) == 0 {
		info("no DNSKEY/DS data found")
		return
	}
	for _, r := range rows {
		fmt.Println("  " + col(pad("["+strings.ToUpper(r.Status)+"]", 10), statusColor(r.Status)) + " " + col(r.Zone, W+B) +
			col("   via "+r.Via, DIM))
		kv("   keys", nonEmptyStr(r.Keys, "-"))
		if r.DS != "" {
			kv("   DS at parent", r.DS)
		}
		if r.TrustKeys != "" {
			kv("   trust point", r.TrustKeys)
		}
		kv("   signatures", fmt.Sprintf("%d valid, %d failed", r.SigsOK, r.SigsBad))
		if r.Denial != "" {
			kv("   denial", r.Denial)
		}
		if r.Reason != "" {
			kv("   why", r.Reason)
		}
	}
}
