package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// ---- chain validation ----------------------------------------------------------

type rrsetKey struct {
	Owner string
	Type  uint16
}

type sigCheck struct {
	Owner, Signer string
	Covered       uint16
	Tag           uint16
	Alg           uint8
	Result        string // valid | bogus | expired | not-yet-valid | no-key | unsupported | weak-key | no-rrset
	Expires       time.Time
	Inception     time.Time
}

type zoneResult struct {
	Zone        string
	Status      string // secure | island | partial | insecure | bogus | unsigned
	Keys        []dnsKey
	DS          []dsRec
	DSVia       string // anchor | parent-verified | parent-missing | parent-bogus | none
	TrustKeys   []uint16
	Reasons     []string
	SigsOK      int
	SigsBad     int
	NSEC        bool
	NSEC3       bool
	NSEC3Iter   int
	NSEC3Salt   int
	NSEC3OptOut bool
}

type chainReport struct {
	Zones    []*zoneResult
	Sigs     []sigCheck
	Unsigned []rrsetKey // RRsets inside a signed zone that carry no RRSIG
	Insecure []rrsetKey // RRsets that sit under an unsigned delegation
	Warnings []string
	Records  int
	Now      time.Time
}

func serialTime(v uint32, now time.Time) time.Time {
	// RFC 4034 §3.1.5: serial-number arithmetic in a 2^32 window around now.
	n := uint32(now.Unix())
	d := int64(int32(v - n))
	return now.Add(time.Duration(d) * time.Second).Truncate(time.Second)
}

// closestZone returns the deepest zone apex (from zones) that encloses name.
func closestZone(name string, zones map[string]*zoneResult) string {
	for n := name; n != ""; n = parentName(n) {
		if _, ok := zones[n]; ok {
			return n
		}
		if n == "." {
			break
		}
	}
	return ""
}

// validateChain authenticates every zone in rrs top-down from the anchors and
// checks every RRSIG present.
func validateChain(rrs []RR, anchors []TrustAnchor, now time.Time) *chainReport {
	cr := &chainReport{Records: len(rrs), Now: now}
	sets := map[rrsetKey][]RR{}
	sigsBy := map[rrsetKey][]rrsig{}
	for _, r := range rrs {
		if r.Type == tRRSIG {
			if s, ok := parseRRSIG(r.Owner, r.Rdata); ok {
				k := rrsetKey{r.Owner, s.Covered}
				sigsBy[k] = append(sigsBy[k], s)
			}
			continue
		}
		k := rrsetKey{r.Owner, r.Type}
		sets[k] = append(sets[k], r)
	}
	zones := map[string]*zoneResult{}
	addZone := func(z string) *zoneResult {
		if zones[z] == nil {
			zones[z] = &zoneResult{Zone: z}
		}
		return zones[z]
	}
	for k, set := range sets {
		switch k.Type {
		case tDNSKEY:
			z := addZone(k.Owner)
			for _, r := range set {
				if key, ok := parseDNSKEY(r.Owner, r.Rdata); ok {
					z.Keys = append(z.Keys, key)
				}
			}
		case tDS:
			z := addZone(k.Owner)
			for _, r := range set {
				if d, ok := parseDS(r.Owner, r.Rdata); ok {
					z.DS = append(z.DS, d)
				}
			}
		}
	}
	for _, a := range anchors {
		if zones[a.Zone] == nil {
			continue // anchor for a zone that is not in the data
		}
		addZone(a.Zone)
	}
	names := make([]string, 0, len(zones))
	for n := range zones {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		if labelCount(names[i]) != labelCount(names[j]) {
			return labelCount(names[i]) < labelCount(names[j])
		}
		return names[i] < names[j]
	})
	authKeys := map[string][]dnsKey{}

	// check verifies one RRSIG against candidate keys; records the outcome.
	check := func(s rrsig, set []RR, keys []dnsKey) string {
		exp, inc := serialTime(s.Expiration, now), serialTime(s.Inception, now)
		sc := sigCheck{Owner: s.Owner, Signer: s.Signer, Covered: s.Covered, Tag: s.Tag, Alg: s.Algorithm, Expires: exp, Inception: inc}
		defer func() { cr.Sigs = append(cr.Sigs, sc) }()
		if len(set) == 0 {
			sc.Result = "no-rrset"
			return sc.Result
		}
		data, err := signedData(s, set)
		if err != nil {
			sc.Result = "bogus"
			return sc.Result
		}
		found := false
		res := "no-key"
		for _, k := range keys {
			if k.Tag != s.Tag || k.Algorithm != s.Algorithm || !k.zoneKey() || k.revoked() || k.Owner != s.Signer {
				continue
			}
			found = true
			switch verifySig(k, s, data) {
			case vOK:
				res = "valid"
			case vUnsupported:
				if res != "valid" {
					res = "unsupported"
				}
			case vWeak:
				if res != "valid" {
					res = "weak-key"
				}
			default:
				if res == "no-key" {
					res = "bogus"
				}
			}
			if res == "valid" {
				break
			}
		}
		if !found {
			res = "no-key"
		}
		if res == "valid" {
			switch {
			case now.After(exp):
				res = "expired"
			case now.Before(inc):
				res = "not-yet-valid"
			}
		}
		sc.Result = res
		return res
	}

	for _, zn := range names {
		z := zones[zn]
		if len(z.Keys) == 0 {
			z.Status = "unsigned"
			// A DS with no child data is just a delegation — unless records in
			// the input claim to be signed by this zone, whose keys are missing.
			for _, sl := range sigsBy {
				for _, s := range sl {
					if s.Signer == zn && len(z.Reasons) == 0 {
						z.Reasons = append(z.Reasons, "records are signed by this zone but its DNSKEY RRset was not supplied")
					}
				}
			}
			continue
		}
		// 1. trust points from anchors
		trust := map[uint16]bool{}
		hasAnchor := false
		for _, a := range anchors {
			if a.Zone != zn {
				continue
			}
			hasAnchor = true
			for _, k := range z.Keys {
				if a.matches(k) {
					trust[k.Tag] = true
					z.DSVia = "anchor"
				}
			}
		}
		// 2. trust points from DS at the parent
		dsAuth := "none"
		if !hasAnchor && len(z.DS) > 0 {
			dsAuth = "parent-missing"
			for _, s := range sigsBy[rrsetKey{zn, tDS}] {
				if pk, ok := authKeys[s.Signer]; ok && isSubdomain(zn, s.Signer) && zn != s.Signer {
					switch check(s, sets[rrsetKey{zn, tDS}], pk) {
					case "valid":
						dsAuth = "parent-verified"
					default:
						if dsAuth != "parent-verified" {
							dsAuth = "parent-bogus"
						}
					}
				}
			}
			for _, d := range z.DS {
				for _, k := range z.Keys {
					if d.Tag != k.Tag || d.Algorithm != k.Algorithm {
						continue
					}
					if dg, ok := dsDigest(k, d.DigestType); ok && bytes.Equal(dg, d.Digest) {
						trust[k.Tag] = true
					} else if ok {
						z.Reasons = append(z.Reasons, fmt.Sprintf("DS %d digest does not match DNSKEY %d", d.Tag, k.Tag))
					}
				}
			}
			z.DSVia = dsAuth
		}
		if z.DSVia == "" {
			z.DSVia = "none"
		}
		// 3. the DNSKEY RRset must be signed by a trust point (or, lacking any,
		// at least self-consistently by one of its own keys)
		selfOK, trustOK := false, false
		for _, s := range sigsBy[rrsetKey{zn, tDNSKEY}] {
			res := check(s, sets[rrsetKey{zn, tDNSKEY}], z.Keys)
			if res == "valid" {
				selfOK = true
				if trust[s.Tag] {
					trustOK = true
				}
			}
		}
		for t := range trust {
			z.TrustKeys = append(z.TrustKeys, t)
		}
		sort.Slice(z.TrustKeys, func(i, j int) bool { return z.TrustKeys[i] < z.TrustKeys[j] })
		parentSecure := false
		if p := parentName(zn); p != "" {
			if pz := zones[closestZone(p, zones)]; pz != nil && pz.Status == "secure" {
				parentSecure = true
			}
		}
		switch {
		case hasAnchor && trustOK:
			z.Status = "secure"
		case hasAnchor:
			z.Status = "bogus"
			if len(trust) == 0 {
				z.Reasons = append(z.Reasons, "no DNSKEY matches the configured trust anchor")
			} else {
				z.Reasons = append(z.Reasons, "DNSKEY RRset is not validly signed by the anchored key")
			}
		case dsAuth == "parent-verified" && trustOK:
			z.Status = "secure"
		case dsAuth == "parent-verified" || dsAuth == "parent-bogus":
			z.Status = "bogus"
			if dsAuth == "parent-bogus" {
				z.Reasons = append(z.Reasons, "DS RRset signature from the parent does not verify")
			} else if len(trust) == 0 {
				z.Reasons = append(z.Reasons, "no DNSKEY matches any DS published by the parent")
			} else {
				z.Reasons = append(z.Reasons, "DNSKEY RRset is not signed by a key referenced from the parent DS")
			}
		case dsAuth == "parent-missing" && trustOK:
			z.Status = "partial"
			z.Reasons = append(z.Reasons, "DS matches and signs the DNSKEY RRset, but the parent zone is not authenticated (not supplied, or not itself secure)")
		case dsAuth == "parent-missing":
			z.Status = "bogus"
			z.Reasons = append(z.Reasons, "DS present but no DS-referenced key signs the DNSKEY RRset")
		case parentSecure && len(z.DS) == 0:
			z.Status = "island"
			z.Reasons = append(z.Reasons, "parent is secure but publishes no DS for this zone — validators treat it as insecure")
		case selfOK:
			z.Status = "island"
			z.Reasons = append(z.Reasons, "DNSKEY RRset is self-signed but no anchor or DS links it to a trusted parent")
		default:
			z.Status = "bogus"
			z.Reasons = append(z.Reasons, "DNSKEY RRset has no valid signature")
		}
		if z.Status == "secure" {
			for _, k := range z.Keys {
				if k.zoneKey() && !k.revoked() {
					authKeys[zn] = append(authKeys[zn], k)
				}
			}
		}
	}
	// 4. every other signed RRset, against its signer zone's keys
	for k, sigs := range sigsBy {
		if k.Type == tDNSKEY {
			continue
		}
		if k.Type == tDS {
			if z := zones[k.Owner]; z != nil && (z.DSVia == "parent-verified" || z.DSVia == "parent-bogus") {
				continue // already checked while walking the chain
			}
		}
		for _, s := range sigs {
			keys := authKeys[s.Signer]
			if keys == nil && zones[s.Signer] != nil {
				keys = zones[s.Signer].Keys // island/partial: still check self-consistency
			}
			check(s, sets[k], keys)
		}
	}
	// 5. per-zone signature tallies, NSEC/NSEC3 posture, unsigned RRsets
	for _, sc := range cr.Sigs {
		if z := zones[sc.Signer]; z != nil && sc.Result != "no-rrset" {
			if sc.Result == "valid" {
				z.SigsOK++
			} else {
				z.SigsBad++
			}
		}
	}
	for k, set := range sets {
		zn := closestZone(k.Owner, zones)
		z := zones[zn]
		if z == nil {
			continue
		}
		switch k.Type {
		case tNSEC:
			z.NSEC = true
		case tNSEC3, tNSEC3P:
			z.NSEC3 = true
			for _, r := range set {
				if len(r.Rdata) >= 5 {
					it := int(binary.BigEndian.Uint16(r.Rdata[2:]))
					if it > z.NSEC3Iter {
						z.NSEC3Iter = it
					}
					if int(r.Rdata[4]) > z.NSEC3Salt {
						z.NSEC3Salt = int(r.Rdata[4])
					}
					if k.Type == tNSEC3 && r.Rdata[1]&1 != 0 {
						z.NSEC3OptOut = true
					}
				}
			}
		}
		if len(z.Keys) > 0 && len(sigsBy[k]) == 0 && k.Type != tDS {
			delegation := k.Owner != zn && k.Type == tNS
			// glue / occluded data: at or below a non-apex NS cut inside zn
			glue := false
			for n := k.Owner; n != zn && n != "" && n != "."; n = parentName(n) {
				if len(sets[rrsetKey{n, tNS}]) > 0 {
					glue = true
					break
				}
			}
			if delegation || glue {
				continue
			}
			// Evidence the owner really belongs to zn: it is the apex, or zn
			// signs something at/below it. Otherwise it most likely lives in an
			// unsigned child zone (insecure delegation), which is not an error.
			inZone := k.Owner == zn
			for sk := range sigsBy {
				if inZone {
					break
				}
				if isSubdomain(sk.Owner, k.Owner) {
					for _, s := range sigsBy[sk] {
						if s.Signer == zn {
							inZone = true
							break
						}
					}
				}
			}
			if inZone {
				cr.Unsigned = append(cr.Unsigned, k)
			} else {
				cr.Insecure = append(cr.Insecure, k)
			}
		}
	}
	sort.Slice(cr.Unsigned, func(i, j int) bool {
		if cr.Unsigned[i].Owner != cr.Unsigned[j].Owner {
			return cr.Unsigned[i].Owner < cr.Unsigned[j].Owner
		}
		return cr.Unsigned[i].Type < cr.Unsigned[j].Type
	})
	sort.SliceStable(cr.Sigs, func(i, j int) bool {
		if cr.Sigs[i].Owner != cr.Sigs[j].Owner {
			return labelCount(cr.Sigs[i].Owner) < labelCount(cr.Sigs[j].Owner) || labelCount(cr.Sigs[i].Owner) == labelCount(cr.Sigs[j].Owner) && cr.Sigs[i].Owner < cr.Sigs[j].Owner
		}
		return cr.Sigs[i].Covered < cr.Sigs[j].Covered
	})
	for _, n := range names {
		cr.Zones = append(cr.Zones, zones[n])
	}
	return cr
}

// ---- findings -----------------------------------------------------------------

func dnssecAlgStatus(a uint8) (string, string) {
	switch a {
	case 1, 3, 6, 12:
		return SevHigh, "MUST NOT be used (RFC 8624)"
	case 5, 7:
		return SevMedium, "SHA-1 based, NOT RECOMMENDED for signing (RFC 8624)"
	case 10:
		return SevLow, "NOT RECOMMENDED for signing (RFC 8624)"
	case 8, 13, 14, 15, 16:
		return "", ""
	}
	return SevLow, "unknown / private algorithm"
}

func chainFindings(cr *chainReport) []Finding {
	var fs []Finding
	add := func(id, title, sev, subj, desc, evid, fix string, attck []string) {
		fs = append(fs, Finding{ID: id, Title: title, Severity: sev, Score: sevWeight(sev), Category: "dnssec",
			Subject: subj, Description: desc, Evidence: evid, Remediation: fix, ATTCK: attck, Reference: "RFC 4033/4034/4035, RFC 8624, RFC 9276"})
	}
	spoof := []string{"T1557", "T1584.002"}
	for _, z := range cr.Zones {
		tags := []string{}
		for _, k := range z.Keys {
			tags = append(tags, fmt.Sprintf("%s %d (%s)", k.role(), k.Tag, dnssecAlgName(int(k.Algorithm))))
		}
		ev := strings.Join(tags, ", ")
		switch z.Status {
		case "bogus":
			add("DS-BOGUS", "DNSSEC validation fails (bogus)", SevCritical, z.Zone,
				"Validating resolvers will return SERVFAIL for this zone: "+strings.Join(z.Reasons, "; ")+".", ev,
				"Fix the DS/DNSKEY linkage or re-sign the zone; check recent key rollovers.", spoof)
		case "island":
			add("DS-ISLAND", "Zone signed but not chained to a trust anchor", SevMedium, z.Zone,
				strings.Join(z.Reasons, "; ")+". Responses are not protected against spoofing.", ev,
				"Publish a DS record for the KSK at the parent (registrar), or supply the parent data / anchor.", spoof)
		case "partial":
			add("DS-PARTIAL", "DS → DNSKEY verified; parent not supplied", SevInfo, z.Zone,
				strings.Join(z.Reasons, "; ")+".", ev, "Include the parent zone's DNSKEY/DS data (or use --fetch) to complete the chain.", nil)
		case "unsigned":
			if len(z.Reasons) > 0 {
				add("DS-NOKEYDATA", "Signer's DNSKEY RRset missing", SevMedium, z.Zone,
					strings.Join(z.Reasons, "; ")+".", "",
					"Supply the zone's DNSKEY RRset (dig +dnssec DNSKEY "+z.Zone+").", nil)
			}
		}
		for _, k := range z.Keys {
			if sev, why := dnssecAlgStatus(k.Algorithm); sev != "" {
				add("DS-ALG", "Weak or deprecated DNSSEC algorithm", sev, z.Zone,
					fmt.Sprintf("%s %d uses %s — %s.", k.role(), k.Tag, dnssecAlgName(int(k.Algorithm)), why), "",
					"Roll to ECDSAP256SHA256 (13) or ED25519 (15).", []string{"T1600"})
				break
			}
		}
		for _, k := range z.Keys {
			if bits := rsaBits(k); bits > 0 && (bits < 1024 || (k.sep() && bits < 2048)) {
				sev := SevMedium
				if bits < 1024 {
					sev = SevHigh
				}
				add("DS-RSA-SIZE", "Short RSA key", sev, z.Zone, fmt.Sprintf("%s %d is a %d-bit RSA key.", k.role(), k.Tag, bits), "",
					"Use ≥2048-bit RSA for KSKs, or move to ECDSA/Ed25519.", []string{"T1600"})
			}
			if k.revoked() {
				add("DS-REVOKED", "Revoked key still published", SevInfo, z.Zone, fmt.Sprintf("Key %d has the REVOKE bit set (RFC 5011 rollover).", k.Tag), "", "Remove it once the rollover completes.", nil)
			}
		}
		for _, d := range z.DS {
			switch d.DigestType {
			case 1:
				add("DS-SHA1-DIGEST", "SHA-1 DS digest", SevLow, z.Zone, fmt.Sprintf("DS %d uses digest type 1 (SHA-1), which MUST NOT be used for new DS records (RFC 8624).", d.Tag), "",
					"Publish a SHA-256 (type 2) DS and withdraw the SHA-1 one.", []string{"T1600"})
			case 3:
				add("DS-GOST-DIGEST", "GOST DS digest", SevHigh, z.Zone, fmt.Sprintf("DS %d uses GOST R 34.11-94 (type 3), MUST NOT (RFC 8624).", d.Tag), "", "Replace with a SHA-256 DS.", []string{"T1600"})
			}
			found := false
			for _, k := range z.Keys {
				if k.Tag == d.Tag && k.Algorithm == d.Algorithm {
					found = true
				}
			}
			if !found && len(z.Keys) > 0 && z.Status != "bogus" {
				add("DS-STALE", "DS points at a key that is not published", SevLow, z.Zone,
					fmt.Sprintf("DS %d (alg %d) has no matching DNSKEY; harmless while another DS validates, but it is left over from a rollover.", d.Tag, d.Algorithm), "",
					"Remove the stale DS at the parent.", nil)
			}
		}
		if z.NSEC {
			add("DS-NSEC-WALK", "NSEC allows zone walking", SevLow, z.Zone,
				"Plain NSEC chains link every name in the zone, so its full contents can be enumerated.", "",
				"Use NSEC3 (0 iterations, no salt) or online signing with compact denial if zone privacy matters.", []string{"T1590.002"})
		}
		if z.NSEC3 && (z.NSEC3Iter > 0 || z.NSEC3Salt > 0) {
			add("DS-NSEC3-PARAMS", "NSEC3 iterations/salt above RFC 9276 guidance", SevLow, z.Zone,
				fmt.Sprintf("NSEC3 uses %d extra iterations and a %d-byte salt; RFC 9276 recommends 0 and none (resolvers may treat high counts as insecure).", z.NSEC3Iter, z.NSEC3Salt), "",
				"Set NSEC3PARAM to 1 0 0 -.", nil)
		}
	}
	// signature-level problems
	type agg struct {
		n     int
		first sigCheck
	}
	bad := map[string]*agg{}
	for _, s := range cr.Sigs {
		if s.Result == "valid" || s.Result == "no-rrset" {
			continue
		}
		k := s.Result + "|" + s.Signer
		if bad[k] == nil {
			bad[k] = &agg{first: s}
		}
		bad[k].n++
	}
	keys := make([]string, 0, len(bad))
	for k := range bad {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a := bad[k]
		s := a.first
		ev := fmt.Sprintf("%s %s RRSIG key %d alg %d (+%d more)", s.Owner, rrTypeName(s.Covered), s.Tag, s.Alg, a.n-1)
		switch s.Result {
		case "expired":
			add("DS-EXP", "Expired RRSIG", SevCritical, s.Signer, fmt.Sprintf("%d signature(s) expired (first: %s, expired %s).", a.n, rrTypeName(s.Covered), s.Expires.Format(time.RFC3339)), ev,
				"Re-sign the zone and fix the signer's refresh schedule.", spoof)
		case "not-yet-valid":
			add("DS-FUT", "RRSIG not yet valid", SevMedium, s.Signer, fmt.Sprintf("%d signature(s) have an inception in the future (%s) — clock skew on the signer?", a.n, s.Inception.Format(time.RFC3339)), ev,
				"Check the signer's clock; inception should be backdated by about an hour.", nil)
		case "bogus":
			add("DS-SIG-BAD", "RRSIG does not verify", SevCritical, s.Signer, fmt.Sprintf("%d signature(s) fail cryptographic verification against the signer's key.", a.n), ev,
				"The data was altered after signing or signed with a different key — re-sign the zone.", spoof)
		case "no-key":
			add("DS-SIG-NOKEY", "RRSIG references an unknown key", SevMedium, s.Signer, fmt.Sprintf("%d signature(s) name key %d, which is not in the signer's DNSKEY set (or the signer's keys were not supplied).", a.n, s.Tag), ev,
				"Supply the signer's DNSKEY RRset, or check for a botched key rollover.", nil)
		case "unsupported":
			add("DS-SIG-UNSUPPORTED", "Signature algorithm not verifiable offline", SevInfo, s.Signer, fmt.Sprintf("Algorithm %s cannot be verified by this build.", dnssecAlgName(int(s.Alg))), ev, "", nil)
		case "weak-key":
			add("DS-SIG-WEAKKEY", "Signature made with a sub-1024-bit RSA key", SevHigh, s.Signer, "The key is too short to verify safely.", ev, "Replace the key.", []string{"T1600"})
		}
	}
	// Short validity is normal for online signers, so only warn when a
	// signature is in the last fifth of its window and nearly out of time.
	for _, s := range cr.Sigs {
		if s.Result != "valid" {
			continue
		}
		left, window := s.Expires.Sub(cr.Now), s.Expires.Sub(s.Inception)
		if left < 24*time.Hour || (left < 3*24*time.Hour && window > 0 && left < window/5) {
			sev := SevLow
			if left < 24*time.Hour {
				sev = SevMedium
			}
			add("DS-SOON", "RRSIG close to expiry", sev, s.Signer,
				fmt.Sprintf("%s %s signature expires in %.1f hours (%.0f%% of its validity window left).", s.Owner, rrTypeName(s.Covered), left.Hours(), 100*left.Hours()/math.Max(window.Hours(), 1)), "",
				"Check that the signer is re-signing on schedule.", nil)
			break
		}
	}
	if len(cr.Insecure) > 0 {
		var ev []string
		for i, u := range cr.Insecure {
			if i >= 8 {
				ev = append(ev, fmt.Sprintf("… %d more", len(cr.Insecure)-8))
				break
			}
			ev = append(ev, u.Owner+" "+rrTypeName(u.Type))
		}
		add("DS-INSECURE", "Records under an unsigned (insecure) delegation", SevLow, cr.Insecure[0].Owner,
			"These records are not covered by DNSSEC: the nearest signed ancestor publishes no DS for their zone, so validators accept them unauthenticated and they can be spoofed.",
			strings.Join(ev, ", "), "Sign the zone and publish its DS at the registrar.", spoof)
	}
	if len(cr.Unsigned) > 0 {
		var ev []string
		for i, u := range cr.Unsigned {
			if i >= 8 {
				ev = append(ev, fmt.Sprintf("… %d more", len(cr.Unsigned)-8))
				break
			}
			ev = append(ev, u.Owner+" "+rrTypeName(u.Type))
		}
		add("DS-UNSIGNED-RRSET", "RRsets without signatures in a signed zone", SevMedium, "", fmt.Sprintf("%d RRset(s) have no RRSIG; a validator treats them as bogus (or they were captured without +dnssec).", len(cr.Unsigned)),
			strings.Join(ev, ", "), "Re-sign the zone, or re-capture with dig +dnssec.", nil)
	}
	return fs
}
