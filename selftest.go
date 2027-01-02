package main

import (
	"bytes"
	"crypto"
	crand "crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"
)

// ---- self-test ------------------------------------------------------------------

// rootKSK2017 is the live IANA root KSK (tag 20326) as served by the root.
const rootKSK2017 = ".\t172800\tIN\tDNSKEY\t257 3 8 AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3 +/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kv ArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF 0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+e oZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfd RUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwN R1AkUTV74bU="

func runSelfTest() bool {
	banner()
	pass, fail := 0, 0
	check := func(n string, ok bool, got string) {
		if ok {
			okMsg(n)
			pass++
		} else {
			errMsg(n + "  →  " + got)
			fail++
		}
	}
	// Known answer: the real root KSK-2017 must hash to the built-in anchor.
	rrs, w := parseZoneText(rootKSK2017, ".")
	if len(rrs) == 1 {
		k, _ := parseDNSKEY(rrs[0].Owner, rrs[0].Rdata)
		check("RFC 4034 key tag of root KSK-2017 = 20326", k.Tag == 20326, strconv.Itoa(int(k.Tag)))
		check("root KSK matches built-in IANA anchor (SHA-256 DS)", builtinAnchors[0].matches(k), "")
		check("RSA modulus size 2048", rsaBits(k) == 2048, strconv.Itoa(rsaBits(k)))
	} else {
		check("parse tab-separated dig DNSKEY line", false, fmt.Sprint(w))
	}
	// Parser: multi-line parentheses, comments, $ORIGIN, relative + blank owners.
	zf := "$ORIGIN example.\n$TTL 300\n@ IN SOA ns1 hostmaster ( 1 7200 3600 1209600 300 ) ; soa\n  IN NS ns1\nns1 A 192.0.2.1\nwww 60 IN CNAME @\n" +
		"txt IN TXT \"hello world\" \"two\"\n"
	zr, zw := parseZoneText(zf, ".")
	types := map[uint16]int{}
	for _, r := range zr {
		types[r.Type]++
	}
	check("zone parser: SOA/NS/A/CNAME/TXT with parens + $ORIGIN", len(zw) == 0 && types[tSOA] == 1 && types[tNS] == 1 && types[tA] == 1 && types[tCNAME] == 1 && types[tTXT] == 1, fmt.Sprint(types, zw))
	check("relative owner + blank owner resolve", len(zr) > 1 && zr[1].Owner == "example." && zr[2].Owner == "ns1.example.", fmt.Sprint(zr[1].Owner, zr[2].Owner))
	// An "RRSIG DNSKEY" line must not be mistaken for a DNSKEY (old bug).
	rr2, _ := parseZoneText("example. 300 IN RRSIG DNSKEY 13 1 300 20300101000000 20200101000000 12345 example. AAAA", ".")
	check("RRSIG covering DNSKEY parsed as RRSIG", len(rr2) == 1 && rr2[0].Type == tRRSIG, fmt.Sprint(len(rr2)))
	// Round trip: text → wire → text → wire.
	for _, l := range []string{"a. 1 IN NSEC3 1 1 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A RRSIG", "a. 1 IN NSEC b. A NS SOA RRSIG NSEC DNSKEY TYPE65534", "a. 1 IN MX 10 mail.a."} {
		x, _ := parseZoneText(l, ".")
		y, _ := parseZoneText(rrsToText(x), ".")
		check("round-trip "+strings.Fields(l)[3], len(x) == 1 && len(y) == 1 && bytes.Equal(x[0].Rdata, y[0].Rdata), rrsToText(x))
	}
	// Full synthetic chain (ECDSA P-256 + Ed25519, signed now).
	now := time.Now()
	drrs, anchors := demoChain(now)
	cr := validateChain(drrs, anchors, now)
	st := map[string]string{}
	for _, z := range cr.Zones {
		st[z.Zone] = z.Status
	}
	check("anchored root zone is secure", st["lab."] == "secure", st["lab."])
	check("child with verified DS is secure (Ed25519)", st["secure.lab."] == "secure", st["secure.lab."])
	check("stale DS → bogus", st["broken.lab."] == "bogus", st["broken.lab."])
	check("unanchored zone → island", st["island.test."] == "island", st["island.test."])
	res := map[string]string{}
	for _, s := range cr.Sigs {
		res[s.Owner+"/"+rrTypeName(s.Covered)] = s.Result
	}
	check("mixed-case MX verifies (canonical lowercasing)", res["secure.lab./MX"] == "valid", res["secure.lab./MX"])
	check("tampered A record detected", res["api.stale.lab./A"] == "bogus", res["api.stale.lab./A"])
	check("expired RRSIG detected", res["stale.lab./TXT"] == "expired", res["stale.lab./TXT"])
	check("--now in the past makes it valid", validateChainResult(drrs, anchors, now.Add(-48*time.Hour), "stale.lab./TXT") == "valid", "")
	fs := chainFindings(cr)
	ids := map[string]bool{}
	for _, f := range fs {
		ids[f.ID] = true
	}
	check("findings: DS-BOGUS, DS-EXP, DS-SIG-BAD, DS-ISLAND", ids["DS-BOGUS"] && ids["DS-EXP"] && ids["DS-SIG-BAD"] && ids["DS-ISLAND"], fmt.Sprint(ids))
	// Anchor file: a bad line next to a good one must still produce a warning.
	goodDS := "example. 3600 IN DS 12345 8 2 49AAC11D7B6F6446702E54A1607371607A1A41855200FD2CE1CDDE32F24E8FB5"
	as, w := parseAnchors(goodDS + "\nexample2. 3600 IN DS 222 8 2 49AAC11D7B6F6Z")
	check("anchor file: bad DS line next to a good one is reported", len(as) == 1 && len(w) == 1, fmt.Sprint(len(as), " anchors, warnings ", w))
	as, w = parseAnchors(goodDS)
	check("anchor file: clean file gives no warnings", len(as) == 1 && len(w) == 0, fmt.Sprint(w))
	check("no root anchor → lab. not secure", validateChainStatus(drrs, nil, now, "lab.") != "secure", "")
	// RSA/SHA-256 (algorithm 8) end to end.
	if pk, err := rsa.GenerateKey(crand.Reader, 2048); err == nil {
		e := big.NewInt(int64(pk.E)).Bytes()
		rd := append(append(u16b(257), 3, 8), byte(len(e)))
		rd = append(append(rd, e...), pk.N.Bytes()...)
		k, _ := parseDNSKEY("rsa.", rd)
		set := []RR{{Owner: "rsa.", Type: tDNSKEY, Class: 1, TTL: 60, Rdata: rd}}
		sr := append(u16b(tDNSKEY), 8, 1)
		sr = append(sr, u32b(60)...)
		sr = append(sr, u32b(uint32(now.Add(time.Hour).Unix()))...)
		sr = append(sr, u32b(uint32(now.Add(-time.Hour).Unix()))...)
		sr = append(sr, u16b(int(k.Tag))...)
		sn, _ := nameWire("rsa.")
		sr = append(sr, sn...)
		s, _ := parseRRSIG("rsa.", sr)
		data, _ := signedData(s, set)
		h := sha256.Sum256(data)
		sig, _ := rsa.SignPKCS1v15(crand.Reader, pk, crypto.SHA256, h[:])
		s.Signature = sig
		check("RSASHA256 signature verifies", verifySig(k, s, data) == vOK, "")
		data[len(data)-1] ^= 1
		check("RSASHA256 rejects altered data", verifySig(k, s, data) == vBad, "")
	}
	fmt.Println()
	if fail == 0 {
		okMsg(fmt.Sprintf("all %d self-tests passed", pass))
	} else {
		errMsg(fmt.Sprintf("%d passed, %d failed", pass, fail))
	}
	return fail == 0
}
