package main

import (
	"bytes"
	"encoding/hex"
	"strings"
)

// ---- trust anchors -----------------------------------------------------------

// TrustAnchor is a DS-style anchor (or a full DNSKEY when Key is set).
type TrustAnchor struct {
	Zone       string
	Tag        uint16
	Alg        uint8
	DigestType uint8
	Digest     []byte
	Key        []byte // DNSKEY RDATA for key-style anchors
	Source     string
}

// IANA root KSK-2017 and KSK-2024 (root-anchors.xml).
var builtinAnchors = []TrustAnchor{
	{Zone: ".", Tag: 20326, Alg: 8, DigestType: 2, Digest: mustHex("E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"), Source: "IANA KSK-2017"},
	{Zone: ".", Tag: 38696, Alg: 8, DigestType: 2, Digest: mustHex("683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"), Source: "IANA KSK-2024"},
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// parseAnchors accepts DS lines ("zone [ttl] [IN] DS tag alg dt digest"),
// DNSKEY lines, or the short form "zone tag alg [dt] digest".
func parseAnchors(text string) ([]TrustAnchor, []string) {
	var out []TrustAnchor
	rrs, warns := parseZoneText(text, ".")
	for _, r := range rrs {
		switch r.Type {
		case tDS:
			if d, ok := parseDS(r.Owner, r.Rdata); ok {
				out = append(out, TrustAnchor{Zone: r.Owner, Tag: d.Tag, Alg: d.Algorithm, DigestType: d.DigestType, Digest: d.Digest, Source: "anchor file (DS)"})
			}
		case tDNSKEY:
			if k, ok := parseDNSKEY(r.Owner, r.Rdata); ok {
				out = append(out, TrustAnchor{Zone: r.Owner, Tag: k.Tag, Alg: k.Algorithm, Key: k.Rdata, Source: "anchor file (DNSKEY)"})
			}
		}
	}
	if len(out) > 0 {
		return out, warns
	}
	warns = nil
	for _, ln := range strings.Split(text, "\n") {
		f := strings.Fields(strings.SplitN(ln, ";", 2)[0])
		if len(f) < 4 || strings.HasPrefix(f[0], "#") {
			continue
		}
		tag, e1 := parseU(f[1], 65535)
		alg, e2 := parseU(f[2], 255)
		dig := f[len(f)-1]
		d, e3 := hex.DecodeString(dig)
		if firstErr(e1, e2, e3) != nil {
			warns = append(warns, "anchor: cannot parse "+strings.TrimSpace(ln))
			continue
		}
		dt := map[int]uint8{20: 1, 32: 2, 48: 4}[len(d)]
		if len(f) >= 5 {
			if v, err := parseU(f[3], 255); err == nil {
				dt = uint8(v)
			}
		}
		out = append(out, TrustAnchor{Zone: canonName(f[0], "."), Tag: uint16(tag), Alg: uint8(alg), DigestType: dt, Digest: d, Source: "anchor file"})
	}
	return out, warns
}

func (a TrustAnchor) matches(k dnsKey) bool {
	if a.Zone != k.Owner {
		return false
	}
	if a.Key != nil {
		return bytes.Equal(a.Key, k.Rdata)
	}
	if a.Tag != k.Tag || a.Alg != k.Algorithm {
		return false
	}
	d, ok := dsDigest(k, a.DigestType)
	return ok && bytes.Equal(d, a.Digest)
}
