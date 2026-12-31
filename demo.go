package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/sha256"
	"time"
)

// ---- demo + self-test data (synthetic, signed at run time) -------------------

type demoSigner struct {
	zone string
	alg  uint8
	ecK  *ecdsa.PrivateKey
	edK  ed25519.PrivateKey
	key  dnsKey
}

func newDemoKey(zone string, flags uint16, alg uint8) *demoSigner {
	d := &demoSigner{zone: zone, alg: alg}
	var pub []byte
	if alg == 15 {
		p, k, _ := ed25519.GenerateKey(crand.Reader)
		d.edK, pub = k, p
	} else {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
		d.ecK = k
		x, y := make([]byte, 32), make([]byte, 32)
		k.X.FillBytes(x)
		k.Y.FillBytes(y)
		pub = append(x, y...)
	}
	rd := append(append(u16b(int(flags)), 3, alg), pub...)
	d.key, _ = parseDNSKEY(zone, rd)
	return d
}

func (d *demoSigner) rr() RR {
	return RR{Owner: d.zone, Type: tDNSKEY, Class: 1, TTL: 3600, Rdata: d.key.Rdata}
}

// sign produces an RRSIG RR over set, valid from inc to exp.
func (d *demoSigner) sign(set []RR, inc, exp time.Time) RR {
	sn, _ := nameWire(d.zone)
	rd := append(u16b(int(set[0].Type)), d.alg, byte(labelCount(set[0].Owner)))
	rd = append(rd, u32b(set[0].TTL)...)
	rd = append(rd, u32b(uint32(exp.Unix()))...)
	rd = append(rd, u32b(uint32(inc.Unix()))...)
	rd = append(rd, u16b(int(d.key.Tag))...)
	rd = append(rd, sn...)
	s, _ := parseRRSIG(set[0].Owner, rd)
	data, _ := signedData(s, set)
	var sig []byte
	if d.alg == 15 {
		sig = ed25519.Sign(d.edK, data)
	} else {
		h := sha256.Sum256(data)
		r, ss, _ := ecdsa.Sign(crand.Reader, d.ecK, h[:])
		rb, sb := make([]byte, 32), make([]byte, 32)
		r.FillBytes(rb)
		ss.FillBytes(sb)
		sig = append(rb, sb...)
	}
	return RR{Owner: set[0].Owner, Type: tRRSIG, Class: 1, TTL: set[0].TTL, Rdata: append(rd, sig...)}
}

func dsFor(k dnsKey, owner string) RR {
	d, _ := dsDigest(k, 2)
	return RR{Owner: owner, Type: tDS, Class: 1, TTL: 3600, Rdata: append(append(u16b(int(k.Tag)), k.Algorithm, 2), d...)}
}

// demoChain builds a signed hierarchy rooted at "lab.": a secure child,
// a child whose DS no longer matches (bogus), a zone with an expired
// signature, a tampered A record, and an unanchored island.
func demoChain(now time.Time) ([]RR, []TrustAnchor) {
	inc, exp := now.Add(-time.Hour), now.Add(20*24*time.Hour)
	var rrs []RR
	signSet := func(s *demoSigner, set []RR, i, e time.Time) {
		rrs = append(rrs, set...)
		rrs = append(rrs, s.sign(set, i, e))
	}
	zone := func(name string, alg uint8) (*demoSigner, *demoSigner) {
		ksk, zsk := newDemoKey(name, 257, alg), newDemoKey(name, 256, alg)
		signSet(ksk, []RR{ksk.rr(), zsk.rr()}, inc, exp)
		return ksk, zsk
	}
	rootK, rootZ := zone("lab.", 13)
	anchor := TrustAnchor{Zone: "lab.", Tag: rootK.key.Tag, Alg: 13, DigestType: 2, Source: "demo anchor"}
	anchor.Digest, _ = dsDigest(rootK.key, 2)
	_ = rootK
	child := func(name string, alg uint8, ds RR) (*demoSigner, *demoSigner) {
		signSet(rootZ, []RR{ds}, inc, exp)
		return zone(name, alg)
	}
	// secure.lab. — ED25519, correct DS
	sk := newDemoKey("secure.lab.", 257, 15)
	sz := newDemoKey("secure.lab.", 256, 15)
	signSet(rootZ, []RR{dsFor(sk.key, "secure.lab.")}, inc, exp)
	signSet(sk, []RR{sk.rr(), sz.rr()}, inc, exp)
	www := RR{Owner: "www.secure.lab.", Type: tA, Class: 1, TTL: 300, Rdata: []byte{192, 0, 2, 10}}
	signSet(sz, []RR{www}, inc, exp)
	mx := RR{Owner: "secure.lab.", Type: tMX, Class: 1, TTL: 300}
	mx.Rdata, _ = rdataFromText(tMX, []string{"10", "Mail.Secure.LAB."}, ".")
	signSet(sz, []RR{mx}, inc, exp)
	// broken.lab. — parent DS refers to an old key
	old := newDemoKey("broken.lab.", 257, 13)
	child("broken.lab.", 13, dsFor(old.key, "broken.lab."))
	// stale.lab. — correct chain, but one RRSIG expired yesterday and one
	// RRset tampered after signing
	stK := newDemoKey("stale.lab.", 257, 13)
	stZ := newDemoKey("stale.lab.", 256, 13)
	signSet(rootZ, []RR{dsFor(stK.key, "stale.lab.")}, inc, exp)
	signSet(stK, []RR{stK.rr(), stZ.rr()}, inc, exp)
	txt := RR{Owner: "stale.lab.", Type: tTXT, Class: 1, TTL: 300}
	txt.Rdata, _ = rdataFromText(tTXT, []string{"v=spf1 -all"}, ".")
	signSet(stZ, []RR{txt}, now.Add(-30*24*time.Hour), now.Add(-24*time.Hour))
	api := RR{Owner: "api.stale.lab.", Type: tA, Class: 1, TTL: 300, Rdata: []byte{192, 0, 2, 20}}
	sig := stZ.sign([]RR{api}, inc, exp)
	api.Rdata = []byte{203, 0, 113, 66} // altered after signing → bogus
	rrs = append(rrs, api, sig)
	// island.test. — self-signed, nothing links it to an anchor
	zone("island.test.", 13)
	return rrs, []TrustAnchor{anchor}
}
