package main

import (
	"fmt"
	"strconv"
	"strings"
)

// ---- DNSSEC algorithm names (IANA registry) ---------------------------------

var dnssecAlgs = map[int]string{
	1: "RSAMD5(deprecated)", 3: "DSA/SHA1(deprecated)", 5: "RSASHA1",
	6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256",
	10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384",
	15: "ED25519", 16: "ED448", 253: "PRIVATEDNS", 254: "PRIVATEOID",
}

func dnssecAlgName(n int) string {
	if s, ok := dnssecAlgs[n]; ok {
		return s
	}
	return fmt.Sprintf("ALG%d", n)
}

// ============================================================================
// ODNSSEC DOMAIN ENGINE — DNSSEC Chain Validator
// Parses zone files / dig output into wire-format RRs, computes RFC 4034 key
// tags and DS digests, cryptographically verifies RRSIGs (RSA/SHA-1/256/512,
// ECDSA P-256/P-384, Ed25519) over canonical RRsets, and walks the chain of
// trust from configured trust anchors (IANA root KSKs built in) down through
// DS → DNSKEY → RRSIG for every zone present in the input.
// ============================================================================

// ---- RR model --------------------------------------------------------------

var rrTypeNums = map[string]uint16{"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "HINFO": 13, "MX": 15,
	"TXT": 16, "AAAA": 28, "SRV": 33, "NAPTR": 35, "DNAME": 39, "OPT": 41, "DS": 43, "SSHFP": 44, "RRSIG": 46,
	"NSEC": 47, "DNSKEY": 48, "NSEC3": 50, "NSEC3PARAM": 51, "TLSA": 52, "CDS": 59, "CDNSKEY": 60,
	"SVCB": 64, "HTTPS": 65, "CAA": 257}

const (
	tA, tNS, tCNAME, tSOA, tPTR, tMX, tTXT, tAAAA, tSRV, tDNAME  = 1, 2, 5, 6, 12, 15, 16, 28, 33, 39
	tDS, tRRSIG, tNSEC, tDNSKEY, tNSEC3, tNSEC3P, tCDS, tCDNSKEY = 43, 46, 47, 48, 50, 51, 59, 60
)

func rrTypeName(t uint16) string {
	for k, v := range rrTypeNums {
		if v == t {
			return k
		}
	}
	return fmt.Sprintf("TYPE%d", t)
}

func rrTypeNum(s string) (uint16, bool) {
	s = strings.ToUpper(s)
	if v, ok := rrTypeNums[s]; ok {
		return v, true
	}
	if strings.HasPrefix(s, "TYPE") {
		if n, err := strconv.Atoi(s[4:]); err == nil && n > 0 && n < 65536 {
			return uint16(n), true
		}
	}
	return 0, false
}

// RR is one resource record with uncompressed wire-format RDATA.
type RR struct {
	Owner string // canonical: lowercase, absolute ("example.com.", root ".")
	Type  uint16
	Class uint16
	TTL   uint32
	Rdata []byte
	Src   int // source line (0 = fetched)
}

type dnsKey struct {
	Owner     string
	Flags     uint16
	Protocol  uint8
	Algorithm uint8
	Key       []byte
	Rdata     []byte
	Tag       uint16
}

func (k dnsKey) zoneKey() bool { return k.Flags&0x0100 != 0 }

func (k dnsKey) sep() bool { return k.Flags&0x0001 != 0 }

func (k dnsKey) revoked() bool { return k.Flags&0x0080 != 0 }

func (k dnsKey) role() string {
	if k.sep() {
		return "KSK"
	}
	return "ZSK"
}

type dsRec struct {
	Owner      string
	Tag        uint16
	Algorithm  uint8
	DigestType uint8
	Digest     []byte
}

type rrsig struct {
	Owner      string
	Covered    uint16
	Algorithm  uint8
	Labels     uint8
	OrigTTL    uint32
	Expiration uint32
	Inception  uint32
	Tag        uint16
	Signer     string
	Signature  []byte
	Rdata      []byte
}
