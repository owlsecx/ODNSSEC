package main

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"
)

var b32hex = base32.NewEncoding("0123456789ABCDEFGHIJKLMNOPQRSTUV").WithPadding(base32.NoPadding)

// rdataFromText encodes the RDATA tokens of a record of type t.
func rdataFromText(t uint16, f []string, origin string) ([]byte, error) {
	need := func(n int) error {
		if len(f) < n {
			return fmt.Errorf("%s needs %d fields", rrTypeName(t), n)
		}
		return nil
	}
	if len(f) >= 2 && f[0] == "\\#" { // RFC 3597 generic form
		n, err := parseU(f[1], 65535)
		if err != nil {
			return nil, err
		}
		b, err := hex.DecodeString(strings.Join(f[2:], ""))
		if err != nil || uint64(len(b)) != n {
			return nil, errors.New("bad \\# RDATA")
		}
		return b, nil
	}
	name := func(s string) ([]byte, error) { return nameWire(absName(s, origin)) }
	switch t {
	case tA:
		if err := need(1); err != nil {
			return nil, err
		}
		ip := net.ParseIP(f[0]).To4()
		if ip == nil {
			return nil, fmt.Errorf("bad A %q", f[0])
		}
		return []byte(ip), nil
	case tAAAA:
		if err := need(1); err != nil {
			return nil, err
		}
		ip := net.ParseIP(f[0])
		if ip == nil || ip.To4() != nil && !strings.Contains(f[0], ":") {
			return nil, fmt.Errorf("bad AAAA %q", f[0])
		}
		return []byte(ip.To16()), nil
	case tNS, tCNAME, tPTR, tDNAME:
		if err := need(1); err != nil {
			return nil, err
		}
		return name(f[0])
	case tMX:
		if err := need(2); err != nil {
			return nil, err
		}
		p, err := parseU(f[0], 65535)
		if err != nil {
			return nil, err
		}
		n, err := name(f[1])
		return append(u16b(int(p)), n...), err
	case tSRV:
		if err := need(4); err != nil {
			return nil, err
		}
		var b []byte
		for _, s := range f[:3] {
			v, err := parseU(s, 65535)
			if err != nil {
				return nil, err
			}
			b = append(b, u16b(int(v))...)
		}
		n, err := name(f[3])
		return append(b, n...), err
	case tSOA:
		if err := need(7); err != nil {
			return nil, err
		}
		m, err := name(f[0])
		if err != nil {
			return nil, err
		}
		r, err := name(f[1])
		if err != nil {
			return nil, err
		}
		b := append(m, r...)
		for _, s := range f[2:7] {
			v, err := parseU(s, math.MaxUint32)
			if err != nil {
				return nil, err
			}
			b = append(b, u32b(uint32(v))...)
		}
		return b, nil
	case tTXT:
		var b []byte
		for _, s := range f {
			cs := charString(s)
			for len(cs) > 255 {
				b = append(b, 255)
				b = append(b, cs[:255]...)
				cs = cs[255:]
			}
			b = append(b, byte(len(cs)))
			b = append(b, cs...)
		}
		return b, nil
	case 257: // CAA
		if err := need(3); err != nil {
			return nil, err
		}
		fl, err := parseU(f[0], 255)
		if err != nil {
			return nil, err
		}
		b := []byte{byte(fl), byte(len(f[1]))}
		b = append(b, f[1]...)
		return append(b, charString(strings.Join(f[2:], " "))...), nil
	case tDS, tCDS:
		if err := need(4); err != nil {
			return nil, err
		}
		tag, e1 := parseU(f[0], 65535)
		alg, e2 := parseU(f[1], 255)
		dt, e3 := parseU(f[2], 255)
		d, e4 := hex.DecodeString(strings.Join(f[3:], ""))
		if err := firstErr(e1, e2, e3, e4); err != nil {
			return nil, err
		}
		return append(append(u16b(int(tag)), byte(alg), byte(dt)), d...), nil
	case tDNSKEY, tCDNSKEY:
		if err := need(4); err != nil {
			return nil, err
		}
		fl, e1 := parseU(f[0], 65535)
		pr, e2 := parseU(f[1], 255)
		alg, e3 := parseU(f[2], 255)
		k, e4 := base64.StdEncoding.DecodeString(strings.Join(f[3:], ""))
		if err := firstErr(e1, e2, e3, e4); err != nil {
			return nil, err
		}
		return append(append(u16b(int(fl)), byte(pr), byte(alg)), k...), nil
	case tRRSIG:
		if err := need(9); err != nil {
			return nil, err
		}
		cov, ok := rrTypeNum(f[0])
		if !ok {
			return nil, fmt.Errorf("RRSIG covers unknown type %q", f[0])
		}
		alg, e1 := parseU(f[1], 255)
		lab, e2 := parseU(f[2], 255)
		ttl, e3 := parseU(f[3], math.MaxUint32)
		exp, e4 := parseSigTime(f[4])
		inc, e5 := parseSigTime(f[5])
		tag, e6 := parseU(f[6], 65535)
		signer, e7 := name(f[7])
		sig, e8 := base64.StdEncoding.DecodeString(strings.Join(f[8:], ""))
		if err := firstErr(e1, e2, e3, e4, e5, e6, e7, e8); err != nil {
			return nil, err
		}
		b := append(u16b(int(cov)), byte(alg), byte(lab))
		b = append(b, u32b(uint32(ttl))...)
		b = append(b, u32b(exp)...)
		b = append(b, u32b(inc)...)
		b = append(b, u16b(int(tag))...)
		b = append(b, signer...)
		return append(b, sig...), nil
	case tNSEC:
		if err := need(1); err != nil {
			return nil, err
		}
		n, err := name(f[0])
		if err != nil {
			return nil, err
		}
		bm, err := typeBitmap(f[1:])
		return append(n, bm...), err
	case tNSEC3, tNSEC3P:
		if err := need(4); err != nil {
			return nil, err
		}
		ha, e1 := parseU(f[0], 255)
		fl, e2 := parseU(f[1], 255)
		it, e3 := parseU(f[2], 65535)
		var salt []byte
		var e4 error
		if f[3] != "-" {
			salt, e4 = hex.DecodeString(f[3])
		}
		if err := firstErr(e1, e2, e3, e4); err != nil {
			return nil, err
		}
		b := append([]byte{byte(ha), byte(fl)}, u16b(int(it))...)
		b = append(b, byte(len(salt)))
		b = append(b, salt...)
		if t == tNSEC3P {
			return b, nil
		}
		if err := need(5); err != nil {
			return nil, err
		}
		nx, err := b32hex.DecodeString(strings.ToUpper(f[4]))
		if err != nil {
			return nil, err
		}
		b = append(b, byte(len(nx)))
		b = append(b, nx...)
		bm, err := typeBitmap(f[5:])
		return append(b, bm...), err
	case 44, 52: // SSHFP (alg fp-type hex) / TLSA (usage selector mtype hex)
		n := 2
		if t == 52 {
			n = 3
		}
		if err := need(n + 1); err != nil {
			return nil, err
		}
		var b []byte
		for _, s := range f[:n] {
			v, err := parseU(s, 255)
			if err != nil {
				return nil, err
			}
			b = append(b, byte(v))
		}
		d, err := hex.DecodeString(strings.Join(f[n:], ""))
		return append(b, d...), err
	}
	return nil, fmt.Errorf("type %s not supported in text form (use \\# generic RDATA)", rrTypeName(t))
}

func firstErr(es ...error) error {
	for _, e := range es {
		if e != nil {
			return e
		}
	}
	return nil
}

// zoneLines joins parenthesised continuations and strips comments, returning
// logical lines with their starting line numbers.
func zoneLines(text string) ([]string, []int) {
	var out []string
	var nums []int
	var cur strings.Builder
	depth, start := 0, 0
	for i, raw := range strings.Split(text, "\n") {
		ln := raw
		// strip ; comments outside quotes
		inQ := false
		for j := 0; j < len(ln); j++ {
			if ln[j] == '\\' {
				j++
				continue
			}
			if ln[j] == '"' {
				inQ = !inQ
			}
			if ln[j] == ';' && !inQ {
				ln = ln[:j]
				break
			}
		}
		if depth == 0 {
			start = i + 1
			cur.Reset()
		}
		for _, c := range ln {
			switch c {
			case '(':
				depth++
				cur.WriteByte(' ')
			case ')':
				if depth > 0 {
					depth--
				}
				cur.WriteByte(' ')
			default:
				cur.WriteRune(c)
			}
		}
		if depth == 0 {
			s := strings.TrimRight(cur.String(), " \t\r")
			if strings.TrimSpace(s) != "" {
				out = append(out, s)
				nums = append(nums, start)
			}
		} else {
			cur.WriteByte(' ')
		}
	}
	return out, nums
}

// parseZoneText reads a zone file or dig output into RRs. Unsupported or
// malformed records are skipped and reported as warnings.
func parseZoneText(text, origin string) ([]RR, []string) {
	if origin == "" {
		origin = "."
	}
	origin = canonName(origin, ".")
	var rrs []RR
	var warns []string
	lines, nums := zoneLines(text)
	prevOwner := origin
	var defTTL uint32 = 3600
	for i, ln := range lines {
		f := zoneTokens(ln)
		if len(f) == 0 {
			continue
		}
		switch strings.ToUpper(f[0]) {
		case "$ORIGIN":
			if len(f) > 1 {
				origin = canonName(f[1], origin)
			}
			continue
		case "$TTL":
			if len(f) > 1 {
				if v, err := parseU(f[1], math.MaxUint32); err == nil {
					defTTL = uint32(v)
				}
			}
			continue
		case "$INCLUDE", "$GENERATE":
			warns = append(warns, fmt.Sprintf("line %d: %s not supported, skipped", nums[i], f[0]))
			continue
		}
		owner := prevOwner
		idx := 0
		if ln[0] != ' ' && ln[0] != '\t' {
			owner = canonName(f[0], origin)
			idx = 1
		}
		ttl, class := defTTL, uint16(1)
		var typ uint16
		ok := false
		for ; idx < len(f); idx++ {
			tok := strings.ToUpper(f[idx])
			if v, err := strconv.ParseUint(tok, 10, 32); err == nil {
				ttl = uint32(v)
				continue
			}
			if tok == "IN" {
				continue
			}
			if tok == "CH" || tok == "HS" || tok == "CS" {
				class = map[string]uint16{"CS": 2, "CH": 3, "HS": 4}[tok]
				continue
			}
			if t, known := rrTypeNum(tok); known {
				typ, ok = t, true
				idx++
				break
			}
			break
		}
		if !ok {
			warns = append(warns, fmt.Sprintf("line %d: no record type found, skipped", nums[i]))
			continue
		}
		prevOwner = owner
		if typ == 41 { // OPT pseudo-records in dig output
			continue
		}
		rd, err := rdataFromText(typ, f[idx:], origin)
		if err != nil {
			warns = append(warns, fmt.Sprintf("line %d: %s %s: %v", nums[i], owner, rrTypeName(typ), err))
			continue
		}
		rrs = append(rrs, RR{Owner: owner, Type: typ, Class: class, TTL: ttl, Rdata: rd, Src: nums[i]})
	}
	return dedupeRRs(rrs), warns
}

func dedupeRRs(rrs []RR) []RR {
	seen := map[string]bool{}
	var out []RR
	for _, r := range rrs {
		k := fmt.Sprintf("%s|%d|%d|%x", r.Owner, r.Type, r.Class, r.Rdata)
		if !seen[k] {
			seen[k] = true
			out = append(out, r)
		}
	}
	return out
}

// ---- wire → presentation (for display and --save) -------------------------

func rdataText(t uint16, b []byte) string {
	generic := fmt.Sprintf("\\# %d %s", len(b), strings.ToUpper(hex.EncodeToString(b)))
	nameOr := func(off int) (string, int, bool) {
		n, o, err := wireNameAt(b, off)
		return n, o, err == nil
	}
	switch t {
	case tA:
		if len(b) == 4 {
			return net.IP(b).String()
		}
	case tAAAA:
		if len(b) == 16 {
			return net.IP(b).String()
		}
	case tNS, tCNAME, tPTR, tDNAME:
		if n, _, ok := nameOr(0); ok {
			return n
		}
	case tMX:
		if len(b) > 2 {
			if n, _, ok := nameOr(2); ok {
				return fmt.Sprintf("%d %s", binary.BigEndian.Uint16(b), n)
			}
		}
	case tSRV:
		if len(b) > 6 {
			if n, _, ok := nameOr(6); ok {
				return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:]), binary.BigEndian.Uint16(b[4:]), n)
			}
		}
	case tSOA:
		m, o, ok := nameOr(0)
		r, o2, ok2 := nameOr(o)
		if ok && ok2 && len(b) == o2+20 {
			v := func(i int) uint32 { return binary.BigEndian.Uint32(b[o2+4*i:]) }
			return fmt.Sprintf("%s %s %d %d %d %d %d", m, r, v(0), v(1), v(2), v(3), v(4))
		}
	case tTXT:
		var parts []string
		for i := 0; i < len(b); {
			l := int(b[i])
			if i+1+l > len(b) {
				return generic
			}
			parts = append(parts, strconv.Quote(string(b[i+1:i+1+l])))
			i += 1 + l
		}
		return strings.Join(parts, " ")
	case tDS, tCDS:
		if len(b) >= 4 {
			return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(b), b[2], b[3], strings.ToUpper(hex.EncodeToString(b[4:])))
		}
	case tDNSKEY, tCDNSKEY:
		if len(b) >= 4 {
			return fmt.Sprintf("%d %d %d %s", binary.BigEndian.Uint16(b), b[2], b[3], base64.StdEncoding.EncodeToString(b[4:]))
		}
	case tRRSIG:
		if s, ok := parseRRSIG(".", b); ok {
			ts := func(v uint32) string { return time.Unix(int64(v), 0).UTC().Format("20060102150405") }
			return fmt.Sprintf("%s %d %d %d %s %s %d %s %s", rrTypeName(s.Covered), s.Algorithm, s.Labels, s.OrigTTL,
				ts(s.Expiration), ts(s.Inception), s.Tag, s.Signer, base64.StdEncoding.EncodeToString(s.Signature))
		}
	case tNSEC:
		if n, o, ok := nameOr(0); ok {
			return strings.TrimSpace(n + " " + strings.Join(bitmapTypes(b[o:]), " "))
		}
	case tNSEC3, tNSEC3P:
		if len(b) >= 5 {
			sl := int(b[4])
			if 5+sl <= len(b) {
				salt := "-"
				if sl > 0 {
					salt = strings.ToUpper(hex.EncodeToString(b[5 : 5+sl]))
				}
				head := fmt.Sprintf("%d %d %d %s", b[0], b[1], binary.BigEndian.Uint16(b[2:]), salt)
				if t == tNSEC3P {
					return head
				}
				o := 5 + sl
				if o < len(b) && o+1+int(b[o]) <= len(b) {
					nx := b32hex.EncodeToString(b[o+1 : o+1+int(b[o])])
					return strings.TrimSpace(head + " " + nx + " " + strings.Join(bitmapTypes(b[o+1+int(b[o]):]), " "))
				}
			}
		}
	}
	return generic
}

func rrText(r RR) string {
	return fmt.Sprintf("%s\t%d\tIN\t%s\t%s", r.Owner, r.TTL, rrTypeName(r.Type), rdataText(r.Type, r.Rdata))
}

// ---- typed views -----------------------------------------------------------

func parseDNSKEY(owner string, b []byte) (dnsKey, bool) {
	if len(b) < 4 {
		return dnsKey{}, false
	}
	k := dnsKey{Owner: owner, Flags: binary.BigEndian.Uint16(b), Protocol: b[2], Algorithm: b[3], Key: b[4:], Rdata: b}
	k.Tag = keyTag(b)
	return k, true
}

// keyTag implements RFC 4034 Appendix B (with the algorithm-1 special case).
func keyTag(rdata []byte) uint16 {
	if len(rdata) >= 4 && rdata[3] == 1 {
		if len(rdata) < 7 {
			return 0
		}
		return binary.BigEndian.Uint16(rdata[len(rdata)-3:])
	}
	var ac uint32
	for i, c := range rdata {
		if i&1 == 0 {
			ac += uint32(c) << 8
		} else {
			ac += uint32(c)
		}
	}
	ac += ac >> 16 & 0xffff
	return uint16(ac & 0xffff)
}

func parseDS(owner string, b []byte) (dsRec, bool) {
	if len(b) < 5 {
		return dsRec{}, false
	}
	return dsRec{Owner: owner, Tag: binary.BigEndian.Uint16(b), Algorithm: b[2], DigestType: b[3], Digest: b[4:]}, true
}

func parseRRSIG(owner string, b []byte) (rrsig, bool) {
	if len(b) < 19 {
		return rrsig{}, false
	}
	s := rrsig{Owner: owner, Covered: binary.BigEndian.Uint16(b), Algorithm: b[2], Labels: b[3],
		OrigTTL: binary.BigEndian.Uint32(b[4:]), Expiration: binary.BigEndian.Uint32(b[8:]),
		Inception: binary.BigEndian.Uint32(b[12:]), Tag: binary.BigEndian.Uint16(b[16:]), Rdata: b}
	n, o, err := wireNameAt(b, 18)
	if err != nil {
		return rrsig{}, false
	}
	s.Signer, s.Signature = strings.ToLower(n), b[o:]
	return s, true
}

// dsDigest computes the DS digest of key under digest type dt.
func dsDigest(k dnsKey, dt uint8) ([]byte, bool) {
	ow, err := nameWire(k.Owner)
	if err != nil {
		return nil, false
	}
	data := append(lowerASCII(ow), k.Rdata...)
	switch dt {
	case 1:
		h := sha1.Sum(data)
		return h[:], true
	case 2:
		h := sha256.Sum256(data)
		return h[:], true
	case 4:
		h := sha512.Sum384(data)
		return h[:], true
	}
	return nil, false
}

// ---- canonical form + signature verification -------------------------------

// canonRdata lowercases embedded domain names for the types listed in
// RFC 4034 §6.2 (as amended by RFC 6840 §5.1: NSEC's next name is excluded).
func canonRdata(t uint16, b []byte) []byte {
	lowerName := func(out []byte, off int) int {
		for off < len(out) {
			l := int(out[off])
			if l == 0 || l&0xc0 != 0 {
				return off + 1
			}
			for i := off + 1; i <= off+l && i < len(out); i++ {
				if out[i] >= 'A' && out[i] <= 'Z' {
					out[i] += 32
				}
			}
			off += 1 + l
		}
		return off
	}
	out := append([]byte{}, b...)
	switch t {
	case tNS, tCNAME, tPTR, tDNAME:
		lowerName(out, 0)
	case tMX:
		if len(out) > 2 {
			lowerName(out, 2)
		}
	case tSRV:
		if len(out) > 6 {
			lowerName(out, 6)
		}
	case tSOA:
		lowerName(out, lowerName(out, 0))
	case tRRSIG:
		if len(out) > 18 {
			lowerName(out, 18)
		}
	}
	return out
}
