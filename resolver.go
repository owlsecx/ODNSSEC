package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"strings"
	"time"
)

// ---- online fetch (optional) -------------------------------------------------

// resolverAddr picks --resolver, then /etc/resolv.conf, then 1.1.1.1.
func resolverAddr(flagv string) string {
	if flagv != "" {
		if _, _, err := net.SplitHostPort(flagv); err != nil {
			return net.JoinHostPort(flagv, "53")
		}
		return flagv
	}
	if b, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, ln := range strings.Split(string(b), "\n") {
			f := strings.Fields(ln)
			if len(f) >= 2 && f[0] == "nameserver" {
				return net.JoinHostPort(f[1], "53")
			}
		}
	}
	return "1.1.1.1:53"
}

func buildQuery(id uint16, name string, qtype uint16) ([]byte, error) {
	qn, err := nameWire(name)
	if err != nil {
		return nil, err
	}
	// RD + CD: the resolver recurses but does not filter bogus data, so the
	// offline validator sees exactly what an attacker or a broken zone serves.
	m := []byte{byte(id >> 8), byte(id), 0x01, 0x10, 0, 1, 0, 0, 0, 0, 0, 1}
	m = append(m, qn...)
	m = append(m, u16b(int(qtype))...)
	m = append(m, 0, 1)
	m = append(m, 0, 0, 41, 0x10, 0x00, 0, 0, 0x80, 0x00, 0, 0) // OPT: 4096, DO=1
	return m, nil
}

// readMsgName reads a possibly compressed name from a DNS message and returns
// it as uncompressed wire bytes.
func readMsgName(msg []byte, off int) ([]byte, int, error) {
	var out []byte
	end, jumps := -1, 0
	for {
		if off >= len(msg) {
			return nil, 0, errors.New("truncated name")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			out = append(out, 0)
			if end < 0 {
				end = off + 1
			}
			return out, end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(msg) || jumps > 32 {
				return nil, 0, errors.New("bad compression pointer")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3fff)
			jumps++
		default:
			if off+1+l > len(msg) {
				return nil, 0, errors.New("truncated label")
			}
			out = append(out, msg[off:off+1+l]...)
			off += 1 + l
		}
	}
}

// parseMsg extracts the answer and authority RRs of a response, decompressing
// names embedded in RDATA so every RR is canonical-ready.
func parseMsg(msg []byte) ([]RR, int, bool, error) {
	if len(msg) < 12 {
		return nil, 0, false, errors.New("short response")
	}
	tc := msg[2]&0x02 != 0
	rcode := int(msg[3] & 0x0f)
	qd, an, ns := int(binary.BigEndian.Uint16(msg[4:])), int(binary.BigEndian.Uint16(msg[6:])), int(binary.BigEndian.Uint16(msg[8:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, o, err := readMsgName(msg, off)
		if err != nil {
			return nil, rcode, tc, err
		}
		off = o + 4
	}
	var out []RR
	for i := 0; i < an+ns; i++ {
		nw, o, err := readMsgName(msg, off)
		if err != nil {
			return out, rcode, tc, err
		}
		if o+10 > len(msg) {
			return out, rcode, tc, errors.New("truncated RR")
		}
		t := binary.BigEndian.Uint16(msg[o:])
		cl := binary.BigEndian.Uint16(msg[o+2:])
		ttl := binary.BigEndian.Uint32(msg[o+4:])
		rl := int(binary.BigEndian.Uint16(msg[o+8:]))
		rs := o + 10
		if rs+rl > len(msg) {
			return out, rcode, tc, errors.New("truncated RDATA")
		}
		rd := append([]byte{}, msg[rs:rs+rl]...)
		decomp := func(prefix int, names int) {
			b := append([]byte{}, msg[rs:rs+prefix]...)
			p := rs + prefix
			for k := 0; k < names; k++ {
				n, np, err := readMsgName(msg, p)
				if err != nil {
					return
				}
				b = append(b, n...)
				p = np
			}
			b = append(b, msg[p:rs+rl]...)
			rd = b
		}
		switch t {
		case tNS, tCNAME, tPTR, tDNAME:
			decomp(0, 1)
		case tMX:
			decomp(2, 1)
		case tSOA:
			decomp(0, 2)
		}
		owner, _, _ := wireNameAt(nw, 0)
		out = append(out, RR{Owner: strings.ToLower(owner), Type: t, Class: cl, TTL: ttl, Rdata: rd})
		off = rs + rl
	}
	return out, rcode, tc, nil
}

func exchange(server, name string, qtype uint16) ([]RR, int, error) {
	id := uint16(rand.Intn(65536))
	q, err := buildQuery(id, name, qtype)
	if err != nil {
		return nil, 0, err
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		c, err := net.DialTimeout("udp", server, 4*time.Second)
		if err != nil {
			return nil, 0, err
		}
		c.SetDeadline(time.Now().Add(4 * time.Second))
		c.Write(q)
		buf := make([]byte, 65535)
		n, err := c.Read(buf)
		c.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if n < 2 || binary.BigEndian.Uint16(buf) != id {
			lastErr = errors.New("mismatched response id")
			continue
		}
		rrs, rc, tc, err := parseMsg(buf[:n])
		if !tc {
			return rrs, rc, err
		}
		// truncated: retry over TCP
		tcp, err := net.DialTimeout("tcp", server, 6*time.Second)
		if err != nil {
			return nil, 0, err
		}
		tcp.SetDeadline(time.Now().Add(8 * time.Second))
		tcp.Write(append(u16b(len(q)), q...))
		lb := make([]byte, 2)
		if _, err := io.ReadFull(tcp, lb); err != nil {
			tcp.Close()
			return nil, 0, err
		}
		resp := make([]byte, binary.BigEndian.Uint16(lb))
		_, err = io.ReadFull(tcp, resp)
		tcp.Close()
		if err != nil {
			return nil, 0, err
		}
		rrs, rc, _, err = parseMsg(resp)
		return rrs, rc, err
	}
	return nil, 0, lastErr
}

// fetchChain queries DNSKEY and DS for every ancestor of name (root first)
// plus the requested RRset, returning everything needed to validate offline.
func fetchChain(name string, qtype uint16, server string, progress func(string)) ([]RR, []string) {
	name = canonName(name, ".")
	var chain []string
	for n := name; n != ""; n = parentName(n) {
		chain = append([]string{n}, chain...)
		if n == "." {
			break
		}
	}
	var all []RR
	var warns []string
	ask := func(n string, t uint16) {
		progress(fmt.Sprintf("%s %s", n, rrTypeName(t)))
		rrs, rc, err := exchange(server, n, t)
		if err != nil {
			warns = append(warns, fmt.Sprintf("%s %s: %v", n, rrTypeName(t), err))
			return
		}
		if rc != 0 && rc != 3 {
			warns = append(warns, fmt.Sprintf("%s %s: rcode %d", n, rrTypeName(t), rc))
		}
		keep := func(tt uint16) bool {
			return tt == tDNSKEY || tt == tDS || tt == tNSEC || tt == tNSEC3 || tt == t
		}
		for _, r := range rrs {
			if r.Type == tRRSIG {
				if len(r.Rdata) >= 2 && keep(binary.BigEndian.Uint16(r.Rdata)) {
					all = append(all, r)
				}
			} else if keep(r.Type) {
				all = append(all, r)
			}
		}
	}
	for _, n := range chain {
		if n != "." {
			ask(n, tDS)
		}
		ask(n, tDNSKEY)
	}
	if qtype != tDNSKEY && qtype != tDS {
		ask(name, qtype)
	}
	all = dedupeRRs(all)
	sigs := 0
	for _, r := range all {
		if r.Type == tRRSIG {
			sigs++
		}
	}
	if sigs == 0 && len(all) > 0 {
		warns = append(warns, "the resolver returned no RRSIGs — it may strip DNSSEC data; try --resolver 1.1.1.1 or 9.9.9.9")
	}
	return all, warns
}
