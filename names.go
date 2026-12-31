package main

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---- names -----------------------------------------------------------------

// splitLabels splits a presentation-format name into raw labels, decoding
// \DDD and \X escapes. The root name yields no labels.
func splitLabels(n string) ([][]byte, error) {
	if n == "." || n == "" {
		return nil, nil
	}
	var labels [][]byte
	var cur []byte
	for i := 0; i < len(n); i++ {
		c := n[i]
		switch {
		case c == '\\' && isDigit3(n[i+1:]):
			v, _ := strconv.Atoi(n[i+1 : i+4])
			if v > 255 {
				return nil, fmt.Errorf("bad escape in %q", n)
			}
			cur = append(cur, byte(v))
			i += 3
		case c == '\\' && i+1 < len(n):
			cur = append(cur, n[i+1])
			i++
		case c == '.':
			if len(cur) == 0 && i != len(n)-1 {
				return nil, fmt.Errorf("empty label in %q", n)
			}
			if len(cur) > 0 {
				labels = append(labels, cur)
			}
			cur = nil
		default:
			cur = append(cur, c)
		}
	}
	if len(cur) > 0 {
		labels = append(labels, cur)
	}
	for _, l := range labels {
		if len(l) > 63 {
			return nil, fmt.Errorf("label too long in %q", n)
		}
	}
	return labels, nil
}

func isDigit3(s string) bool {
	return len(s) >= 3 && s[0] >= '0' && s[0] <= '9' && s[1] >= '0' && s[1] <= '9' && s[2] >= '0' && s[2] <= '9'
}

func lowerASCII(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		out[i] = c
	}
	return out
}

// nameWire encodes a presentation name (absolute) to uncompressed wire form.
func nameWire(n string) ([]byte, error) {
	labels, err := splitLabels(n)
	if err != nil {
		return nil, err
	}
	var b []byte
	for _, l := range labels {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0)
	if len(b) > 255 {
		return nil, fmt.Errorf("name too long: %q", n)
	}
	return b, nil
}

// labelText renders one raw label with presentation escapes.
func labelText(l []byte) string {
	var sb strings.Builder
	for _, c := range l {
		switch {
		case c == '.' || c == '\\' || c == '"' || c == '(' || c == ')' || c == ';' || c == '@' || c == '$':
			sb.WriteByte('\\')
			sb.WriteByte(c)
		case c < 0x21 || c > 0x7e:
			sb.WriteString(fmt.Sprintf("\\%03d", c))
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// wireNameAt reads an uncompressed wire name at b[off:], returning the
// presentation form and the offset just past it.
func wireNameAt(b []byte, off int) (string, int, error) {
	var parts []string
	for {
		if off >= len(b) {
			return "", 0, errors.New("truncated name")
		}
		l := int(b[off])
		if l&0xc0 != 0 {
			return "", 0, errors.New("compressed name in RDATA")
		}
		off++
		if l == 0 {
			break
		}
		if off+l > len(b) {
			return "", 0, errors.New("truncated label")
		}
		parts = append(parts, labelText(b[off:off+l]))
		off += l
	}
	if len(parts) == 0 {
		return ".", off, nil
	}
	return strings.Join(parts, ".") + ".", off, nil
}

// canonName lowercases and makes a name absolute relative to origin.
func canonName(n, origin string) string {
	switch {
	case n == "@":
		n = origin
	case n == ".":
	case !strings.HasSuffix(n, ".") || strings.HasSuffix(n, "\\."):
		if origin == "." || origin == "" {
			n += "."
		} else {
			n += "." + origin
		}
	}
	return strings.ToLower(n)
}

// absName makes a name absolute relative to origin without changing case.
func absName(n, origin string) string {
	switch {
	case n == "@":
		return origin
	case n == ".":
		return n
	case !strings.HasSuffix(n, ".") || strings.HasSuffix(n, "\\."):
		if origin == "." || origin == "" {
			return n + "."
		}
		return n + "." + origin
	}
	return n
}

func labelCount(n string) int {
	l, _ := splitLabels(n)
	c := len(l)
	if c > 0 && string(l[0]) == "*" {
		c--
	}
	return c
}

// parentName drops the leftmost label ("a.b." → "b.", "b." → ".").
func parentName(n string) string {
	if n == "." {
		return ""
	}
	l, _ := splitLabels(n)
	if len(l) <= 1 {
		return "."
	}
	var parts []string
	for _, x := range l[1:] {
		parts = append(parts, labelText(x))
	}
	return strings.ToLower(strings.Join(parts, ".") + ".")
}

func isSubdomain(child, parent string) bool {
	if parent == "." {
		return true
	}
	return child == parent || strings.HasSuffix(child, "."+parent)
}

// ---- presentation → wire ---------------------------------------------------

// zoneTokens tokenises one logical record line, honouring quotes.
func zoneTokens(s string) []string {
	var out []string
	var cur strings.Builder
	inQ, have := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			cur.WriteByte(c)
			cur.WriteByte(s[i+1])
			i++
			have = true
		case c == '"':
			inQ = !inQ
			have = true
		case !inQ && (c == ' ' || c == '\t'):
			if have {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteByte(c)
			have = true
		}
	}
	if have {
		out = append(out, cur.String())
	}
	return out
}

// charString decodes escapes in a TXT/CAA token into raw bytes.
func charString(t string) []byte {
	var b []byte
	for i := 0; i < len(t); i++ {
		if t[i] == '\\' && i+1 < len(t) {
			if isDigit3(t[i+1:]) {
				v, _ := strconv.Atoi(t[i+1 : i+4])
				b = append(b, byte(v))
				i += 3
				continue
			}
			b = append(b, t[i+1])
			i++
			continue
		}
		b = append(b, t[i])
	}
	return b
}

func u16b(v int) []byte { return []byte{byte(v >> 8), byte(v)} }

func u32b(v uint32) []byte {
	return []byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}
}

func parseU(s string, max uint64) (uint64, error) {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v > max {
		return 0, fmt.Errorf("bad number %q", s)
	}
	return v, nil
}

// parseSigTime accepts YYYYMMDDHHmmSS or a decimal epoch (RFC 4034 §3.2).
func parseSigTime(s string) (uint32, error) {
	if len(s) == 14 {
		t, err := time.Parse("20060102150405", s)
		if err != nil {
			return 0, err
		}
		return uint32(t.Unix()), nil
	}
	v, err := parseU(s, math.MaxUint32)
	return uint32(v), err
}

// typeBitmap encodes the NSEC/NSEC3 type bit maps field.
func typeBitmap(tokens []string) ([]byte, error) {
	var ts []int
	for _, t := range tokens {
		n, ok := rrTypeNum(t)
		if !ok {
			return nil, fmt.Errorf("unknown type %q in bitmap", t)
		}
		ts = append(ts, int(n))
	}
	sort.Ints(ts)
	var out []byte
	for i := 0; i < len(ts); {
		win := ts[i] >> 8
		var bm [32]byte
		maxb := 0
		for ; i < len(ts) && ts[i]>>8 == win; i++ {
			lo := ts[i] & 0xff
			bm[lo/8] |= 0x80 >> uint(lo%8)
			if lo/8+1 > maxb {
				maxb = lo/8 + 1
			}
		}
		out = append(out, byte(win), byte(maxb))
		out = append(out, bm[:maxb]...)
	}
	return out, nil
}

func bitmapTypes(b []byte) []string {
	var out []string
	for i := 0; i+2 <= len(b); {
		win, l := int(b[i]), int(b[i+1])
		i += 2
		if i+l > len(b) {
			break
		}
		for j := 0; j < l; j++ {
			for k := 0; k < 8; k++ {
				if b[i+j]&(0x80>>uint(k)) != 0 {
					out = append(out, rrTypeName(uint16(win<<8|j*8+k)))
				}
			}
		}
		i += l
	}
	return out
}
