package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"math"
	"math/big"
	"sort"
	"strings"
)

type verifyResult int

const (
	vOK verifyResult = iota
	vBad
	vUnsupported
	vWeak
)

// signedData builds the RRSIG signing input (RFC 4034 §3.1.8.1) for an RRset.
func signedData(s rrsig, set []RR) ([]byte, error) {
	sn, err := nameWire(s.Signer)
	if err != nil {
		return nil, err
	}
	var b []byte
	b = append(b, s.Rdata[:18]...)
	b = append(b, lowerASCII(sn)...)
	owner := set[0].Owner
	if lc := labelCount(owner); int(s.Labels) < lc { // wildcard expansion
		l, _ := splitLabels(owner)
		keep := l[len(l)-int(s.Labels):]
		var parts []string
		for _, x := range keep {
			parts = append(parts, labelText(x))
		}
		owner = "*." + strings.Join(parts, ".") + "."
		if s.Labels == 0 {
			owner = "*."
		}
	}
	ow, err := nameWire(owner)
	if err != nil {
		return nil, err
	}
	ow = lowerASCII(ow)
	rds := make([][]byte, 0, len(set))
	seen := map[string]bool{}
	for _, r := range set {
		c := canonRdata(r.Type, r.Rdata)
		if !seen[string(c)] {
			seen[string(c)] = true
			rds = append(rds, c)
		}
	}
	sort.Slice(rds, func(i, j int) bool { return bytes.Compare(rds[i], rds[j]) < 0 })
	for _, rd := range rds {
		b = append(b, ow...)
		b = append(b, u16b(int(set[0].Type))...)
		b = append(b, u16b(int(set[0].Class))...)
		b = append(b, u32b(s.OrigTTL)...)
		b = append(b, u16b(len(rd))...)
		b = append(b, rd...)
	}
	return b, nil
}

func rsaKey(k []byte) (*rsa.PublicKey, bool) {
	if len(k) < 3 {
		return nil, false
	}
	el, off := int(k[0]), 1
	if el == 0 {
		el, off = int(binary.BigEndian.Uint16(k[1:3])), 3
	}
	if off+el >= len(k) || el > 8 {
		return nil, false
	}
	e := new(big.Int).SetBytes(k[off : off+el])
	if !e.IsInt64() || e.Int64() > math.MaxInt32 || e.Int64() < 3 {
		return nil, false
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(k[off+el:]), E: int(e.Int64())}, true
}

// rsaBits returns the modulus size of an RSA DNSKEY (0 when not RSA).
func rsaBits(k dnsKey) int {
	switch k.Algorithm {
	case 1, 5, 7, 8, 10:
		if pk, ok := rsaKey(k.Key); ok {
			return pk.N.BitLen()
		}
	}
	return 0
}

// verifySig checks one RRSIG over data with the given key.
func verifySig(k dnsKey, s rrsig, data []byte) verifyResult {
	switch k.Algorithm {
	case 5, 7, 8, 10:
		pk, ok := rsaKey(k.Key)
		if !ok {
			return vBad
		}
		if pk.N.BitLen() < 1024 {
			return vWeak
		}
		var h crypto.Hash
		var sum []byte
		switch k.Algorithm {
		case 5, 7:
			x := sha1.Sum(data)
			h, sum = crypto.SHA1, x[:]
		case 8:
			x := sha256.Sum256(data)
			h, sum = crypto.SHA256, x[:]
		default:
			x := sha512.Sum512(data)
			h, sum = crypto.SHA512, x[:]
		}
		if rsa.VerifyPKCS1v15(pk, h, sum, s.Signature) == nil {
			return vOK
		}
		return vBad
	case 13, 14:
		curve, n := elliptic.P256(), 32
		var sum []byte
		if k.Algorithm == 14 {
			curve, n = elliptic.P384(), 48
			x := sha512.Sum384(data)
			sum = x[:]
		} else {
			x := sha256.Sum256(data)
			sum = x[:]
		}
		if len(k.Key) != 2*n || len(s.Signature) != 2*n {
			return vBad
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(k.Key[:n]), Y: new(big.Int).SetBytes(k.Key[n:])}
		if ecdsa.Verify(pub, sum, new(big.Int).SetBytes(s.Signature[:n]), new(big.Int).SetBytes(s.Signature[n:])) {
			return vOK
		}
		return vBad
	case 15:
		if len(k.Key) != ed25519.PublicKeySize {
			return vBad
		}
		if ed25519.Verify(ed25519.PublicKey(k.Key), data, s.Signature) {
			return vOK
		}
		return vBad
	}
	return vUnsupported
}
