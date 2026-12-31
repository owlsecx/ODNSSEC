package main

import (
	"strings"
)

// ---------------------------------------------------------------------------
// MITRE ATT&CK technique descriptions (curated subset used by OWL tools).
// ---------------------------------------------------------------------------
var attckDB = map[string]string{
	"T1557":     "Adversary-in-the-Middle",
	"T1584.002": "Compromise Infrastructure: DNS Server",
	"T1590.002": "Gather Victim Network Information: DNS",
	"T1600":     "Weaken Encryption",
}

func attckName(id string) string {
	if n, ok := attckDB[id]; ok {
		return n
	}
	return id
}

func attckTag(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	var parts []string
	for _, id := range ids {
		parts = append(parts, id+" ("+attckName(id)+")")
	}
	return strings.Join(parts, ", ")
}
