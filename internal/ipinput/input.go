// Package ipinput extracts IP addresses from submitted text.
package ipinput

import (
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// defanged matches the separators of a defanged IP, such as "1[.]2[.]3[.]4" or "2001[:]db8[:][:]1".
var defanged = regexp.MustCompile(`(?i)[\[({](\.|dot|:)[\])}]`)

// Parse reads IPs from runs of hex digits, dots and colons. The browser mirrors it in static/ipinput.js.
func Parse(raw string) []netip.Addr {
	raw = defanged.ReplaceAllStringFunc(raw, refang)
	ips := []netip.Addr{}
	for start := 0; start < len(raw); {
		if !isCandidate(raw[start]) {
			start++
			continue
		}

		end := start + 1
		for end < len(raw) && isCandidate(raw[end]) {
			end++
		}
		prev, _ := utf8.DecodeLastRuneInString(raw[:start])
		ips = appendRunIPs(ips, raw[start:end], unicode.IsLetter(prev))
		start = end
	}

	return ips
}

// appendRunIPs reads a run as one address. A run glued to a word starts after its first colon
// ("src:2001:db8::1"). Dots around it end a sentence ("1.2.3.4."), and a single trailing colon ends a phrase
// ("2001:db8::1: refused"). Otherwise each IPv4 between colons counts, as with a port ("1.2.3.4:443").
func appendRunIPs(ips []netip.Addr, run string, gluedToWord bool) []netip.Addr {
	if _, afterLabel, found := strings.Cut(run, ":"); gluedToWord && found {
		run = afterLabel
	}
	run = strings.Trim(run, ".")

	if addr, err := netip.ParseAddr(run); err == nil {
		return append(ips, addr)
	}
	if strings.HasSuffix(run, ":") && !strings.HasSuffix(run, "::") {
		if addr, err := netip.ParseAddr(run[:len(run)-1]); err == nil {
			return append(ips, addr)
		}
	}
	for part := range strings.SplitSeq(run, ":") {
		if addr, err := netip.ParseAddr(part); err == nil {
			ips = append(ips, addr)
		}
	}

	return ips
}

func refang(separator string) string {
	if separator[1] == ':' {
		return ":"
	}
	return "."
}

func isCandidate(c byte) bool {
	return c == '.' || c == ':' || c >= '0' && c <= '9' ||
		c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}
