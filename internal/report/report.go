// Package report shapes dataset results for display.
package report

import (
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bohdansavastieiev/open-ip-lookup/internal/dataset"
	"github.com/bohdansavastieiev/open-ip-lookup/internal/ipinput"
)

const MaxIPs = 500

type Report struct {
	Stats   Stats   `json:"stats"`
	Entries []Entry `json:"entries"`
}

type Stats struct {
	Total    int `json:"total"`
	Unique   int `json:"unique"`
	Reported int `json:"reported"`
}

type Entry struct {
	IPInfo
	Occurrences int `json:"occurrences"`
}

type IPInfo struct {
	IP          string      `json:"ip"`
	IsIPv6      bool        `json:"isIpv6"`
	Kind        string      `json:"kind"`
	Flags       []string    `json:"flags"`
	SpecialUse  *SpecialUse `json:"specialUse,omitempty"`
	Geo         *Geo        `json:"geo,omitempty"`
	ASN         *ASN        `json:"asn,omitempty"`
	Cloud       *Cloud      `json:"cloud,omitempty"`
	VPNProvider string      `json:"vpnProvider,omitempty"`
	Scanner     string      `json:"scanner,omitempty"`
	Crawler     string      `json:"crawler,omitempty"`
	HighRisk    []string    `json:"highRisk,omitempty"`

	PublicProxyLastSeen string `json:"publicProxyLastSeen,omitempty"`
}

type SpecialUse struct {
	Name string `json:"name"`
	RFC  string `json:"rfc"`
}

type Geo struct {
	City        string  `json:"city,omitempty"`
	Country     string  `json:"country,omitempty"`
	CountryISO  string  `json:"countryIso,omitempty"`
	Region      string  `json:"region,omitempty"`
	HasLocation bool    `json:"hasLocation"`
	Latitude    float64 `json:"latitude,omitempty"`
	Longitude   float64 `json:"longitude,omitempty"`
	Timezone    string  `json:"timezone,omitempty"`
}

type ASN struct {
	Number         uint32   `json:"number"`
	Organization   string   `json:"organization,omitempty"`
	RegistryHandle string   `json:"registryHandle,omitempty"`
	Country        string   `json:"country,omitempty"`
	Category       string   `json:"category,omitempty"`
	NetworkRole    string   `json:"networkRole,omitempty"`
	Domain         string   `json:"domain,omitempty"`
	Network        *Network `json:"network,omitempty"`
}

type Network struct {
	Prefix  string `json:"prefix"`
	FirstIP string `json:"firstIp"`
	LastIP  string `json:"lastIp"`
}

type Cloud struct {
	Provider string `json:"provider"`
	Service  string `json:"service,omitempty"`
	Region   string `json:"region,omitempty"`
}

func Get(raw string, ds *dataset.Dataset) *Report {
	ips := ipinput.Parse(raw)
	unique := dedup(ips)
	counts := countOccurrences(ips)

	reported := min(len(unique), MaxIPs)

	entries := make([]Entry, 0, reported)
	for _, ip := range unique[:reported] {
		entries = append(entries, buildEntry(ip, counts[ip], ds.Lookup(ip)))
	}

	return &Report{
		Stats: Stats{
			Total:    len(ips),
			Unique:   len(unique),
			Reported: reported,
		},
		Entries: entries,
	}
}

func InfoForIP(ip netip.Addr, ds *dataset.Dataset) IPInfo {
	return buildIPInfo(ip, ds.Lookup(ip))
}

func buildEntry(ip netip.Addr, occurrences int, r dataset.IPResult) Entry {
	return Entry{
		IPInfo:      buildIPInfo(ip, r),
		Occurrences: occurrences,
	}
}

func buildIPInfo(ip netip.Addr, r dataset.IPResult) IPInfo {
	e := IPInfo{
		IP:     ip.String(),
		IsIPv6: ip.Is6(),
		Kind:   r.Kind.Label(),
	}
	if r.Kind == dataset.IPKindRoutable {
		e.Flags = flagLabels(r.Flags)
	}

	if r.SpecialUse != nil {
		e.SpecialUse = &SpecialUse{
			Name: r.SpecialUse.Name,
			RFC:  r.SpecialUse.RFC,
		}
	}

	if hasGeo(r.Geo) {
		e.Geo = &Geo{
			City:        r.Geo.City,
			Country:     r.Geo.Country,
			CountryISO:  r.Geo.CountryISO,
			Region:      r.Geo.Region,
			HasLocation: r.Geo.Latitude != 0 || r.Geo.Longitude != 0,
			Latitude:    r.Geo.Latitude,
			Longitude:   r.Geo.Longitude,
			Timezone:    r.Geo.Timezone,
		}
	}

	if r.ASN != nil && r.ASN.ASN != 0 {
		e.ASN = &ASN{
			Number:         uint32(r.ASN.ASN),
			Organization:   asnOrganization(r.ASN),
			RegistryHandle: asnRegistryHandle(r.ASN),
			Country:        r.ASN.Country,
			Category:       humanize(r.ASN.Category),
			NetworkRole:    humanize(r.ASN.NetworkRole),
			Domain:         r.ASN.Domain,
			Network:        networkInfo(r.ASN.Network),
		}
	}

	if r.Cloud != nil {
		e.Cloud = &Cloud{
			Provider: r.Cloud.Provider,
			Service:  r.Cloud.Service,
			Region:   r.Cloud.Region,
		}
	}

	e.VPNProvider = r.VPNProvider
	e.Scanner = r.Scanner
	e.Crawler = r.Crawler
	e.HighRisk = highRiskReasons(r)
	if !r.PublicProxyLastSeen.IsZero() {
		e.PublicProxyLastSeen = r.PublicProxyLastSeen.UTC().Format("2006-01-02")
	}

	return e
}

func highRiskReasons(r dataset.IPResult) []string {
	if r.HighRisk == nil {
		return nil
	}

	var reasons []string
	if r.HighRisk.Subnet.IsValid() {
		reasons = append(reasons, "Hijacked or abusive subnet ("+r.HighRisk.Subnet.String()+")")
	}
	if r.HighRisk.ASNDROP {
		reasons = append(reasons, "Hijacked or abusive ASN (AS"+strconv.FormatUint(uint64(r.ASN.ASN), 10)+")")
	} else if r.HighRisk.ASN {
		reasons = append(reasons, "High-risk ASN (AS"+strconv.FormatUint(uint64(r.ASN.ASN), 10)+")")
	}
	if !r.HighRisk.CINSArmyLastSeen.IsZero() {
		lastSeen := r.HighRisk.CINSArmyLastSeen.UTC().Format("2006-01-02")
		reasons = append(reasons, "Recent malicious activity (last seen "+lastSeen+")")
	}
	return reasons
}

func flagLabels(flags []dataset.IPFlag) []string {
	result := make([]string, 0, len(flags))
	for _, f := range flags {
		label := f.Label()
		if label == "" {
			continue
		}
		result = append(result, label)
	}
	return result
}

func hasGeo(g *dataset.GeoInfo) bool {
	return g != nil && (g.City != "" || g.Country != "" || g.CountryISO != "" ||
		g.Region != "" || g.Timezone != "" || g.Latitude != 0 || g.Longitude != 0)
}

func asnOrganization(a *dataset.ASNInfo) string {
	if a.Description != "" {
		return a.Description
	}
	return a.Handle
}

func asnRegistryHandle(a *dataset.ASNInfo) string {
	if a.Description == "" {
		return ""
	}
	return a.Handle
}

func networkInfo(prefix netip.Prefix) *Network {
	if !prefix.IsValid() {
		return nil
	}

	prefix = prefix.Masked()
	return &Network{
		Prefix:  prefix.String(),
		FirstIP: prefix.Addr().String(),
		LastIP:  lastIP(prefix).String(),
	}
}

func lastIP(prefix netip.Prefix) netip.Addr {
	addr := prefix.Addr()
	if addr.Is4() {
		return lastIPv4(addr, prefix.Bits())
	}
	return lastIPv6(addr, prefix.Bits())
}

func lastIPv4(addr netip.Addr, prefixBits int) netip.Addr {
	b := addr.As4()
	for bit := prefixBits; bit < 32; bit++ {
		b[bit/8] |= 1 << (7 - bit%8)
	}
	return netip.AddrFrom4(b)
}

func lastIPv6(addr netip.Addr, prefixBits int) netip.Addr {
	b := addr.As16()
	for bit := prefixBits; bit < 128; bit++ {
		b[bit/8] |= 1 << (7 - bit%8)
	}
	return netip.AddrFrom16(b)
}

func dedup(ips []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(ips))
	result := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if _, ok := seen[ip]; !ok {
			seen[ip] = struct{}{}
			result = append(result, ip)
		}
	}
	return result
}

func countOccurrences(ips []netip.Addr) map[netip.Addr]int {
	result := make(map[netip.Addr]int, len(ips))
	for _, ip := range ips {
		result[ip]++
	}
	return result
}

func humanize(s string) string {
	if s == "" {
		return s
	}

	s = strings.ReplaceAll(s, "_", " ")
	var buf strings.Builder
	for i, r := range s {
		if i > 0 && unicode.IsLetter(rune(s[i-1])) && unicode.IsDigit(r) {
			buf.WriteRune(' ')
		}
		buf.WriteRune(r)
	}

	s = buf.String()
	words := strings.Split(s, " ")
	for i, w := range words {
		if len(w) == 0 {
			continue
		}
		r, size := utf8.DecodeRuneInString(w)
		words[i] = string(unicode.ToUpper(r)) + w[size:]
	}
	s = strings.Join(words, " ")

	s = strings.ReplaceAll(s, "Isp", "ISP")

	return s
}
