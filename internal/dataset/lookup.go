package dataset

import (
	"net/netip"
	"time"

	"github.com/oschwald/geoip2-golang/v2"
)

type IPResult struct {
	IP    netip.Addr
	Kind  IPKind
	Flags []IPFlag

	SpecialUse  *SpecialUseInfo
	Cloud       *CloudInfo
	ASN         *ASNInfo
	Geo         *GeoInfo
	VPNProvider string
	Scanner     string
	Crawler     string
	HighRisk    *HighRiskInfo

	// PublicProxyLastSeen is the UTC day the IP was last listed as a public proxy exit address.
	PublicProxyLastSeen time.Time
}

// HighRiskInfo tells why an IP is high risk: Subnet is the matched Spamhaus DROP prefix, if any, ASN
// reports that the IP's ASN is listed as high risk, and CINSArmyLastSeen is the UTC day CINS Army last
// listed the IP.
type HighRiskInfo struct {
	Subnet           netip.Prefix
	ASNDROP          bool
	ASN              bool
	CINSArmyLastSeen time.Time
}

type SpecialUseInfo struct {
	Name string
	RFC  string
}

type CloudInfo struct {
	Provider string
	Service  string
	Region   string
}

type ASNInfo struct {
	ASN         ASN
	Handle      string
	Description string
	Country     string
	CountryISO  string
	Category    string
	NetworkRole string
	Domain      string
	Network     netip.Prefix
}

type GeoInfo struct {
	City       string
	Country    string
	CountryISO string
	Region     string
	Latitude   float64
	Longitude  float64
	Timezone   string
}

func (d *Dataset) Lookup(ip netip.Addr) IPResult {
	result := IPResult{IP: ip}

	if entryIndex, ok := d.bogons.Lookup(ip); ok {
		entry := d.bogonEntries[entryIndex]
		result.Kind = entry.kind
		if entry.iana != nil {
			result.SpecialUse = &SpecialUseInfo{
				Name: entry.iana.name,
				RFC:  entry.iana.rfc,
			}
		}
		return result
	}
	result.Kind = IPKindRoutable

	var allFlags IPFlag
	var possibleDatacenter bool

	pfx := netip.PrefixFrom(ip, ip.BitLen())
	for prefix, entryIndex := range d.prefixes.Supernets(pfx) {
		entry := d.prefixEntries[entryIndex]
		allFlags |= entry.flags

		if result.Cloud == nil && entry.cloudProviderIndex != 0 {
			cloud := d.cloudProviders[entry.cloudProviderIndex-1]
			result.Cloud = &CloudInfo{
				Provider: cloud.provider,
				Service:  cloud.service,
				Region:   cloud.region,
			}
		}

		if result.VPNProvider == "" && entry.vpnProviderIndex != 0 {
			result.VPNProvider = d.vpnProviders[entry.vpnProviderIndex-1]
		}

		if entry.scannerIndex != 0 {
			result.Scanner = mergeNames(result.Scanner, d.scanners[entry.scannerIndex-1])
		}

		if entry.crawlerIndex != 0 {
			result.Crawler = mergeNames(result.Crawler, d.crawlers[entry.crawlerIndex-1])
		}

		if result.ASN == nil && entry.asn.valid() {
			result.ASN = &ASNInfo{
				ASN:     entry.asn,
				Network: prefix,
			}
			d.mergeASNInfo(result.ASN, &allFlags, &possibleDatacenter)
		}
	}

	if entryIndex, ok := d.ips[ip]; ok {
		ipEntry := d.ipEntries[entryIndex]
		allFlags |= ipEntry.flags

		if ipEntry.vpnProviderIndex != 0 {
			result.VPNProvider = d.vpnProviders[ipEntry.vpnProviderIndex-1]
		}
	}

	if lastSeen, ok := d.publicProxyLastSeen[ip]; ok {
		ageDays := utcDayDiff(utcDay(d.now()), lastSeen)
		switch {
		case ageDays >= 0 && ageDays <= publicProxyHighConfMaxDays:
			allFlags |= IPFlagProxyHighConf
			result.PublicProxyLastSeen = lastSeen
		case ageDays > publicProxyHighConfMaxDays && ageDays <= publicProxyRetentionDays:
			allFlags |= IPFlagProxyLowConf
			result.PublicProxyLastSeen = lastSeen
		}
	}

	if d.asnReader != nil && shouldLookupMaxMindASN(result.ASN, allFlags, possibleDatacenter) {
		asnRecord, err := d.asnReader.ASN(ip)
		if err == nil && asnRecord.AutonomousSystemNumber != 0 {
			if hasPossibleDatacenterKeywords("", asnRecord.AutonomousSystemOrganization) {
				possibleDatacenter = true
			}
			if result.ASN == nil {
				result.ASN = &ASNInfo{
					ASN:     ASN(safeUint32(asnRecord.AutonomousSystemNumber)),
					Network: asnRecord.Network,
					Handle:  asnRecord.AutonomousSystemOrganization,
				}
				d.mergeASNInfo(result.ASN, &allFlags, &possibleDatacenter)
			}
		}
	}

	if allFlags&IPFlagProxyHighConf != 0 {
		allFlags &^= IPFlagProxyLowConf
	}
	if allFlags&(IPFlagVPN|IPFlagTorExit) != 0 {
		allFlags &^= IPFlagProxyHighConf | IPFlagProxyLowConf
		result.PublicProxyLastSeen = time.Time{}
	}
	if possibleDatacenter && allFlags&IPFlagDatacenter == 0 {
		allFlags |= IPFlagPossibleDatacenter
	}

	if d.geoReader != nil {
		geoRecord, err := d.geoReader.City(ip)
		if err == nil {
			result.Geo = &GeoInfo{
				City:       geoRecord.City.Names.English,
				Country:    geoRecord.Country.Names.English,
				CountryISO: geoRecord.Country.ISOCode,
				Region:     firstSubdivision(geoRecord),
				Latitude:   derefFloat64(geoRecord.Location.Latitude),
				Longitude:  derefFloat64(geoRecord.Location.Longitude),
				Timezone:   geoRecord.Location.TimeZone,
			}
			allFlags |= geoSanctionsFlags(geoRecord)
		}
	}

	subnet, highRiskSubnet := d.highRiskSubnets.Lookup(ip)
	var highRiskASN, spamhausASNDROP bool
	if result.ASN != nil {
		entry := d.asns[result.ASN.ASN]
		highRiskASN = entry.isHighRisk
		spamhausASNDROP = entry.isSpamhausASNDROP
	}
	// A known scanner is expected to show up on CINS Army, so only an unexplained listing counts.
	var cinsLastSeen time.Time
	if lastSeen, ok := d.cinsLastSeen[ip]; ok && allFlags&IPFlagScanner == 0 {
		if ageDays := utcDayDiff(utcDay(d.now()), lastSeen); ageDays >= 0 && ageDays <= cinsRetentionDays {
			cinsLastSeen = lastSeen
		}
	}
	if highRiskSubnet || spamhausASNDROP || highRiskASN || !cinsLastSeen.IsZero() {
		allFlags |= IPFlagHighRisk
		result.HighRisk = &HighRiskInfo{
			Subnet:           subnet,
			ASNDROP:          spamhausASNDROP,
			ASN:              highRiskASN,
			CINSArmyLastSeen: cinsLastSeen,
		}
	}

	if result.ASN != nil {
		allFlags |= ofacASNFlags[result.ASN.ASN]
	}
	allFlags = strongestSanctionsFlag(allFlags)

	result.Flags = allFlags.ActiveFlags()
	return result
}

func shouldLookupMaxMindASN(info *ASNInfo, allFlags IPFlag, possibleDatacenter bool) bool {
	return info == nil || (allFlags&IPFlagDatacenter == 0 && !possibleDatacenter)
}

func (d *Dataset) mergeASNInfo(info *ASNInfo, allFlags *IPFlag, possibleDatacenter *bool) {
	entry, ok := d.asns[info.ASN]
	if !ok {
		return
	}

	if info.Handle == "" || entry.description != "" {
		info.Handle = entry.handle
	}
	if entry.description != "" {
		info.Description = entry.description
	}
	info.Country = entry.country
	info.CountryISO = entry.countryCode
	info.Category = entry.category
	info.NetworkRole = entry.networkRole
	info.Domain = entry.domain

	if entry.isDatacenter {
		*allFlags |= IPFlagDatacenter
	}
	if entry.isPossibleDatacenter {
		*possibleDatacenter = true
	}
}

func firstSubdivision(record *geoip2.City) string {
	if len(record.Subdivisions) > 0 {
		return record.Subdivisions[0].Names.English
	}
	return ""
}

func derefFloat64(p *float64) float64 {
	if p == nil {
		return 0
	}
	return *p
}
