package dataset

import (
	"net/netip"
	"testing"

	"github.com/bohdansavastieiev/open-ip-lookup/internal/source"
	"github.com/gaissmai/bart"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildASNMap_SetsHighRiskASN(t *testing.T) {
	b := newTestBuilder()
	snap := snapshot{
		source.BountyyfiBadASNListAll: map[ASN][]string{13335: {"test-inc-1"}, 14618: {"test-inc-2"}},
	}
	b.snap = snap
	b.buildASNMap()

	assert.True(t, b.ds.asns[13335].isHighRisk)
	assert.True(t, b.ds.asns[14618].isHighRisk)
	assert.False(t, b.ds.asns[15169].isHighRisk)
}

func TestBuildASNMap_SpamhausASNDROPAddsMissingASN(t *testing.T) {
	b := newTestBuilder()
	b.snap = snapshot{
		source.IPVerseASMetadataAll: map[ASN]ipverseASMetadataRecord{
			13335: {ASN: 13335, Metadata: ipverseASMetadata{Handle: "test-handle"}},
		},
		source.SpamhausASNDROP: spamhausASNs{asns: []ASN{13335, 64500}, meta: spamhausMeta{timestamp: 1}},
	}
	b.buildASNMap()

	assert.Equal(t, asnEntry{handle: "test-handle", isSpamhausASNDROP: true}, b.ds.asns[13335])
	assert.Equal(t, asnEntry{isSpamhausASNDROP: true}, b.ds.asns[64500])
}

func TestBuildHighRiskSubnets_PreservesAllSpamhausDatesAndCopyrights(t *testing.T) {
	v4 := netip.MustParsePrefix("1.10.16.0/20")
	v6 := netip.MustParsePrefix("2a07:6800::/29")
	b := newTestBuilder()
	b.snap = snapshot{
		source.SpamhausDROPV4: spamhausPrefixes{
			prefixes: []netip.Prefix{v4, v4},
			meta:     spamhausMeta{copyright: "(c) 2026 Spamhaus", timestamp: 1796489804},
		},
		source.SpamhausDROPV6: spamhausPrefixes{
			prefixes: []netip.Prefix{v6},
			meta:     spamhausMeta{copyright: "(c) 2025 Spamhaus", timestamp: 1796394404},
		},
		source.SpamhausASNDROP: spamhausASNs{
			asns: []ASN{210644},
			meta: spamhausMeta{copyright: "(c) 2026 Spamhaus", timestamp: 1796570804},
		},
	}
	b.buildASNMap()
	b.buildHighRiskSubnets()
	b.setSpamhausAttribution()

	got, ok := b.ds.highRiskSubnets.Lookup(netip.MustParseAddr("1.10.16.1"))
	require.True(t, ok)
	assert.Equal(t, v4, got)
	got, ok = b.ds.highRiskSubnets.Lookup(netip.MustParseAddr("2a07:6800::1"))
	require.True(t, ok)
	assert.Equal(t, v6, got)
	assert.Equal(t, &SpamhausAttribution{
		Copyright: "(c) 2026 Spamhaus; (c) 2025 Spamhaus",
		Date:      "IPv4 2026-12-05, IPv6 2026-12-04, ASN 2026-12-06",
	}, b.ds.SpamhausAttribution())
}

func TestSetSpamhausAttribution_UsesSingleDateWhenMatching(t *testing.T) {
	b := newTestBuilder()
	b.snap = snapshot{
		source.SpamhausDROPV4: spamhausPrefixes{
			meta: spamhausMeta{copyright: "(c) 2026 Spamhaus", timestamp: 1796489804},
		},
		source.SpamhausASNDROP: spamhausASNs{
			meta: spamhausMeta{copyright: "(c) 2026 Spamhaus", timestamp: 1796489804},
		},
	}
	b.setSpamhausAttribution()

	assert.Equal(t, &SpamhausAttribution{
		Copyright: "(c) 2026 Spamhaus",
		Date:      "2026-12-05",
	}, b.ds.SpamhausAttribution())
}

func TestSetSpamhausAttribution_NilWithoutSpamhausSources(t *testing.T) {
	b := newTestBuilder()
	b.setSpamhausAttribution()

	assert.Nil(t, b.ds.SpamhausAttribution())
}

func TestBuildASNMap_SetsIsDC(t *testing.T) {
	b := newTestBuilder()
	snap := snapshot{
		source.UmkusIPIndexASNDCs: []ASN{13335, 14618},
	}
	b.snap = snap
	b.buildASNMap()

	assert.True(t, b.ds.asns[13335].isDatacenter)
	assert.True(t, b.ds.asns[14618].isDatacenter)
}

func TestBuildASNMap_MergesMultipleSources(t *testing.T) {
	b := newTestBuilder()
	snap := snapshot{
		source.BountyyfiBadASNListAll: map[ASN][]string{13335: {"test-inc-1"}},
		source.UmkusIPIndexASNDCs:     []ASN{13335, 14618},
	}
	b.snap = snap
	b.buildASNMap()

	assert.True(t, b.ds.asns[13335].isHighRisk)
	assert.True(t, b.ds.asns[13335].isDatacenter)
	assert.True(t, b.ds.asns[14618].isDatacenter)
	assert.False(t, b.ds.asns[14618].isHighRisk)
}

func TestBuildASNMap_SetsIPLocateDomain(t *testing.T) {
	b := newTestBuilder()
	b.snap = snapshot{
		source.IPVerseASMetadataAll: map[ASN]ipverseASMetadataRecord{
			13335: {ASN: 13335, Metadata: ipverseASMetadata{Handle: "test-handle"}},
		},
		source.IPLocateIPToASN: map[ASN]string{13335: "cloudflare.com", 64500: "example.com"},
	}
	b.buildASNMap()

	assert.Equal(t, "test-handle", b.ds.asns[13335].handle)
	assert.Equal(t, "cloudflare.com", b.ds.asns[13335].domain)
	assert.Equal(t, "example.com", b.ds.asns[64500].domain)
}

func TestBuildBogonTable_AddsBogon(t *testing.T) {
	b := newTestBuilder()
	pfx := netip.MustParsePrefix("10.0.0.0/8")
	snap := snapshot{
		source.CymruFullBogonsIPv4: []netip.Prefix{pfx},
	}
	b.snap = snap
	b.buildBogonTable()

	entryIndex, ok := b.ds.bogons.Get(pfx)
	require.True(t, ok)
	assert.Equal(t, IPKindUnallocated, b.ds.bogonEntries[entryIndex].kind)
}

func TestBuildPrefixTable_MergesOverlappingPrefixes(t *testing.T) {
	b := newTestBuilder()
	vpnPfx := netip.MustParsePrefix("192.0.2.0/24")
	dcPfx := netip.MustParsePrefix("192.0.2.0/24")
	snap := snapshot{
		source.X4bnetListsVPNVPNIPv4:        []netip.Prefix{vpnPfx},
		source.X4bnetListsVPNDatacenterIPv4: []netip.Prefix{dcPfx},
	}
	b.snap = snap
	b.buildPrefixTable()

	entryIndex, ok := b.ds.prefixes.Get(vpnPfx)
	require.True(t, ok)
	entry := b.ds.prefixEntries[entryIndex]
	assert.Equal(t, IPFlagVPN|IPFlagDatacenter, entry.flags)
}

func TestBuildPrefixTable_SetsFlagsFromX4bnetIPv6(t *testing.T) {
	b := newTestBuilder()
	vpnPfx := netip.MustParsePrefix("2001:db8:1::/48")
	dcPfx := netip.MustParsePrefix("2001:db8:2::/48")
	snap := snapshot{
		source.X4bnetListsVPNVPNIPv6:        []netip.Prefix{vpnPfx},
		source.X4bnetListsVPNDatacenterIPv6: []netip.Prefix{dcPfx},
	}
	b.snap = snap
	b.buildPrefixTable()

	vpnIndex, ok := b.ds.prefixes.Get(vpnPfx)
	require.True(t, ok)
	assert.Equal(t, IPFlagVPN, b.ds.prefixEntries[vpnIndex].flags)
	dcIndex, ok := b.ds.prefixes.Get(dcPfx)
	require.True(t, ok)
	assert.Equal(t, IPFlagDatacenter, b.ds.prefixEntries[dcIndex].flags)
}

func TestBuildPrefixTable_SetsASNFromIPverse(t *testing.T) {
	b := newTestBuilder()
	pfx := netip.MustParsePrefix("1.0.0.0/24")
	snap := snapshot{
		source.IPVerseASIPBlocksAll: map[ASN]ipverseASBlocksRecord{
			13335: {
				ASN: 13335,
				Prefixes: ipversePrefixes{
					IPv4: []netip.Prefix{pfx},
				},
			},
		},
	}
	b.snap = snap
	b.buildPrefixTable()

	entryIndex, ok := b.ds.prefixes.Get(pfx)
	require.True(t, ok)
	assert.Equal(t, ASN(13335), b.ds.prefixEntries[entryIndex].asn)
}

func TestBuildBogonTable_SetsIANAInfo(t *testing.T) {
	b := newTestBuilder()
	pfx := netip.MustParsePrefix("10.0.0.0/8")
	snap := snapshot{
		source.IANASpecialIPv4: map[netip.Prefix]ianaInfo{
			pfx: {name: "test-special", rfc: "test-rfc"},
		},
	}
	b.snap = snap
	b.buildBogonTable()

	entryIndex, ok := b.ds.bogons.Get(pfx)
	require.True(t, ok)
	entry := b.ds.bogonEntries[entryIndex]
	assert.Equal(t, IPKindSpecialUse, entry.kind)
	require.NotNil(t, entry.iana)
	assert.Equal(t, "test-special", entry.iana.name)
	assert.Equal(t, "test-rfc", entry.iana.rfc)
}

func TestBuildIPMap_SetsTorFlags(t *testing.T) {
	b := newTestBuilder()
	addr := netip.MustParseAddr("100.10.28.184")
	snap := snapshot{
		source.DanTorFull: []netip.Addr{addr},
	}
	b.snap = snap
	b.buildIPMap()

	entryIndex, ok := b.ds.ips[addr]
	require.True(t, ok)
	assert.Equal(t, IPFlagTorRelay, b.ds.ipEntries[entryIndex].flags)
}

func TestBuildIPMap_TorExitOverwritesRelay(t *testing.T) {
	b := newTestBuilder()
	addr := netip.MustParseAddr("100.10.28.184")
	snap := snapshot{
		source.DanTorFull: []netip.Addr{addr},
		source.DanTorExit: []netip.Addr{addr},
	}
	b.snap = snap
	b.buildIPMap()

	entryIndex, ok := b.ds.ips[addr]
	require.True(t, ok)
	assert.Equal(t, IPFlagTorExit, b.ds.ipEntries[entryIndex].flags)
}

func TestBuildIPMap_TorExitWithoutFull(t *testing.T) {
	b := newTestBuilder()
	addr := netip.MustParseAddr("100.10.28.184")
	snap := snapshot{
		source.DanTorExit: []netip.Addr{addr},
	}
	b.snap = snap
	b.buildIPMap()

	entryIndex, ok := b.ds.ips[addr]
	require.True(t, ok)
	assert.Equal(t, IPFlagTorExit, b.ds.ipEntries[entryIndex].flags)
}

func TestBuildIPMap_TorProjectMergesOnionooAndExitList(t *testing.T) {
	b := newTestBuilder()
	relay := netip.MustParseAddr("192.0.2.1")
	exit := netip.MustParseAddr("192.0.2.2")
	snap := snapshot{
		source.TorProjectOnionooDetails: map[netip.Addr]IPFlag{relay: IPFlagTorRelay, exit: IPFlagTorRelay},
		source.TorProjectExitIPv4:       []netip.Addr{exit},
	}
	b.snap = snap
	b.buildIPMap()

	assert.Equal(t, IPFlagTorRelay, b.ds.ipEntries[b.ds.ips[relay]].flags)
	assert.Equal(t, IPFlagTorExit, b.ds.ipEntries[b.ds.ips[exit]].flags)
}

func TestBuildIPMap_SetsVPNProvider(t *testing.T) {
	b := newTestBuilder()
	addr := netip.MustParseAddr("1.2.3.4")
	snap := snapshot{
		source.Az0VPNIP: map[netip.Addr]string{addr: "windscribe"},
	}
	b.snap = snap
	b.buildIPMap()

	entryIndex, ok := b.ds.ips[addr]
	require.True(t, ok)
	entry := b.ds.ipEntries[entryIndex]
	assert.Equal(t, IPFlagVPN, entry.flags)
	require.NotZero(t, entry.vpnProviderIndex)
	assert.Equal(t, "Windscribe", b.ds.vpnProviders[entry.vpnProviderIndex-1])
}

func TestBuildIPMap_SetsProxyLowConf(t *testing.T) {
	b := newTestBuilder()
	addr := netip.MustParseAddr("1.2.3.4")
	snap := snapshot{
		source.AvastelBotIPsLists1Day: map[netip.Addr]avastelAddrInfo{addr: {org: "test-org"}},
	}
	b.snap = snap
	b.buildIPMap()

	entryIndex, ok := b.ds.ips[addr]
	require.True(t, ok)
	assert.Equal(t, IPFlagProxyLowConf, b.ds.ipEntries[entryIndex].flags)
}

func TestBuildPrefixTable_FirstNonZeroASNWins(t *testing.T) {
	b := newTestBuilder()
	pfx := netip.MustParsePrefix("1.0.0.0/24")
	snap := snapshot{
		source.IPVerseASIPBlocksAll: map[ASN]ipverseASBlocksRecord{
			13335: {
				ASN: 13335,
				Prefixes: ipversePrefixes{
					IPv4: []netip.Prefix{pfx},
				},
			},
		},
		source.X4bnetListsVPNVPNIPv4: []netip.Prefix{pfx},
	}
	b.snap = snap
	b.buildPrefixTable()

	entryIndex, ok := b.ds.prefixes.Get(pfx)
	require.True(t, ok)
	entry := b.ds.prefixEntries[entryIndex]
	assert.Equal(t, ASN(13335), entry.asn)
	assert.Equal(t, IPFlagVPN, entry.flags)
}

func TestBuildPrefixTable_CloudProviderFromTobilg(t *testing.T) {
	b := newTestBuilder()
	pfx := netip.MustParsePrefix("1.178.1.0/24")
	snap := snapshot{
		source.TobilgCloudProviderRanges: map[netip.Prefix]cloudInfo{
			pfx: {provider: "AWS", region: "us-east-1"},
		},
	}
	b.snap = snap
	b.buildPrefixTable()

	entryIndex, ok := b.ds.prefixes.Get(pfx)
	require.True(t, ok)
	entry := b.ds.prefixEntries[entryIndex]
	assert.Equal(t, IPFlagDatacenter, entry.flags)
	require.NotZero(t, entry.cloudProviderIndex)
	cp := b.ds.cloudProviders[entry.cloudProviderIndex-1]
	assert.Equal(t, "AWS", cp.provider)
	assert.Equal(t, "us-east-1", cp.region)
}

func TestBuildPrefixTable_RezmossCloudProviderSetsDatacenterFlag(t *testing.T) {
	b := newTestBuilder()
	pfx := netip.MustParsePrefix("1.178.1.0/24")
	snap := snapshot{
		source.RezmossCloudProviders: map[netip.Prefix][]rezmossInfo{
			pfx: {{provider: "aws", service: "cloudfront", region: "GLOBAL"}},
		},
	}
	b.snap = snap
	b.buildPrefixTable()

	entryIndex, ok := b.ds.prefixes.Get(pfx)
	require.True(t, ok)
	entry := b.ds.prefixEntries[entryIndex]
	assert.Equal(t, IPFlagDatacenter, entry.flags)
	require.NotZero(t, entry.cloudProviderIndex)
	cp := b.ds.cloudProviders[entry.cloudProviderIndex-1]
	assert.Equal(t, "AWS", cp.provider)
	assert.Equal(t, "cloudfront", cp.service)
	assert.Equal(t, "GLOBAL", cp.region)
}

func TestBuildASNMap_SetsIPverseMetadata(t *testing.T) {
	b := newTestBuilder()
	country := "test-country"
	cc := "test-cc"
	cat := "test-category"
	nr := "test-role"
	snap := snapshot{
		source.IPVerseASMetadataAll: map[ASN]ipverseASMetadataRecord{
			99999: {
				ASN: 99999,
				Metadata: ipverseASMetadata{
					Handle:      "test-handle",
					Description: "test-desc",
					CountryCode: &cc,
					Country:     &country,
					Category:    &cat,
					NetworkRole: &nr,
				},
			},
		},
	}
	b.snap = snap
	b.buildASNMap()

	e := b.ds.asns[99999]
	assert.Equal(t, "test-handle", e.handle)
	assert.Equal(t, "test-desc", e.description)
	assert.Equal(t, "test-country", e.country)
	assert.Equal(t, "test-cc", e.countryCode)
	assert.Equal(t, "test-category", e.category)
	assert.Equal(t, "test-role", e.networkRole)
}

func TestBuildASNMap_SetsPossibleDatacenterFromIPverseMetadata(t *testing.T) {
	b := newTestBuilder()
	snap := snapshot{
		source.IPVerseASMetadataAll: map[ASN]ipverseASMetadataRecord{
			99999: {
				ASN: 99999,
				Metadata: ipverseASMetadata{
					Handle:      "EXAMPLE-CLOUD",
					Description: "Example Network LLC",
				},
			},
			100000: {
				ASN: 100000,
				Metadata: ipverseASMetadata{
					Handle:      "EXAMPLE-NET",
					Description: "Example Hosting LLC",
				},
			},
		},
	}
	b.snap = snap
	b.buildASNMap()

	assert.True(t, b.ds.asns[99999].isPossibleDatacenter)
	assert.True(t, b.ds.asns[100000].isPossibleDatacenter)
}

func TestBuildASNMap_PossibleDatacenterNegativeKeywordsSuppress(t *testing.T) {
	b := newTestBuilder()
	snap := snapshot{
		source.IPVerseASMetadataAll: map[ASN]ipverseASMetadataRecord{
			99999: {
				ASN: 99999,
				Metadata: ipverseASMetadata{
					Handle:      "EXAMPLE-CLOUD",
					Description: "Example Telecom LLC",
				},
			},
		},
	}
	b.snap = snap
	b.buildASNMap()

	assert.False(t, b.ds.asns[99999].isPossibleDatacenter)
}

func TestBuildBogonTable_SpecialOverridesBogon(t *testing.T) {
	b := newTestBuilder()
	pfx := netip.MustParsePrefix("10.0.0.0/8")
	snap := snapshot{
		source.CymruFullBogonsIPv4: []netip.Prefix{pfx},
		source.IANASpecialIPv4: map[netip.Prefix]ianaInfo{
			pfx: {name: "test-special", rfc: "test-rfc"},
		},
	}
	b.snap = snap
	b.buildBogonTable()

	entryIndex, ok := b.ds.bogons.Get(pfx)
	require.True(t, ok)
	entry := b.ds.bogonEntries[entryIndex]
	assert.Equal(t, IPKindSpecialUse, entry.kind)
	require.NotNil(t, entry.iana)
	assert.Equal(t, "test-special", entry.iana.name)
	assert.Equal(t, "test-rfc", entry.iana.rfc)
}

func TestBuildBogonTable_CymruIPv6Bogon(t *testing.T) {
	b := newTestBuilder()
	pfx := netip.MustParsePrefix("::/0")
	snap := snapshot{
		source.CymruFullBogonsIPv6: []netip.Prefix{pfx},
	}
	b.snap = snap
	b.buildBogonTable()

	entryIndex, ok := b.ds.bogons.Get(pfx)
	require.True(t, ok)
	assert.Equal(t, IPKindUnallocated, b.ds.bogonEntries[entryIndex].kind)
}

func TestBuildBogonTable_IANAIPv6Special(t *testing.T) {
	b := newTestBuilder()
	pfx := netip.MustParsePrefix("::1/128")
	snap := snapshot{
		source.IANASpecialIPv6: map[netip.Prefix]ianaInfo{
			pfx: {name: "test-ipv6-special", rfc: "test-rfc-v6"},
		},
	}
	b.snap = snap
	b.buildBogonTable()

	entryIndex, ok := b.ds.bogons.Get(pfx)
	require.True(t, ok)
	entry := b.ds.bogonEntries[entryIndex]
	assert.Equal(t, IPKindSpecialUse, entry.kind)
	require.NotNil(t, entry.iana)
	info := entry.iana
	assert.Equal(t, "test-ipv6-special", info.name)
	assert.Equal(t, "test-rfc-v6", info.rfc)
}

func TestBuildBogonTable_IANACoversBogonsSubPrefix(t *testing.T) {
	b := newTestBuilder()
	ianaPfx := netip.MustParsePrefix("10.0.0.0/8")
	bogonPfx := netip.MustParsePrefix("10.0.0.0/24")
	snap := snapshot{
		source.IANASpecialIPv4: map[netip.Prefix]ianaInfo{
			ianaPfx: {name: "test-iana", rfc: "test-rfc"},
		},
		source.CymruFullBogonsIPv4: []netip.Prefix{bogonPfx},
	}
	b.snap = snap
	b.buildBogonTable()

	entryIndex, ok := b.ds.bogons.Get(ianaPfx)
	require.True(t, ok, "IANA /8 should be inserted")
	assert.Equal(t, IPKindSpecialUse, b.ds.bogonEntries[entryIndex].kind)

	_, ok = b.ds.bogons.Get(bogonPfx)
	assert.False(t, ok, "bogon /24 should not be inserted when IANA /8 covers it")
}

func TestBuildBogonTable_IANASubPrefixCoveredByBogonWider(t *testing.T) {
	b := newTestBuilder()
	ianaPfx := netip.MustParsePrefix("10.0.0.0/24")
	bogonPfx := netip.MustParsePrefix("10.0.0.0/8")
	snap := snapshot{
		source.IANASpecialIPv4: map[netip.Prefix]ianaInfo{
			ianaPfx: {name: "test-iana", rfc: "test-rfc"},
		},
		source.CymruFullBogonsIPv4: []netip.Prefix{bogonPfx},
	}
	b.snap = snap
	b.buildBogonTable()

	entryIndex, ok := b.ds.bogons.Get(ianaPfx)
	require.True(t, ok, "IANA /24 should be inserted")
	assert.Equal(t, IPKindSpecialUse, b.ds.bogonEntries[entryIndex].kind)

	entryIndex, ok = b.ds.bogons.Get(bogonPfx)
	require.True(t, ok, "bogon /8 should be inserted when IANA only has /24 (no supernet)")
	assert.Equal(t, IPKindUnallocated, b.ds.bogonEntries[entryIndex].kind)
}

func TestBuildPrefixTable_ProxyHighConfFrom8Day(t *testing.T) {
	b := newTestBuilder()
	pfx := netip.MustParsePrefix("192.0.2.0/24")
	snap := snapshot{
		source.AvastelBotIPsLists8Day: map[netip.Prefix]avastelPrefixInfo{pfx: {org: "test-org", confidence: 0.9}},
	}
	b.snap = snap
	b.buildPrefixTable()

	entryIndex, ok := b.ds.prefixes.Get(pfx)
	require.True(t, ok)
	assert.Equal(t, IPFlagProxyHighConf, b.ds.prefixEntries[entryIndex].flags)
}

func TestBuildPrefixTable_RezmossEmptyInfosSkipped(t *testing.T) {
	b := newTestBuilder()
	emptyPfx := netip.MustParsePrefix("192.0.2.0/24")
	snap := snapshot{
		source.RezmossCloudProviders: map[netip.Prefix][]rezmossInfo{
			emptyPfx: {},
		},
	}
	b.snap = snap
	b.buildPrefixTable()

	_, ok := b.ds.prefixes.Get(emptyPfx)
	assert.False(t, ok)
}

func TestBuildPrefixTable_RezmossTorOnlySkipped(t *testing.T) {
	b := newTestBuilder()
	pfx := netip.MustParsePrefix("93.127.143.163/32")
	b.snap = snapshot{
		source.RezmossCloudProviders: map[netip.Prefix][]rezmossInfo{
			pfx: {{provider: "tor", service: "tor-exit"}},
		},
	}
	b.buildPrefixTable()

	_, ok := b.ds.prefixes.Get(pfx)
	assert.False(t, ok)
}

func TestPickRezmossInfo(t *testing.T) {
	tests := []struct {
		name   string
		infos  []rezmossInfo
		expect rezmossInfo
	}{
		{
			name: "tor skipped for cloud provider",
			infos: []rezmossInfo{
				{provider: "tor", service: "tor-exit"},
				{provider: "ovhcloud", region: "fr"},
			},
			expect: rezmossInfo{provider: "ovhcloud", region: "fr"},
		},
		{
			name: "crawler skipped for hosting cloud",
			infos: []rezmossInfo{
				{provider: "bingbot", service: "bingbot"},
				{provider: "azure", service: "AzureCloud", region: "eastus"},
			},
			expect: rezmossInfo{provider: "azure", service: "AzureCloud", region: "eastus"},
		},
		{
			name: "aws specific services joined",
			infos: []rezmossInfo{
				{provider: "aws", service: "AMAZON", region: "us-east-1"},
				{provider: "aws", service: "EC2", region: "us-east-1"},
				{provider: "aws", service: "S3", region: "us-east-1"},
			},
			expect: rezmossInfo{provider: "aws", service: "EC2, S3", region: "us-east-1"},
		},
		{
			name:   "aws amazon only kept",
			infos:  []rezmossInfo{{provider: "aws", service: "AMAZON", region: "us-east-1"}},
			expect: rezmossInfo{provider: "aws", service: "AMAZON", region: "us-east-1"},
		},
		{
			name: "record with region wins",
			infos: []rezmossInfo{
				{provider: "azure", service: "Sql"},
				{provider: "azure", service: "Sql.EastAsia", region: "eastasia"},
			},
			expect: rezmossInfo{provider: "azure", service: "Sql.EastAsia", region: "eastasia"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info, ok := pickRezmossInfo(tt.infos)
			require.True(t, ok)
			assert.Equal(t, tt.expect, info)
		})
	}
}

func TestBuild_AddCloudProviderDedup(t *testing.T) {
	b := newTestBuilder()
	snap := snapshot{
		source.TobilgCloudProviderRanges: map[netip.Prefix]cloudInfo{
			netip.MustParsePrefix("1.0.0.0/24"): {provider: "AWS", region: "us-east-1"},
			netip.MustParsePrefix("2.0.0.0/24"): {provider: "AWS", region: "us-east-1"},
		},
	}
	b.snap = snap
	b.buildPrefixTable()

	assert.Equal(t, 1, len(b.ds.cloudProviders))
}

func TestBuildPrefixTable_SetsScanners(t *testing.T) {
	b := newTestBuilder()
	named := netip.MustParsePrefix("192.0.2.0/24")
	multi := netip.MustParsePrefix("203.0.113.0/24")
	unnamed := netip.MustParsePrefix("198.51.100.0/24")
	snap := snapshot{
		source.OpenFiltersInternetScanners: map[netip.Prefix][]string{
			named:   {"strechoid"},
			multi:   {"a10networks", "binaryedge"},
			unnamed: nil,
		},
	}
	b.snap = snap
	b.buildPrefixTable()

	namedIndex, ok := b.ds.prefixes.Get(named)
	require.True(t, ok)
	entry := b.ds.prefixEntries[namedIndex]
	assert.Equal(t, IPFlagScanner, entry.flags)
	require.NotZero(t, entry.scannerIndex)
	assert.Equal(t, "Stretchoid", b.ds.scanners[entry.scannerIndex-1])

	multiIndex, ok := b.ds.prefixes.Get(multi)
	require.True(t, ok)
	multiEntry := b.ds.prefixEntries[multiIndex]
	assert.Equal(t, IPFlagScanner, multiEntry.flags)
	require.NotZero(t, multiEntry.scannerIndex)
	assert.Equal(t, "A10 Networks, BinaryEdge", b.ds.scanners[multiEntry.scannerIndex-1])

	unnamedIndex, ok := b.ds.prefixes.Get(unnamed)
	require.True(t, ok)
	assert.Equal(t, prefixEntry{flags: IPFlagScanner}, b.ds.prefixEntries[unnamedIndex])
}

func TestBuildPrefixTable_MergesMISPScannersWithOpenFilters(t *testing.T) {
	b := newTestBuilder()
	shared := netip.MustParsePrefix("192.0.2.0/24")
	overlap := netip.MustParsePrefix("203.0.113.1/32")
	unnamed := netip.MustParsePrefix("198.51.100.0/24")
	b.snap = snapshot{
		source.OpenFiltersInternetScanners: map[netip.Prefix][]string{
			shared:  {"shadowserver"},
			overlap: {"ipinfo"},
			unnamed: nil,
		},
		source.MISPWarninglistsShadowserver: []netip.Prefix{shared},
		source.MISPWarninglistsCoalition:    []netip.Prefix{overlap, unnamed},
	}
	b.buildPrefixTable()

	sharedIndex, ok := b.ds.prefixes.Get(shared)
	require.True(t, ok)
	sharedEntry := b.ds.prefixEntries[sharedIndex]
	assert.Equal(t, IPFlagScanner, sharedEntry.flags)
	assert.Equal(t, "Shadowserver", b.ds.scanners[sharedEntry.scannerIndex-1])

	overlapIndex, ok := b.ds.prefixes.Get(overlap)
	require.True(t, ok)
	overlapEntry := b.ds.prefixEntries[overlapIndex]
	assert.Equal(t, IPFlagScanner, overlapEntry.flags)
	assert.Equal(t, "IPinfo, Coalition", b.ds.scanners[overlapEntry.scannerIndex-1])

	unnamedIndex, ok := b.ds.prefixes.Get(unnamed)
	require.True(t, ok)
	unnamedEntry := b.ds.prefixEntries[unnamedIndex]
	assert.Equal(t, IPFlagScanner, unnamedEntry.flags)
	assert.Equal(t, "Coalition", b.ds.scanners[unnamedEntry.scannerIndex-1])
}

func TestBuildPrefixTable_CrawlersFromRezmossAndDirectFeeds(t *testing.T) {
	b := newTestBuilder()
	shared := netip.MustParsePrefix("135.234.64.0/24")
	apple := netip.MustParsePrefix("17.241.208.160/27")
	ahrefs := netip.MustParsePrefix("168.100.149.0/24")
	b.snap = snapshot{
		source.RezmossCloudProviders: map[netip.Prefix][]rezmossInfo{
			shared: {
				{provider: "azure", service: "AzureCloud.westus3", region: "westus3"},
				{provider: "gptbot", service: "gptbot"},
				{provider: "gptbot", service: "searchbot"},
			},
			apple: {{provider: "applebot", service: "applebot"}},
		},
		source.AhrefsCrawlerIPRanges: []netip.Prefix{ahrefs},
		source.OpenAIAdsBot:          []netip.Prefix{shared},
	}
	b.buildPrefixTable()

	sharedIdx, ok := b.ds.prefixes.Get(shared)
	require.True(t, ok)
	sharedEntry := b.ds.prefixEntries[sharedIdx]
	assert.Equal(t, IPFlagDatacenter|IPFlagCrawler, sharedEntry.flags)
	require.NotZero(t, sharedEntry.cloudProviderIndex)
	assert.Equal(t, "Azure", b.ds.cloudProviders[sharedEntry.cloudProviderIndex-1].provider)
	require.NotZero(t, sharedEntry.crawlerIndex)
	assert.Equal(
		t,
		"OpenAI (GPTBot), OpenAI (OAI-SearchBot), OpenAI (OAI-AdsBot)",
		b.ds.crawlers[sharedEntry.crawlerIndex-1],
	)

	appleIdx, ok := b.ds.prefixes.Get(apple)
	require.True(t, ok)
	appleEntry := b.ds.prefixEntries[appleIdx]
	assert.Equal(t, IPFlagCrawler, appleEntry.flags)
	assert.Zero(t, appleEntry.cloudProviderIndex)
	assert.Equal(t, "Applebot", b.ds.crawlers[appleEntry.crawlerIndex-1])

	ahrefsIdx, ok := b.ds.prefixes.Get(ahrefs)
	require.True(t, ok)
	ahrefsEntry := b.ds.prefixEntries[ahrefsIdx]
	assert.Equal(t, IPFlagCrawler, ahrefsEntry.flags)
	assert.Equal(t, "AhrefsBot", b.ds.crawlers[ahrefsEntry.crawlerIndex-1])
}

func TestNormalizeRezmossCrawler(t *testing.T) {
	tests := []struct {
		provider string
		service  string
		expect   string
	}{
		{"googlebot", "googlebot", "Googlebot"},
		{"bingbot", "bingbot", "Bingbot"},
		{"applebot", "applebot", "Applebot"},
		{"duckduckbot", "duckduckbot", "DuckDuckBot"},
		{"claudebot", "claudebot", "Anthropic (ClaudeBot)"},
		{"commoncrawl", "ccbot", "Common Crawl (CCBot)"},
		{"gptbot", "gptbot", "OpenAI (GPTBot)"},
		{"gptbot", "searchbot", "OpenAI (OAI-SearchBot)"},
		{"gptbot", "chatgpt-user", "OpenAI (ChatGPT-User)"},
		{"perplexitybot", "perplexitybot", "PerplexityBot"},
		{"perplexitybot", "perplexity-user", "Perplexity (Perplexity-User)"},
		{"amazonbot", "amazonbot", "Amazonbot"},
		{"amazonbot", "amzn-searchbot", "Amazon (Amzn-SearchBot)"},
		{"amazonbot", "amzn-user", "Amazon (Amzn-User)"},
	}
	for _, tt := range tests {
		t.Run(tt.provider+"/"+tt.service, func(t *testing.T) {
			assert.Equal(t, tt.expect, normalizeRezmossCrawler(tt.provider, tt.service))
		})
	}
}

func TestBuild_AddVPNProviderDedup(t *testing.T) {
	b := newTestBuilder()
	addr1 := netip.MustParseAddr("1.2.3.4")
	addr2 := netip.MustParseAddr("5.6.7.8")
	snap := snapshot{
		source.Az0VPNIP: map[netip.Addr]string{
			addr1: "nordvpn",
			addr2: "nordvpn",
		},
	}
	b.snap = snap
	b.buildIPMap()

	assert.Equal(t, 1, len(b.ds.vpnProviders))
	assert.Equal(t, "NordVPN", b.ds.vpnProviders[0])
}

func TestBuildPrefixTable_SetsGoogleVPN(t *testing.T) {
	b := newTestBuilder()
	v4 := netip.MustParsePrefix("136.22.24.0/27")
	v6 := netip.MustParsePrefix("2606:40:40::/51")
	b.snap = snapshot{
		source.X4bnetListsVPNVPNIPv4:     []netip.Prefix{v4},
		source.MISPWarninglistsGoogleVPN: []netip.Prefix{v4, v6},
	}
	b.buildPrefixTable()

	for _, pfx := range []netip.Prefix{v4, v6} {
		idx, ok := b.ds.prefixes.Get(pfx)
		require.True(t, ok)
		entry := b.ds.prefixEntries[idx]
		assert.Equal(t, IPFlagVPN, entry.flags)
		require.NotZero(t, entry.vpnProviderIndex)
		assert.Equal(t, "Google VPN", b.ds.vpnProviders[entry.vpnProviderIndex-1])
	}
}

func TestBuildIPMap_GluetunMergesAfterAz0AndNormalizesPIA(t *testing.T) {
	b := newTestBuilder()
	shared := netip.MustParseAddr("198.51.100.1")
	az0PIA1 := netip.MustParseAddr("198.51.100.2")
	az0PIA2 := netip.MustParseAddr("198.51.100.3")
	gluetunPIA := netip.MustParseAddr("198.51.100.4")
	gluetunMullvad := netip.MustParseAddr("2001:db8::1")
	b.snap = snapshot{
		source.Az0VPNIP: map[netip.Addr]string{
			shared:  "windscribe",
			az0PIA1: "pia,privacy.network",
			az0PIA2: "privateinternetaccess.com",
		},
		source.GluetunServers: map[netip.Addr]string{
			shared:         "airvpn",
			gluetunPIA:     "private internet access",
			gluetunMullvad: "mullvad",
		},
	}
	b.buildIPMap()

	want := map[netip.Addr]string{
		shared:         "Windscribe",
		az0PIA1:        "PIA",
		az0PIA2:        "PIA",
		gluetunPIA:     "PIA",
		gluetunMullvad: "Mullvad",
	}
	for addr, provider := range want {
		idx, ok := b.ds.ips[addr]
		require.True(t, ok)
		entry := b.ds.ipEntries[idx]
		assert.Equal(t, IPFlagVPN, entry.flags)
		require.NotZero(t, entry.vpnProviderIndex)
		assert.Equal(t, provider, b.ds.vpnProviders[entry.vpnProviderIndex-1])
	}
}

func TestBuildPrefixTable_RezmossWinsOverTobilg(t *testing.T) {
	b := newTestBuilder()
	pfx := netip.MustParsePrefix("192.0.2.0/24")
	snap := snapshot{
		source.RezmossCloudProviders: map[netip.Prefix][]rezmossInfo{
			pfx: {{provider: "aws", service: "cloudfront", region: "GLOBAL"}},
		},
		source.TobilgCloudProviderRanges: map[netip.Prefix]cloudInfo{
			pfx: {provider: "AWS", region: "us-east-1"},
		},
	}
	b.snap = snap
	b.buildPrefixTable()

	entryIndex, ok := b.ds.prefixes.Get(pfx)
	require.True(t, ok)
	entry := b.ds.prefixEntries[entryIndex]
	assert.Equal(t, IPFlagDatacenter, entry.flags)
	require.NotZero(t, entry.cloudProviderIndex)
	cp := b.ds.cloudProviders[entry.cloudProviderIndex-1]
	assert.Equal(t, "AWS", cp.provider)
	assert.Equal(t, "cloudfront", cp.service)
	assert.Equal(t, "GLOBAL", cp.region)
}

func newTestBuilder() builder {
	return builder{
		ds: Dataset{
			bogons:        bart.Table[uint32]{},
			bogonEntries:  make([]bogonEntry, 0),
			prefixes:      bart.Table[uint32]{},
			prefixEntries: make([]prefixEntry, 0),
			ips:           make(map[netip.Addr]uint32),
			ipEntries:     make([]ipEntry, 0),
			asns:          make(map[ASN]asnEntry),
		},
		cloudSeen:   make(map[cloudProviderInfo]uint32),
		vpnSeen:     make(map[string]uint32),
		scannerSeen: make(map[string]uint32),
		crawlerSeen: make(map[string]uint32),
	}
}

func TestCapitalize(t *testing.T) {
	tests := []struct {
		input  string
		expect string
	}{
		{"windscribe", "Windscribe"},
		{"AWS", "AWS"},
		{"azure", "Azure"},
		{"", ""},
		{"a", "A"},
		{"digitalocean", "Digitalocean"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			assert.Equal(t, tt.expect, capitalize(tt.input))
		})
	}
}

func TestNormalizeCloudProvider(t *testing.T) {
	tests := []struct {
		input  string
		expect string
	}{
		{"aws", "AWS"},
		{"AWS", "AWS"},
		{"digitalocean", "DigitalOcean"},
		{"googlecloud", "Google Cloud"},
		{"apple_private_relay", "Apple Private Relay"},
		{"unknown-provider", "Unknown-provider"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			assert.Equal(t, tt.expect, normalizeCloudProvider(tt.input))
		})
	}
}

func TestNormalizeVPNProvider(t *testing.T) {
	tests := []struct {
		input  string
		expect string
	}{
		{"windscribe", "Windscribe"},
		{"nordvpn", "NordVPN"},
		{"expressvpn", "ExpressVPN"},
		{"unknownvpn", "Unknownvpn"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			assert.Equal(t, tt.expect, normalizeVPNProvider(tt.input))
		})
	}
}
