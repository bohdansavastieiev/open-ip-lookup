package report

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/bohdansavastieiev/open-ip-lookup/internal/dataset"
	"github.com/bohdansavastieiev/open-ip-lookup/internal/ipinput"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHumanize(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"isp", "ISP"},
		{"education_research", "Education Research"},
		{"tier1_transit", "Tier 1 Transit"},
		{"hosting", "Hosting"},
		{"access_provider", "Access Provider"},
		{"", ""},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, humanize(tt.input))
	}
}

func TestGet_CapsAtMaxIPs(t *testing.T) {
	ips := ipinput.Parse(makeIPList(MaxIPs + 50))
	unique := dedup(ips)
	assert.Equal(t, MaxIPs+50, len(ips))
	assert.Equal(t, MaxIPs, min(len(unique), MaxIPs))
}

func TestGet_StatsRemainExactWhenReportedCapped(t *testing.T) {
	rpt := Get(makeIPList(MaxIPs+50), &dataset.Dataset{})

	assert.Equal(t, MaxIPs+50, rpt.Stats.Total)
	assert.Equal(t, MaxIPs+50, rpt.Stats.Unique)
	assert.Equal(t, MaxIPs, rpt.Stats.Reported)
	assert.Len(t, rpt.Entries, MaxIPs)
}

func TestGet_EntryOccurrencesCountInputDuplicates(t *testing.T) {
	rpt := Get("1.2.3.4 5.6.7.8 1.2.3.4 1.2.3.4", &dataset.Dataset{})

	assert.Len(t, rpt.Entries, 2)
	assert.Equal(t, 3, rpt.Entries[0].Occurrences)
	assert.Equal(t, 1, rpt.Entries[1].Occurrences)
}

func TestDedup_PreservesOrder(t *testing.T) {
	ips := []netip.Addr{
		netip.MustParseAddr("5.6.7.8"),
		netip.MustParseAddr("1.2.3.4"),
		netip.MustParseAddr("5.6.7.8"),
	}
	result := dedup(ips)
	assert.Len(t, result, 2)
	assert.Equal(t, netip.MustParseAddr("5.6.7.8"), result[0])
	assert.Equal(t, netip.MustParseAddr("1.2.3.4"), result[1])
}

func TestGet_ReportsCanonicalIPs(t *testing.T) {
	rpt := Get("2001:0db8:0:0:0:0:0:0001", &dataset.Dataset{})

	assert.Len(t, rpt.Entries, 1)
	assert.Equal(t, "2001:db8::1", rpt.Entries[0].IP)
}

func TestBuildEntry_NonRoutableOmitsFlags(t *testing.T) {
	entry := buildEntry(netip.MustParseAddr("192.0.2.1"), 1, dataset.IPResult{
		Kind:  dataset.IPKindSpecialUse,
		Flags: []dataset.IPFlag{dataset.IPFlagVPN},
	})

	assert.Empty(t, entry.Flags)
}

func TestBuildIPInfo_ScannerJSON(t *testing.T) {
	tests := []struct {
		name        string
		scanner     string
		wantScanner any
	}{
		{name: "named", scanner: "Censys", wantScanner: "Censys"},
		{name: "unnamed", scanner: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := buildIPInfo(netip.MustParseAddr("1.2.3.4"), dataset.IPResult{
				Kind:    dataset.IPKindRoutable,
				Flags:   []dataset.IPFlag{dataset.IPFlagScanner},
				Scanner: tt.scanner,
			})

			data, err := json.Marshal(info)
			require.NoError(t, err)
			var got map[string]any
			require.NoError(t, json.Unmarshal(data, &got))
			assert.Equal(t, []any{"Scanner"}, got["flags"])
			if tt.scanner == "" {
				assert.NotContains(t, got, "scanner")
			} else {
				assert.Equal(t, tt.wantScanner, got["scanner"])
			}
		})
	}
}

func TestBuildIPInfo_CrawlerJSON(t *testing.T) {
	tests := []struct {
		name        string
		crawler     string
		wantCrawler any
	}{
		{name: "named", crawler: "Googlebot", wantCrawler: "Googlebot"},
		{name: "unnamed", crawler: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := buildIPInfo(netip.MustParseAddr("66.249.66.1"), dataset.IPResult{
				Kind:    dataset.IPKindRoutable,
				Flags:   []dataset.IPFlag{dataset.IPFlagCrawler},
				Crawler: tt.crawler,
			})

			data, err := json.Marshal(info)
			require.NoError(t, err)
			var got map[string]any
			require.NoError(t, json.Unmarshal(data, &got))
			assert.Equal(t, []any{"Crawler"}, got["flags"])
			if tt.crawler == "" {
				assert.NotContains(t, got, "crawler")
			} else {
				assert.Equal(t, tt.wantCrawler, got["crawler"])
			}
		})
	}
}

func TestBuildIPInfo_PublicProxyLastSeenJSON(t *testing.T) {
	ip := netip.MustParseAddr("1.2.3.4")
	seen := buildIPInfo(ip, dataset.IPResult{
		Kind:                dataset.IPKindRoutable,
		PublicProxyLastSeen: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	})
	unseen := buildIPInfo(ip, dataset.IPResult{Kind: dataset.IPKindRoutable})

	seenData, err := json.Marshal(seen)
	require.NoError(t, err)
	var got map[string]any
	require.NoError(t, json.Unmarshal(seenData, &got))
	assert.Equal(t, "2026-12-01", got["publicProxyLastSeen"])

	unseenData, err := json.Marshal(unseen)
	require.NoError(t, err)
	assert.NotContains(t, string(unseenData), "publicProxyLastSeen")
}

func TestBuildIPInfo_HighRisk(t *testing.T) {
	asn := &dataset.ASNInfo{ASN: 64500}
	subnet := netip.MustParsePrefix("1.2.3.0/24")
	cinsLastSeen := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name     string
		highRisk *dataset.HighRiskInfo
		want     []string
	}{
		{name: "not high risk"},
		{
			name:     "subnet",
			highRisk: &dataset.HighRiskInfo{Subnet: subnet},
			want:     []string{"Hijacked or abusive subnet (1.2.3.0/24)"},
		},
		{
			name:     "Spamhaus ASN-DROP",
			highRisk: &dataset.HighRiskInfo{ASNDROP: true},
			want:     []string{"Hijacked or abusive ASN (AS64500)"},
		},
		{
			name:     "legacy high-risk ASN",
			highRisk: &dataset.HighRiskInfo{ASN: true},
			want:     []string{"High-risk ASN (AS64500)"},
		},
		{
			name:     "subnet and ASN-DROP",
			highRisk: &dataset.HighRiskInfo{Subnet: subnet, ASNDROP: true, ASN: true},
			want: []string{
				"Hijacked or abusive subnet (1.2.3.0/24)",
				"Hijacked or abusive ASN (AS64500)",
			},
		},
		{
			name:     "CINS Army",
			highRisk: &dataset.HighRiskInfo{CINSArmyLastSeen: cinsLastSeen},
			want:     []string{"Recent malicious activity (last seen 2026-12-01)"},
		},
		{
			name:     "subnet and CINS Army",
			highRisk: &dataset.HighRiskInfo{Subnet: subnet, CINSArmyLastSeen: cinsLastSeen},
			want: []string{
				"Hijacked or abusive subnet (1.2.3.0/24)",
				"Recent malicious activity (last seen 2026-12-01)",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := buildIPInfo(netip.MustParseAddr("1.2.3.4"), dataset.IPResult{
				Kind:     dataset.IPKindRoutable,
				ASN:      asn,
				HighRisk: tt.highRisk,
			})

			assert.Equal(t, tt.want, info.HighRisk)
		})
	}
}

func TestBuildEntry_ASNZeroReturnsNoASN(t *testing.T) {
	entry := buildEntry(netip.MustParseAddr("1.2.3.4"), 1, dataset.IPResult{
		ASN: &dataset.ASNInfo{ASN: 0},
	})

	assert.Nil(t, entry.ASN)
}

func TestBuildEntry_EmptyGeoReturnsNoGeo(t *testing.T) {
	entry := buildEntry(netip.MustParseAddr("1.2.3.4"), 1, dataset.IPResult{
		Geo: &dataset.GeoInfo{},
	})

	assert.Nil(t, entry.Geo)
}

func TestBuildEntry_ASNOrganizationAndRegistryHandle(t *testing.T) {
	entry := buildEntry(netip.MustParseAddr("1.2.3.4"), 1, dataset.IPResult{
		ASN: &dataset.ASNInfo{
			ASN:         64500,
			Handle:      "EXAMPLE-NET",
			Description: "Example Network LLC",
			Network:     netip.MustParsePrefix("1.2.3.0/24"),
		},
	})

	assert.Equal(t, "Example Network LLC", entry.ASN.Organization)
	assert.Equal(t, "EXAMPLE-NET", entry.ASN.RegistryHandle)
}

func TestBuildEntry_ASNOrganizationFallsBackToHandle(t *testing.T) {
	entry := buildEntry(netip.MustParseAddr("1.2.3.4"), 1, dataset.IPResult{
		ASN: &dataset.ASNInfo{
			ASN:     64500,
			Handle:  "Example Network LLC",
			Network: netip.MustParsePrefix("1.2.3.0/24"),
		},
	})

	assert.Equal(t, "Example Network LLC", entry.ASN.Organization)
	assert.Empty(t, entry.ASN.RegistryHandle)
}

func TestBuildEntry_ASNDomainJSON(t *testing.T) {
	tests := []struct {
		name   string
		domain string
	}{
		{name: "with domain", domain: "example.com"},
		{name: "without domain"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry := buildEntry(netip.MustParseAddr("1.2.3.4"), 1, dataset.IPResult{
				ASN: &dataset.ASNInfo{ASN: 64500, Domain: tt.domain},
			})

			data, err := json.Marshal(entry.ASN)
			require.NoError(t, err)
			var got map[string]any
			require.NoError(t, json.Unmarshal(data, &got))
			if tt.domain == "" {
				assert.NotContains(t, got, "domain")
			} else {
				assert.Equal(t, tt.domain, got["domain"])
			}
		})
	}
}

func TestBuildEntry_ASNNetworkIncludesRange(t *testing.T) {
	entry := buildEntry(netip.MustParseAddr("2001:db8::1"), 1, dataset.IPResult{
		ASN: &dataset.ASNInfo{
			ASN:     64500,
			Network: netip.MustParsePrefix("2001:db8::/126"),
		},
	})

	assert.Equal(t, "2001:db8::/126", entry.ASN.Network.Prefix)
	assert.Equal(t, "2001:db8::", entry.ASN.Network.FirstIP)
	assert.Equal(t, "2001:db8::3", entry.ASN.Network.LastIP)
}

func TestNetworkInfo_IPv4Range(t *testing.T) {
	network := networkInfo(netip.MustParsePrefix("1.2.3.0/30"))

	assert.Equal(t, "1.2.3.0/30", network.Prefix)
	assert.Equal(t, "1.2.3.0", network.FirstIP)
	assert.Equal(t, "1.2.3.3", network.LastIP)
}

func makeIPList(n int) string {
	var result strings.Builder
	for i := range n {
		if i > 0 {
			result.WriteString("\n")
		}
		o1 := (i >> 16) & 0xff
		o2 := (i >> 8) & 0xff
		o3 := i & 0xff
		fmt.Fprintf(&result, "%d.%d.%d.1", o1, o2, o3)
	}
	return result.String()
}
