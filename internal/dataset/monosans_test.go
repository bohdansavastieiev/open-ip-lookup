package dataset

import (
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/bohdansavastieiev/open-ip-lookup/internal/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const monosansTestJSON = `[
	{"protocol": "http", "username": null, "password": null, "host": "192.0.2.1", "port": 3128,
		"timeout": 0.2, "exit_ip": "192.0.2.1", "asn": null, "geolocation": null},
	{"protocol": "socks5", "username": "user", "password": "secret", "host": "192.0.2.1", "port": 1080,
		"timeout": 0.5, "exit_ip": "192.0.2.1", "asn": null, "geolocation": null},
	{"protocol": "http", "username": "user", "password": "secret", "host": "198.51.100.9", "port": 80,
		"timeout": 1.1, "exit_ip": "203.0.113.7", "asn": null, "geolocation": null},
	{"protocol": "http", "username": null, "password": null, "host": "2001:db8::9", "port": 8080,
		"timeout": 0.3, "exit_ip": "::ffff:198.51.100.4", "asn": null, "geolocation": null},
	{"protocol": "http", "username": null, "password": null, "host": "203.0.113.99", "port": 8080,
		"timeout": 0.9, "exit_ip": null, "asn": null, "geolocation": null}
]`

func writeMonosansFile(t *testing.T, name string, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestParseMonosansProxiesJSON_KeepsEveryExitIP(t *testing.T) {
	addrs, err := parseMonosansProxiesJSON(writeMonosansFile(t, "proxies.json", monosansTestJSON))

	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("203.0.113.7"),
		netip.MustParseAddr("198.51.100.4"),
	}, addrs)
}

func TestParseMonosansProxiesJSON_ReturnsErrorForInvalidData(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr error
	}{
		{name: "empty array", content: `[]`, wantErr: ErrNoValidElements},
		{name: "missing exit ip", content: `[{"host": "192.0.2.1"}]`, wantErr: ErrNoValidElements},
		{name: "null exit ip only", content: `[{"exit_ip": null}]`, wantErr: ErrNoValidElements},
		{name: "invalid exit ip", content: `[{"exit_ip": "not-an-ip"}]`, wantErr: ErrInvalidAddr},
		{
			name:    "ipv6 zone injection",
			content: `[{"exit_ip": "fe80::1%x\t2099-01-01\n203.0.113.7"}]`,
			wantErr: ErrInvalidAddr,
		},
		{name: "object", content: `{"exit_ip": "192.0.2.1"}`},
		{name: "trailing data", content: `[{"exit_ip": "192.0.2.1"}] []`},
		{name: "html", content: `<html>maintenance</html>`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeMonosansFile(t, "proxies.json", tt.content)
			addrs, err := parseMonosansProxiesJSON(path)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			} else {
				require.Error(t, err)
			}
			assert.Nil(t, addrs)
			assert.Error(t, ValidateMonosansRawJSON(path))
		})
	}
}

func TestLoadMonosansRollingFile(t *testing.T) {
	path := writeMonosansFile(t, "rolling.tsv", "192.0.2.1\t2026-12-01\n::ffff:198.51.100.4\t2026-11-20\n")

	lastSeen, err := loadMonosansRollingFile(path)

	require.NoError(t, err)
	assert.Equal(t, map[netip.Addr]time.Time{
		netip.MustParseAddr("192.0.2.1"):    time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		netip.MustParseAddr("198.51.100.4"): time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC),
	}, lastSeen)
}

func TestLoadMonosansRollingFile_ReturnsErrorForInvalidData(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr error
	}{
		{name: "empty file", content: "", wantErr: ErrNoValidElements},
		{name: "missing date", content: "192.0.2.1\n", wantErr: errInvalidMonosansProxies},
		{name: "invalid date", content: "192.0.2.1\t2026-13-01\n", wantErr: errInvalidMonosansProxies},
		{name: "datetime", content: "192.0.2.1\t2026-12-01T00:00Z\n", wantErr: errInvalidMonosansProxies},
		{name: "invalid ip", content: "not-an-ip\t2026-12-01\n", wantErr: ErrInvalidAddr},
		{name: "zoned ipv6", content: "fe80::1%eth0\t2026-12-01\n", wantErr: ErrInvalidAddr},
		{
			name:    "duplicate ip",
			content: "192.0.2.1\t2026-12-01\n192.0.2.1\t2026-12-02\n",
			wantErr: ErrDuplicateData,
		},
		{name: "empty line", content: "192.0.2.1\t2026-12-01\n\n198.51.100.4\t2026-12-01\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lastSeen, err := loadMonosansRollingFile(writeMonosansFile(t, "rolling.tsv", tt.content))
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			} else {
				require.Error(t, err)
			}
			assert.Nil(t, lastSeen)
		})
	}
}

func TestMergeMonosansProxies_StartsHistoryWithoutExistingFile(t *testing.T) {
	dir := t.TempDir()
	rawPath := writeMonosansFile(t, "proxies.json", monosansTestJSON)
	outPath := filepath.Join(dir, "merged.tsv")
	now := time.Date(2026, 12, 6, 15, 30, 0, 0, time.UTC)

	reset, err := MergeMonosansProxies(rawPath, filepath.Join(dir, "missing.tsv"), outPath, now)

	require.NoError(t, err)
	assert.False(t, reset)
	data, err := os.ReadFile(outPath)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.1\t2026-12-06\n"+
		"198.51.100.4\t2026-12-06\n"+
		"203.0.113.7\t2026-12-06\n", string(data))
}

func TestMergeMonosansProxies_RefreshesKeepsAndPrunes(t *testing.T) {
	rawPath := writeMonosansFile(t, "proxies.json", monosansTestJSON)
	existingPath := writeMonosansFile(t, "existing.tsv", "192.0.2.1\t2026-11-01\n"+
		"192.0.2.50\t2026-11-06\n"+
		"192.0.2.60\t2026-11-05\n"+
		"192.0.2.70\t2026-12-07\n"+
		"2001:db8::1\t2026-12-05\n")
	outPath := filepath.Join(t.TempDir(), "merged.tsv")
	now := time.Date(2026, 12, 6, 0, 0, 1, 0, time.UTC)

	reset, err := MergeMonosansProxies(rawPath, existingPath, outPath, now)

	require.NoError(t, err)
	assert.False(t, reset)
	data, err := os.ReadFile(outPath)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.1\t2026-12-06\n"+
		"192.0.2.50\t2026-11-06\n"+
		"198.51.100.4\t2026-12-06\n"+
		"203.0.113.7\t2026-12-06\n"+
		"2001:db8::1\t2026-12-05\n", string(data))
}

func TestMergeMonosansProxies_RebuildsCorruptExistingFile(t *testing.T) {
	rawPath := writeMonosansFile(t, "proxies.json", monosansTestJSON)
	existingPath := writeMonosansFile(t, "existing.tsv", "192.0.2.1\n")
	outPath := filepath.Join(t.TempDir(), "merged.tsv")
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	reset, err := MergeMonosansProxies(rawPath, existingPath, outPath, now)

	require.NoError(t, err)
	assert.True(t, reset)
	data, err := os.ReadFile(outPath)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.1\t2026-12-06\n"+
		"198.51.100.4\t2026-12-06\n"+
		"203.0.113.7\t2026-12-06\n", string(data))
}

func TestBuild_PublicProxyLastSeenFromMonosans(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	lastSeen := map[netip.Addr]time.Time{addr: utcDay(time.Now())}

	ds, err := build(snapshot{source.MonosansProxyList: lastSeen}, slog.New(slog.DiscardHandler))

	require.NoError(t, err)
	result := ds.Lookup(addr)
	assert.Equal(t, []IPFlag{IPFlagProxyHighConf}, result.Flags)
	assert.Equal(t, lastSeen[addr], result.PublicProxyLastSeen)
}

func TestLookup_PublicProxyByAge(t *testing.T) {
	tests := []struct {
		ageDays  int
		wantFlag IPFlag
	}{
		{ageDays: -1},
		{ageDays: 0, wantFlag: IPFlagProxyHighConf},
		{ageDays: 7, wantFlag: IPFlagProxyHighConf},
		{ageDays: 8, wantFlag: IPFlagProxyLowConf},
		{ageDays: 30, wantFlag: IPFlagProxyLowConf},
		{ageDays: 31},
	}

	for _, tt := range tests {
		t.Run(strconv.Itoa(tt.ageDays)+" days", func(t *testing.T) {
			ds, addr, lastSeen := newPublicProxyTestDataset(tt.ageDays)

			result := ds.Lookup(addr)

			if tt.wantFlag == 0 {
				assert.Empty(t, result.Flags)
				assert.True(t, result.PublicProxyLastSeen.IsZero())
				return
			}
			assert.Equal(t, []IPFlag{tt.wantFlag}, result.Flags)
			assert.Equal(t, lastSeen, result.PublicProxyLastSeen)
		})
	}
}

func TestLookup_PublicProxySuppressedByVPNAndTorExit(t *testing.T) {
	for _, relay := range []IPFlag{IPFlagVPN, IPFlagTorExit} {
		t.Run(relay.Label(), func(t *testing.T) {
			ds, addr, _ := newPublicProxyTestDataset(0)
			ds.ips[addr] = 0
			ds.ipEntries = append(ds.ipEntries, ipEntry{flags: relay})

			result := ds.Lookup(addr)

			assert.Equal(t, []IPFlag{relay}, result.Flags)
			assert.True(t, result.PublicProxyLastSeen.IsZero())
		})
	}
}

func TestLookup_PublicProxyKeepsDatacenter(t *testing.T) {
	tests := []struct {
		ageDays   int
		wantProxy IPFlag
	}{
		{ageDays: 0, wantProxy: IPFlagProxyHighConf},
		{ageDays: 8, wantProxy: IPFlagProxyLowConf},
	}

	for _, tt := range tests {
		ds, addr, lastSeen := newPublicProxyTestDataset(tt.ageDays)
		ds.prefixes.Insert(netip.MustParsePrefix("192.0.2.0/24"), 0)
		ds.prefixEntries = append(ds.prefixEntries, prefixEntry{flags: IPFlagDatacenter})

		result := ds.Lookup(addr)

		assert.Equal(t, []IPFlag{IPFlagDatacenter, tt.wantProxy}, result.Flags)
		assert.Equal(t, lastSeen, result.PublicProxyLastSeen)
	}
}

func TestLookup_RecentPublicProxyUpgradesAvastelPossibleProxy(t *testing.T) {
	ds, addr, lastSeen := newPublicProxyTestDataset(7)
	ds.ips[addr] = 0
	ds.ipEntries = append(ds.ipEntries, ipEntry{flags: IPFlagProxyLowConf})

	result := ds.Lookup(addr)

	assert.Equal(t, []IPFlag{IPFlagProxyHighConf}, result.Flags)
	assert.Equal(t, lastSeen, result.PublicProxyLastSeen)
}

func newPublicProxyTestDataset(ageDays int) (*Dataset, netip.Addr, time.Time) {
	now := time.Date(2026, 12, 6, 23, 59, 0, 0, time.UTC)
	lastSeen := utcDay(now).AddDate(0, 0, -ageDays)
	addr := netip.MustParseAddr("192.0.2.1")
	ds := newTestDataset()
	ds.now = func() time.Time { return now }
	ds.publicProxyLastSeen = map[netip.Addr]time.Time{addr: lastSeen}
	return &ds, addr, lastSeen
}
