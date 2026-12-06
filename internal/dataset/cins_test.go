package dataset

import (
	"bufio"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bohdansavastieiev/open-ip-lookup/internal/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const cinsTestList = "192.0.2.1\n2001:db8::7\n192.0.2.1\n::ffff:198.51.100.4\n"

func TestParseCINSArmyList_KeepsUniqueAddrs(t *testing.T) {
	addrs, err := parseCINSArmyList(writeTempScanFile(t, "ci-badguys.txt", cinsTestList))

	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("2001:db8::7"),
		netip.MustParseAddr("198.51.100.4"),
	}, addrs)
}

func TestParseCINSArmyList_ReturnsErrorForInvalidData(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr error
	}{
		{name: "empty file", content: "", wantErr: ErrNoValidElements},
		{name: "invalid ip", content: "192.0.2.1\nnot-an-ip\n", wantErr: ErrInvalidAddr},
		{name: "prefix", content: "192.0.2.0/24\n", wantErr: ErrInvalidAddr},
		{name: "zoned ipv6", content: "fe80::1%eth0\n", wantErr: ErrInvalidAddr},
		{name: "empty line", content: "192.0.2.1\n\n198.51.100.4\n", wantErr: errEmptyLine},
		{
			name:    "too many entries",
			content: strings.Repeat("192.0.2.1\n", cinsMaxEntries+1),
			wantErr: errInvalidCINSArmy,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeTempScanFile(t, "ci-badguys.txt", tt.content)
			addrs, err := parseCINSArmyList(path)
			require.ErrorIs(t, err, tt.wantErr)
			assert.Nil(t, addrs)
			assert.ErrorIs(t, ValidateCINSArmyRaw(path), tt.wantErr)
		})
	}
}

func TestMergeCINSArmy_RefreshesKeepsAndPrunes(t *testing.T) {
	rawPath := writeTempScanFile(t, "ci-badguys.txt", cinsTestList)
	existingPath := writeTempScanFile(t, "existing.tsv", "192.0.2.1\t2026-11-01\n"+
		"192.0.2.50\t2026-12-06\n"+
		"192.0.2.60\t2026-11-22\n"+
		"192.0.2.70\t2026-11-21\n"+
		"192.0.2.80\t2026-12-07\n")
	outPath := filepath.Join(t.TempDir(), "merged.tsv")
	now := time.Date(2026, 12, 6, 23, 59, 0, 0, time.UTC)

	reset, err := MergeCINSArmy(rawPath, existingPath, outPath, now)

	require.NoError(t, err)
	assert.False(t, reset)
	data, err := os.ReadFile(outPath)
	require.NoError(t, err)
	assert.Equal(t, "192.0.2.1\t2026-12-06\n"+
		"192.0.2.50\t2026-12-06\n"+
		"192.0.2.60\t2026-11-22\n"+
		"198.51.100.4\t2026-12-06\n"+
		"2001:db8::7\t2026-12-06\n", string(data))
}

func TestMergeCINSArmy_RebuildsCorruptExistingFile(t *testing.T) {
	corruptFiles := []struct {
		name    string
		content string
	}{
		{name: "missing date", content: "192.0.2.50\n"},
		{name: "empty line", content: "192.0.2.50\t2026-12-05\n\n192.0.2.60\t2026-12-05\n"},
		{name: "overlong line", content: strings.Repeat("a", bufio.MaxScanTokenSize+1) + "\n"},
		{name: "duplicate ip", content: "192.0.2.50\t2026-12-05\n192.0.2.50\t2026-12-04\n"},
	}

	for _, tc := range corruptFiles {
		t.Run(tc.name, func(t *testing.T) {
			rawPath := writeTempScanFile(t, "ci-badguys.txt", "203.0.113.7\n")
			existingPath := writeTempScanFile(t, "existing.tsv", tc.content)
			outPath := filepath.Join(t.TempDir(), "merged.tsv")
			now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)

			reset, err := MergeCINSArmy(rawPath, existingPath, outPath, now)

			require.NoError(t, err)
			assert.True(t, reset)
			data, err := os.ReadFile(outPath)
			require.NoError(t, err)
			assert.Equal(t, "203.0.113.7\t2026-12-06\n", string(data))
		})
	}
}

func TestBuild_CINSArmyLastSeen(t *testing.T) {
	addr := netip.MustParseAddr("192.0.2.1")
	lastSeen := map[netip.Addr]time.Time{addr: utcDay(time.Now())}

	ds, err := build(snapshot{source.CINSArmy: lastSeen}, slog.New(slog.DiscardHandler))

	require.NoError(t, err)
	result := ds.Lookup(addr)
	assert.Equal(t, []IPFlag{IPFlagHighRisk}, result.Flags)
	assert.Equal(t, &HighRiskInfo{CINSArmyLastSeen: lastSeen[addr]}, result.HighRisk)
}

func TestLookup_CINSArmyByAge(t *testing.T) {
	for _, ageDays := range []int{-1, 0, 14, 15} {
		t.Run(strconv.Itoa(ageDays)+" days", func(t *testing.T) {
			ds, addr, lastSeen := newCINSTestDataset(ageDays)

			result := ds.Lookup(addr)

			if ageDays < 0 || ageDays > cinsRetentionDays {
				assert.Empty(t, result.Flags)
				assert.Nil(t, result.HighRisk)
				return
			}
			assert.Equal(t, []IPFlag{IPFlagHighRisk}, result.Flags)
			assert.Equal(t, &HighRiskInfo{CINSArmyLastSeen: lastSeen}, result.HighRisk)
		})
	}
}

func TestLookup_CINSArmySuppressedByScanner(t *testing.T) {
	ds, addr, _ := newCINSTestDataset(0)
	ds.prefixes.Insert(netip.MustParsePrefix("192.0.2.0/24"), 0)
	ds.prefixEntries = append(ds.prefixEntries, prefixEntry{flags: IPFlagScanner})

	result := ds.Lookup(addr)

	assert.Equal(t, []IPFlag{IPFlagScanner}, result.Flags)
	assert.Nil(t, result.HighRisk)
}

func TestLookup_CINSArmyAlongsideSpamhausSubnet(t *testing.T) {
	subnet := netip.MustParsePrefix("192.0.2.0/24")
	tests := []struct {
		name    string
		scanner bool
	}{
		{name: "not scanner"},
		{name: "scanner", scanner: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ds, addr, lastSeen := newCINSTestDataset(3)
			ds.highRiskSubnets.Insert(subnet, subnet)
			want := &HighRiskInfo{Subnet: subnet, CINSArmyLastSeen: lastSeen}
			wantFlags := []IPFlag{IPFlagHighRisk}
			if tt.scanner {
				ds.prefixes.Insert(subnet, 0)
				ds.prefixEntries = append(ds.prefixEntries, prefixEntry{flags: IPFlagScanner})
				want = &HighRiskInfo{Subnet: subnet}
				wantFlags = []IPFlag{IPFlagScanner, IPFlagHighRisk}
			}

			result := ds.Lookup(addr)

			assert.Equal(t, wantFlags, result.Flags)
			assert.Equal(t, want, result.HighRisk)
		})
	}
}

func newCINSTestDataset(ageDays int) (*Dataset, netip.Addr, time.Time) {
	now := time.Date(2026, 12, 6, 23, 59, 0, 0, time.UTC)
	lastSeen := utcDay(now).AddDate(0, 0, -ageDays)
	addr := netip.MustParseAddr("192.0.2.1")
	ds := newTestDataset()
	ds.now = func() time.Time { return now }
	ds.cinsLastSeen = map[netip.Addr]time.Time{addr: lastSeen}
	return &ds, addr, lastSeen
}
