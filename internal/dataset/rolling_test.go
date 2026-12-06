package dataset

import (
	"bufio"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadRollingIPFile(t *testing.T) {
	path := writeTempScanFile(t, "rolling.tsv", "192.0.2.1\t2026-12-01\n::ffff:198.51.100.4\t2026-11-20\n")

	lastSeen, err := loadRollingIPFile(path)

	require.NoError(t, err)
	assert.Equal(t, map[netip.Addr]time.Time{
		netip.MustParseAddr("192.0.2.1"):    time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		netip.MustParseAddr("198.51.100.4"): time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC),
	}, lastSeen)
}

func TestLoadRollingIPFile_ReturnsErrorForInvalidData(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr error
	}{
		{name: "empty file", content: "", wantErr: ErrNoValidElements},
		{name: "missing date", content: "192.0.2.1\n", wantErr: errInvalidRollingFile},
		{name: "invalid date", content: "192.0.2.1\t2026-13-01\n", wantErr: errInvalidRollingFile},
		{name: "datetime", content: "192.0.2.1\t2026-12-01T00:00Z\n", wantErr: errInvalidRollingFile},
		{name: "invalid ip", content: "not-an-ip\t2026-12-01\n", wantErr: ErrInvalidAddr},
		{name: "zoned ipv6", content: "fe80::1%eth0\t2026-12-01\n", wantErr: ErrInvalidAddr},
		{
			name:    "duplicate ip",
			content: "192.0.2.1\t2026-12-01\n192.0.2.1\t2026-12-02\n",
			wantErr: ErrDuplicateData,
		},
		{
			name:    "empty line",
			content: "192.0.2.1\t2026-12-01\n\n198.51.100.4\t2026-12-01\n",
			wantErr: errEmptyLine,
		},
		{name: "overlong line", content: strings.Repeat("a", 70*1024) + "\n", wantErr: bufio.ErrTooLong},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lastSeen, err := loadRollingIPFile(writeTempScanFile(t, "rolling.tsv", tt.content))
			require.ErrorIs(t, err, tt.wantErr)
			assert.True(t, isRollingFormatError(err))
			assert.Nil(t, lastSeen)
		})
	}
}
