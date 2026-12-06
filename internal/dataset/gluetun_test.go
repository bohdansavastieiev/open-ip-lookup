package dataset

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeGluetunArchive(t *testing.T, files map[string]string) string {
	t.Helper()

	root := t.TempDir()
	serversDir := filepath.Join(root, "gluetun-servers-main", "pkg", "servers")
	require.NoError(t, os.MkdirAll(serversDir, 0o750))
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(serversDir, name), []byte(content), 0o600))
	}
	return root
}

func TestLoadGluetunServersAt(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	freshTS := now.Add(-48 * time.Hour).Unix()
	staleTS := now.Add(-(gluetunMaxProviderAge + time.Hour)).Unix()

	path := writeGluetunArchive(t, map[string]string{
		"manifest.json": `{"nordvpn":{"filepath":"/gluetun/servers/nordvpn.json"}}`,
		"README.md":     "not json",
		"airvpn.json": fmt.Sprintf(
			`{"timestamp":%d,"servers":[{"ips":["198.51.100.1","2001:db8::1"]}]}`,
			freshTS,
		),
		"hidemyass.json": fmt.Sprintf(
			`{"timestamp":%d,"servers":[{"ips":["203.0.113.1"]}]}`,
			staleTS,
		),
		"nordvpn.json": fmt.Sprintf(
			`{"timestamp":%d,"servers":[{"ips":["198.51.100.1","::ffff:192.0.2.5"]}]}`,
			freshTS,
		),
		"zero_ts.json": `{"timestamp":0,"servers":[{"ips":["203.0.113.2"]}]}`,
	})

	got, err := loadGluetunServersAt(path, now)
	require.NoError(t, err)
	assert.Equal(t, map[netip.Addr]string{
		netip.MustParseAddr("198.51.100.1"): "airvpn",
		netip.MustParseAddr("2001:db8::1"):  "airvpn",
		netip.MustParseAddr("192.0.2.5"):    "nordvpn",
	}, got)
}

func TestLoadGluetunServersAt_ReturnsErrorForInvalidData(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	freshTS := now.Add(-24 * time.Hour).Unix()
	staleTS := now.Add(-(gluetunMaxProviderAge + time.Hour)).Unix()

	tests := []struct {
		name    string
		files   map[string]string
		wantErr error
	}{
		{
			name: "invalid address",
			files: map[string]string{
				"nordvpn.json": fmt.Sprintf(`{"timestamp":%d,"servers":[{"ips":["not-an-ip"]}]}`, freshTS),
			},
			wantErr: ErrInvalidAddr,
		},
		{
			name: "zoned ipv6 address",
			files: map[string]string{
				"nordvpn.json": fmt.Sprintf(`{"timestamp":%d,"servers":[{"ips":["fe80::1%%eth0"]}]}`, freshTS),
			},
			wantErr: ErrInvalidAddr,
		},
		{
			name: "only stale providers",
			files: map[string]string{
				"hidemyass.json": fmt.Sprintf(`{"timestamp":%d,"servers":[{"ips":["203.0.113.1"]}]}`, staleTS),
			},
			wantErr: ErrNoValidElements,
		},
		{
			name:    "no provider files",
			files:   map[string]string{"manifest.json": `{}`},
			wantErr: ErrNoValidElements,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := loadGluetunServersAt(writeGluetunArchive(t, tt.files), now)
			require.ErrorIs(t, err, tt.wantErr)
			assert.Nil(t, got)
		})
	}
}

func TestLoadGluetunServersAt_ReturnsErrorForMalformedJSON(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	path := writeGluetunArchive(t, map[string]string{"nordvpn.json": `{bad`})

	got, err := loadGluetunServersAt(path, now)
	require.Error(t, err)
	assert.Nil(t, got)
}

func TestLoadGluetunServersAt_ReturnsErrorForUnexpectedLayout(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	path := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(path, "pkg", "servers"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(path, "README.md"), nil, 0o600))

	got, err := loadGluetunServersAt(path, now)
	require.ErrorIs(t, err, errArchiveLayout)
	assert.Nil(t, got)
}
