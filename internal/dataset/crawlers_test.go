package dataset

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadCrawlerPrefixes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crawlers.json")
	content := `{
		"creationTime": "2026-12-04T15:56:14.000000",
		"prefixes": [
			{"ipv4Prefix": "5.39.1.225/27"},
			{"ipv4Prefix": "5.39.1.224/27"},
			{"ipv6Prefix": "2001:4860:4801:2008::1/64"}
		]
	}`
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	got, err := loadCrawlerPrefixes(path)
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("5.39.1.224/27"),
		netip.MustParsePrefix("2001:4860:4801:2008::/64"),
	}, got)
}

func TestLoadCrawlerPrefixes_ReturnsErrorForInvalidData(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr error
	}{
		{
			name:    "empty prefixes",
			content: `{"prefixes": []}`,
			wantErr: ErrNoValidElements,
		},
		{
			name:    "invalid ipv4 prefix",
			content: `{"prefixes": [{"ipv4Prefix": "not-a-cidr"}]}`,
			wantErr: ErrInvalidPrefix,
		},
		{
			name:    "ipv6 in ipv4Prefix",
			content: `{"prefixes": [{"ipv4Prefix": "2001:db8::/32"}]}`,
			wantErr: ErrUnexpectedIPVersion,
		},
		{
			name:    "ipv4 in ipv6Prefix",
			content: `{"prefixes": [{"ipv6Prefix": "192.0.2.0/24"}]}`,
			wantErr: ErrUnexpectedIPVersion,
		},
		{
			name:    "entry with neither prefix",
			content: `{"prefixes": [{}]}`,
			wantErr: ErrInvalidPrefix,
		},
		{
			name:    "entry with both prefixes",
			content: `{"prefixes": [{"ipv4Prefix": "192.0.2.0/24", "ipv6Prefix": "2001:db8::/32"}]}`,
			wantErr: ErrInvalidPrefix,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "crawlers.json")
			require.NoError(t, os.WriteFile(path, []byte(tt.content), 0o600))

			_, err := loadCrawlerPrefixes(path)
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}
