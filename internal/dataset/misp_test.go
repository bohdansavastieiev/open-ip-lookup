package dataset

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeMISPWarninglist(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "list.json")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestLoadMISPWarninglistPrefixes(t *testing.T) {
	path := writeMISPWarninglist(t, `{
		"name": "scanners",
		"list": ["192.0.2.1/24", "198.51.100.7", "2001:db8::1", "192.0.2.0/24"]
	}`)

	prefixes, err := loadMISPWarninglistPrefixes(path)
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.7/32"),
		netip.MustParsePrefix("2001:db8::1/128"),
	}, prefixes)
}

func TestLoadMISPWarninglistPrefixes_ReturnsErrorForInvalidData(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr error
	}{
		{name: "invalid entry", content: `{"list": ["not-an-ip"]}`, wantErr: ErrInvalidPrefix},
		{name: "null entry", content: `{"list": [null]}`, wantErr: ErrInvalidPrefix},
		{name: "empty list", content: `{"list": []}`, wantErr: ErrNoValidElements},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prefixes, err := loadMISPWarninglistPrefixes(writeMISPWarninglist(t, tt.content))
			require.ErrorIs(t, err, tt.wantErr)
			assert.Nil(t, prefixes)
		})
	}
}
