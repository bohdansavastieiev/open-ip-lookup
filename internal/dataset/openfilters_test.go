package dataset

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeOpenFiltersArchive(t *testing.T, files map[string]string) string {
	t.Helper()

	root := t.TempDir()
	cidrDir := filepath.Join(root, "internet-scanners-main", "cidr")
	require.NoError(t, os.MkdirAll(cidrDir, 0o750))
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(cidrDir, name), []byte(content), 0o600))
	}
	return root
}

func TestLoadOpenFiltersScanners(t *testing.T) {
	path := writeOpenFiltersArchive(t, map[string]string{
		"acme_v4.txt":  "192.0.2.1/24\n198.51.100.0/24\n",
		"acme_v6.txt":  "2001:db8::/32\n",
		"beta_v4.txt":  "198.51.100.0/24\n",
		"other_v4.txt": "192.0.2.0/24\n198.18.0.0/24\n203.0.113.0/24\n203.0.113.0/24\n",
		"README.md":    "not a list\n",
		"zulu_v4.txt":  "203.0.113.0/24\n",
	})

	orgsByPrefix, err := loadOpenFiltersScanners(path)
	require.NoError(t, err)
	assert.Equal(t, map[netip.Prefix][]string{
		netip.MustParsePrefix("192.0.2.0/24"):    {"acme"},
		netip.MustParsePrefix("198.18.0.0/24"):   nil,
		netip.MustParsePrefix("198.51.100.0/24"): {"acme", "beta"},
		netip.MustParsePrefix("2001:db8::/32"):   {"acme"},
		netip.MustParsePrefix("203.0.113.0/24"):  {"zulu"},
	}, orgsByPrefix)
}

func TestLoadOpenFiltersScanners_ReturnsErrorForInvalidData(t *testing.T) {
	tests := []struct {
		name    string
		files   map[string]string
		wantErr error
	}{
		{
			name:    "invalid prefix",
			files:   map[string]string{"acme_v4.txt": "192.0.2.1\n"},
			wantErr: ErrInvalidPrefix,
		},
		{
			name:    "unexpected family",
			files:   map[string]string{"acme_v4.txt": "2001:db8::/32\n"},
			wantErr: ErrUnexpectedIPVersion,
		},
		{name: "no lists", files: map[string]string{"README.md": "x\n"}, wantErr: ErrNoValidElements},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			orgByPrefix, err := loadOpenFiltersScanners(writeOpenFiltersArchive(t, tt.files))
			require.ErrorIs(t, err, tt.wantErr)
			assert.Nil(t, orgByPrefix)
		})
	}
}

func TestLoadOpenFiltersScanners_ReturnsErrorForUnexpectedLayout(t *testing.T) {
	path := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(path, "cidr"), 0o750))
	require.NoError(t, os.WriteFile(filepath.Join(path, "README.md"), nil, 0o600))

	orgByPrefix, err := loadOpenFiltersScanners(path)
	require.ErrorIs(t, err, errOpenFiltersLayout)
	assert.Nil(t, orgByPrefix)
}
