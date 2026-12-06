package dataset

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadX4bnetPrefixes_MasksPrefixes(t *testing.T) {
	path := testdataPath(t, "x4bnet/masked-prefix.txt")

	prefixes, err := loadX4bnetPrefixes(path, ipVersion4)
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, prefixes)
}

func TestLoadX4bnetPrefixes_ReturnsErrorForUnexpectedAddressFamily(t *testing.T) {
	path := testdataPath(t, "x4bnet/wrong-family.txt")

	prefixes, err := loadX4bnetPrefixes(path, ipVersion4)
	require.ErrorIs(t, err, ErrUnexpectedIPVersion)
	assert.Nil(t, prefixes)
}

func TestLoadX4bnetPrefixes_ReturnsErrorForDuplicateCanonicalPrefix(t *testing.T) {
	path := testdataPath(t, "x4bnet/duplicate-canonical-prefix.txt")

	prefixes, err := loadX4bnetPrefixes(path, ipVersion4)
	require.ErrorIs(t, err, ErrDuplicateData)
	assert.Nil(t, prefixes)
}

func TestLoadX4bnetIPv6Prefixes(t *testing.T) {
	validPath := filepath.Join(t.TempDir(), "v6.txt")
	require.NoError(t, os.WriteFile(validPath, []byte("2001:db8::1/64\n"), 0o600))

	prefixes, err := loadX4bnetIPv6Prefixes(validPath)
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("2001:db8::/64")}, prefixes)

	wrongPath := filepath.Join(t.TempDir(), "v4.txt")
	require.NoError(t, os.WriteFile(wrongPath, []byte("192.0.2.0/24\n"), 0o600))

	prefixes, err = loadX4bnetIPv6Prefixes(wrongPath)
	require.ErrorIs(t, err, ErrUnexpectedIPVersion)
	assert.Nil(t, prefixes)
}
