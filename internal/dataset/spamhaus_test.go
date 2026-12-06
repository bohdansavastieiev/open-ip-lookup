package dataset

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeSpamhaus(t *testing.T, content string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "drop.json")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestLoadSpamhausDROPv4_AllowsDuplicateCIDRRecords(t *testing.T) {
	path := writeSpamhaus(t, `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"62.60.226.0/24","sblid":"SBL1","rir":"ripencc"}
{"cidr":"62.60.226.1/24","sblid":"SBL2","rir":"ripencc"}
{"type":"metadata","timestamp":1796489804,"size":1,"records":3,"copyright":"(c) Spamhaus"}
`)

	drop, err := loadSpamhausDROPv4(path)
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("1.10.16.0/20"),
		netip.MustParsePrefix("62.60.226.0/24"),
		netip.MustParsePrefix("62.60.226.0/24"),
	}, drop.prefixes)
	assert.Equal(t, spamhausMeta{copyright: "(c) Spamhaus", timestamp: 1796489804}, drop.meta)
}

func TestLoadSpamhausDROPv6(t *testing.T) {
	path := writeSpamhaus(t, `{"cidr":"2001:678:254::/48","sblid":"SBL697648","rir":"ripencc"}
{"type":"metadata","timestamp":1796394404,"size":1,"records":1,"copyright":"(c) Spamhaus"}
`)

	drop, err := loadSpamhausDROPv6(path)
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("2001:678:254::/48")}, drop.prefixes)
	assert.Equal(t, int64(1796394404), drop.meta.timestamp)
}

func TestLoadSpamhausASNDROP(t *testing.T) {
	path := writeSpamhaus(t, `{"asn":245,"rir":"arin","domain":"example.com","cc":"US","asname":"PRC-AS"}
{"asn":2601,"rir":"ripencc","domain":"example.net","cc":"UA","asname":"RADIOLINK-AS"}
{"type":"metadata","timestamp":1796570804,"size":1,"records":2,"copyright":"(c) Spamhaus"}
`)

	drop, err := loadSpamhausASNDROP(path)
	require.NoError(t, err)
	assert.Equal(t, []ASN{245, 2601}, drop.asns)
	assert.Equal(t, int64(1796570804), drop.meta.timestamp)
}

func TestLoadSpamhaus_ReturnsErrorForInvalidData(t *testing.T) {
	v4Record := `{"cidr":"192.0.2.0/24","sblid":"SBL1","rir":"arin"}` + "\n"
	meta := func(records string) string {
		return `{"type":"metadata","timestamp":1,"size":1,"records":` + records +
			`,"copyright":"(c) Spamhaus"}` + "\n"
	}
	tests := []struct {
		name    string
		load    func(string) error
		content string
		wantErr error
	}{
		{name: "empty file", load: loadDROPv4, content: "", wantErr: ErrNoValidElements},
		{name: "metadata only", load: loadDROPv4, content: meta("0"), wantErr: ErrNoValidElements},
		{name: "missing metadata", load: loadDROPv4, content: v4Record, wantErr: errSpamhausMetadata},
		{
			name:    "record count mismatch",
			load:    loadDROPv4,
			content: v4Record + meta("2"),
			wantErr: errSpamhausMetadata,
		},
		{
			name:    "record after metadata",
			load:    loadDROPv4,
			content: v4Record + meta("1") + v4Record,
			wantErr: errSpamhausMetadata,
		},
		{
			name:    "zero timestamp",
			load:    loadDROPv4,
			content: v4Record + `{"type":"metadata","timestamp":0,"records":1,"copyright":"(c) Spamhaus"}`,
			wantErr: errSpamhausMetadata,
		},
		{
			name:    "missing copyright",
			load:    loadDROPv4,
			content: v4Record + `{"type":"metadata","timestamp":1,"records":1}`,
			wantErr: errSpamhausMetadata,
		},
		{
			name:    "invalid CIDR",
			load:    loadDROPv4,
			content: `{"cidr":"192.0.2.0/33"}` + "\n" + meta("1"),
			wantErr: ErrInvalidPrefix,
		},
		{
			name:    "IPv6 in IPv4 list",
			load:    loadDROPv4,
			content: `{"cidr":"2001:db8::/32"}` + "\n" + meta("1"),
			wantErr: ErrUnexpectedIPVersion,
		},
		{
			name:    "IPv4 in IPv6 list",
			load:    loadDROPv6,
			content: v4Record + meta("1"),
			wantErr: ErrUnexpectedIPVersion,
		},
		{name: "zero ASN", load: loadASNDROP, content: `{"asn":0}` + "\n" + meta("1"), wantErr: ErrInvalidASN},
		{name: "missing ASN", load: loadASNDROP, content: v4Record + meta("1"), wantErr: ErrInvalidASN},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.ErrorIs(t, tt.load(writeSpamhaus(t, tt.content)), tt.wantErr)
		})
	}
}

func TestLoadSpamhaus_ReturnsErrorForMalformedLine(t *testing.T) {
	_, err := loadSpamhausDROPv4(writeSpamhaus(t, "<html>maintenance</html>\n"))
	require.Error(t, err)
}

func loadDROPv4(path string) error {
	_, err := loadSpamhausDROPv4(path)
	return err
}

func loadDROPv6(path string) error {
	_, err := loadSpamhausDROPv6(path)
	return err
}

func loadASNDROP(path string) error {
	_, err := loadSpamhausASNDROP(path)
	return err
}
