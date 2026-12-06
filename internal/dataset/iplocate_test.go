package dataset

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const iplocateTestHeader = "network,asn,country_code,name,org,domain\n"

func TestLoadIPLocateASNDomains_ParsesObservedFormat(t *testing.T) {
	path := writeTestZip(t, map[string]string{
		"ip-to-asn-20261206.csv": iplocateTestHeader +
			"1.0.0.0/24,13335,US,CLOUDFLARENET,\"Cloudflare, Inc.\",cloudflare.com\n" +
			"1.1.1.0/24,13335,US,CLOUDFLARENET,\"Cloudflare, Inc.\",cloudflare.com\n" +
			"1.0.4.0/24, 38803 ,AU,GTELECOM-AS-AP,Gtelecom Pty Ltd, gtelecom.com.au \n" +
			"2.0.0.0/24,64500,US,NO-DOMAIN,No Domain LLC,\n",
	})

	domains, err := loadIPLocateASNDomains(path)
	require.NoError(t, err)
	assert.Equal(t, map[ASN]string{13335: "cloudflare.com", 38803: "gtelecom.com.au"}, domains)
}

func TestLoadIPLocateASNDomains_ReturnsErrorForInvalidData(t *testing.T) {
	tests := []struct {
		name    string
		files   map[string]string
		wantErr error
	}{
		{
			name:    "invalid ASN",
			files:   map[string]string{"a.csv": iplocateTestHeader + "1.0.0.0/24,AS1,US,N,O,example.com\n"},
			wantErr: ErrInvalidASN,
		},
		{
			name:    "empty ASN",
			files:   map[string]string{"a.csv": iplocateTestHeader + "1.0.0.0/24,,US,N,O,example.com\n"},
			wantErr: ErrInvalidASN,
		},
		{
			name:    "zero ASN",
			files:   map[string]string{"a.csv": iplocateTestHeader + "1.0.0.0/24,0,US,N,O,example.com\n"},
			wantErr: ErrInvalidASN,
		},
		{
			name: "conflicting domains",
			files: map[string]string{"a.csv": iplocateTestHeader +
				"1.0.0.0/24,64500,US,N,O,example.com\n" +
				"2.0.0.0/24,64500,US,N,O,example.net\n"},
			wantErr: ErrDuplicateData,
		},
		{
			name:    "missing domain column",
			files:   map[string]string{"a.csv": "network,asn\n1.0.0.0/24,64500\n"},
			wantErr: errIPLocateMissingColumn,
		},
		{
			name:    "no domains",
			files:   map[string]string{"a.csv": iplocateTestHeader + "1.0.0.0/24,64500,US,N,O,\n"},
			wantErr: ErrNoValidElements,
		},
		{
			name:    "no CSV file",
			files:   map[string]string{"README.md": "readme\n"},
			wantErr: errIPLocateCSVCount,
		},
		{
			name: "multiple CSV files",
			files: map[string]string{
				"a.csv": iplocateTestHeader + "1.0.0.0/24,64500,US,N,O,example.com\n",
				"b.CSV": iplocateTestHeader + "1.0.0.0/24,64500,US,N,O,example.com\n",
			},
			wantErr: errIPLocateCSVCount,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			domains, err := loadIPLocateASNDomains(writeTestZip(t, tt.files))
			require.ErrorIs(t, err, tt.wantErr)
			assert.Nil(t, domains)
		})
	}
}

func TestLoadIPLocateASNDomains_ReturnsErrorForInvalidFile(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{name: "not a zip", content: "version https://git-lfs.github.com/spec/v1\n"},
		{name: "empty", content: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "iplocate.csv.zip")
			require.NoError(t, os.WriteFile(path, []byte(tt.content), 0o600))

			domains, err := loadIPLocateASNDomains(path)
			require.Error(t, err)
			assert.Nil(t, domains)
		})
	}
}

func TestLoadIPLocateASNDomains_ReturnsErrorForEmptyCSV(t *testing.T) {
	domains, err := loadIPLocateASNDomains(writeTestZip(t, map[string]string{"a.csv": ""}))
	require.Error(t, err)
	assert.Nil(t, domains)
}

func TestLoadIPLocateASNDomainsWithLimit_ReturnsErrorForOversizedCSV(t *testing.T) {
	csv := iplocateTestHeader + "1.0.0.0/24,64500,US,N,O,example.com\n"
	path := writeTestZip(t, map[string]string{"a.csv": csv})

	domains, err := loadIPLocateASNDomainsWithLimit(path, int64(len(csv)-1))
	require.ErrorIs(t, err, errIPLocateCSVTooLarge)
	assert.Nil(t, domains)

	domains, err = loadIPLocateASNDomainsWithLimit(path, int64(len(csv)))
	require.NoError(t, err)
	assert.Equal(t, map[ASN]string{64500: "example.com"}, domains)
}

func writeTestZip(t *testing.T, files map[string]string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "test.zip")
	f, err := os.Create(path)
	require.NoError(t, err)
	zw := zip.NewWriter(f)
	for name, content := range files {
		w, err := zw.Create(name)
		require.NoError(t, err)
		_, err = w.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	require.NoError(t, f.Close())
	return path
}
