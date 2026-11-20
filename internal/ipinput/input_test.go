package ipinput

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testdata/cases.json is shared with input_test.js, which checks that the browser extracts the same IPs.
type parseCase struct {
	Name  string   `json:"name"`
	Input string   `json:"input"`
	IPs   []string `json:"ips"`
}

func TestParse_SharedCases(t *testing.T) {
	data, err := os.ReadFile("testdata/cases.json")
	require.NoError(t, err)
	var cases []parseCase
	require.NoError(t, json.Unmarshal(data, &cases))

	for _, tc := range cases {
		t.Run(tc.Name, func(t *testing.T) {
			want := make([]netip.Addr, 0, len(tc.IPs))
			for _, ip := range tc.IPs {
				want = append(want, netip.MustParseAddr(ip))
			}

			assert.Equal(t, want, Parse(tc.Input))
		})
	}
}

func TestParse_ReturnsCanonicalAddresses(t *testing.T) {
	ips := Parse("2001:0db8:0:0:0:0:0:0001")

	assert.Len(t, ips, 1)
	assert.Equal(t, "2001:db8::1", ips[0].String())
}
