package dataset

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadTorProjectExitIPv4_ParsesAddrsAndSkipsComments(t *testing.T) {
	path := writeDatasetTestFile(t, "# exit list\n192.0.2.1\n198.51.100.2\n")

	addrs, err := loadTorProjectExitIPv4(path)
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("198.51.100.2"),
	}, addrs)
}

func TestLoadTorProjectExitIPv4_ReturnsErrorForUnexpectedAddressFamily(t *testing.T) {
	path := writeDatasetTestFile(t, "192.0.2.1\n2001:db8::1\n")

	addrs, err := loadTorProjectExitIPv4(path)
	require.ErrorIs(t, err, ErrUnexpectedIPVersion)
	assert.Nil(t, addrs)
}

func TestLoadTorProjectExitIPv4_ReturnsErrorForEmptyFile(t *testing.T) {
	path := writeDatasetTestFile(t, "")

	addrs, err := loadTorProjectExitIPv4(path)
	require.ErrorIs(t, err, ErrNoValidElements)
	assert.Nil(t, addrs)
}

func TestLoadTorProjectOnionooDetails_FlagsRelaysAndExits(t *testing.T) {
	path := testdataPath(t, "torproject/onionoo.json")

	flagsByAddr, err := loadTorProjectOnionooDetails(path)
	require.NoError(t, err)
	assert.Equal(t, map[netip.Addr]IPFlag{
		// Non-exit relay.
		netip.MustParseAddr("192.0.2.1"):   IPFlagTorRelay,
		netip.MustParseAddr("2001:db8::1"): IPFlagTorRelay,
		// IPv6 policy accepts ports; a later non-exit relay on the same IPv4 keeps the exit flag.
		netip.MustParseAddr("192.0.2.2"):   IPFlagTorExit,
		netip.MustParseAddr("2001:db8::2"): IPFlagTorExit,
		// IPv6 policy rejects only some ports; the exit address differs from the OR address.
		netip.MustParseAddr("192.0.2.3"):    IPFlagTorRelay,
		netip.MustParseAddr("198.51.100.3"): IPFlagTorExit,
		netip.MustParseAddr("2001:db8::3"):  IPFlagTorExit,
		// IPv6 policy rejects all ports.
		netip.MustParseAddr("192.0.2.4"):   IPFlagTorExit,
		netip.MustParseAddr("2001:db8::4"): IPFlagTorRelay,
		// No IPv6 policy summary.
		netip.MustParseAddr("192.0.2.5"):   IPFlagTorExit,
		netip.MustParseAddr("2001:db8::5"): IPFlagTorRelay,
	}, flagsByAddr)
}

func TestLoadTorProjectOnionooDetails_ReturnsErrorForNoRelays(t *testing.T) {
	path := writeDatasetTestFile(t, `{"relays":[]}`)

	flagsByAddr, err := loadTorProjectOnionooDetails(path)
	require.ErrorIs(t, err, ErrNoValidElements)
	assert.Nil(t, flagsByAddr)
}
