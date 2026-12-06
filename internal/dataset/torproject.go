package dataset

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
)

type onionooDetails struct {
	Relays []onionooRelay `json:"relays"`
}

type onionooRelay struct {
	ExitAddresses       []netip.Addr         `json:"exit_addresses"`
	ORAddresses         []netip.AddrPort     `json:"or_addresses"`
	Flags               []string             `json:"flags"`
	ExitPolicyV6Summary onionooPolicySummary `json:"exit_policy_v6_summary"`
}

type onionooPolicySummary struct {
	Accept []string `json:"accept"`
	Reject []string `json:"reject"`
}

func loadTorProjectExitIPv4(path string) ([]netip.Addr, error) {
	addrs := make([]netip.Addr, 0)
	seenAddrs := make(map[netip.Addr]struct{})

	handleLine := func(line string) (bool, error) {
		if strings.HasPrefix(line, "#") {
			return false, nil
		}

		addr, err := netip.ParseAddr(line)
		if err != nil {
			return false, fmt.Errorf("%w, addr: %q", ErrInvalidAddr, line)
		}
		if !ipVersion4.matchesAddr(addr) {
			return false, fmt.Errorf("%w, addr: %q, expected: %s", ErrUnexpectedIPVersion, line, ipVersion4)
		}

		if _, ok := seenAddrs[addr]; ok {
			return false, fmt.Errorf("%w, addr: %v", ErrDuplicateData, addr)
		}

		seenAddrs[addr] = struct{}{}
		addrs = append(addrs, addr)

		return true, nil
	}

	counter, err := scanTextSource(path, 0, handleLine)
	if err != nil {
		return nil, err
	}
	if counter == 0 {
		return nil, fmt.Errorf("%w", ErrNoValidElements)
	}

	return addrs, nil
}

// loadTorProjectOnionooDetails flags every relay address as a Tor relay. Exit addresses and the IPv6
// addresses of exit relays that allow IPv6 exit traffic are flagged as Tor exits instead.
func loadTorProjectOnionooDetails(path string) (map[netip.Addr]IPFlag, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open JSON source %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	var details onionooDetails
	if err := decodeJSON(f, &details); err != nil {
		return nil, fmt.Errorf("parse JSON source %q: %w", path, err)
	}

	flagsByAddr := make(map[netip.Addr]IPFlag)
	setFlag := func(addr netip.Addr, flag IPFlag) {
		if flagsByAddr[addr] != IPFlagTorExit {
			flagsByAddr[addr] = flag
		}
	}
	for _, relay := range details.Relays {
		exitsIPv6 := relay.exitsIPv6()
		for _, addrPort := range relay.ORAddresses {
			if exitsIPv6 && addrPort.Addr().Is6() {
				setFlag(addrPort.Addr(), IPFlagTorExit)
			} else {
				setFlag(addrPort.Addr(), IPFlagTorRelay)
			}
		}
		for _, addr := range relay.ExitAddresses {
			setFlag(addr, IPFlagTorExit)
		}
	}
	if len(flagsByAddr) == 0 {
		return nil, fmt.Errorf("%w", ErrNoValidElements)
	}

	return flagsByAddr, nil
}

// exitsIPv6 reports whether the relay is an exit whose IPv6 policy allows at least one port.
func (r onionooRelay) exitsIPv6() bool {
	if !slices.Contains(r.Flags, "Exit") {
		return false
	}
	policy := r.ExitPolicyV6Summary
	return len(policy.Accept) > 0 ||
		(len(policy.Reject) > 0 && !slices.Equal(policy.Reject, []string{"1-65535"}))
}
