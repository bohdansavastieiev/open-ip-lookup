package dataset

import (
	"fmt"
	"net/netip"
)

func loadX4bnetIPv4Prefixes(path string) ([]netip.Prefix, error) {
	return loadX4bnetPrefixes(path, ipVersion4)
}

func loadX4bnetIPv6Prefixes(path string) ([]netip.Prefix, error) {
	return loadX4bnetPrefixes(path, ipVersion6)
}

func loadX4bnetPrefixes(path string, version ipVersion) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0)
	seenPrefixes := make(map[netip.Prefix]struct{})

	handleLine := func(line string) (bool, error) {
		prefix, err := netip.ParsePrefix(line)
		if err != nil {
			return false, fmt.Errorf("%w, prefix: %q", ErrInvalidPrefix, line)
		}
		prefix = prefix.Masked()
		if !version.matchesPrefix(prefix) {
			return false, fmt.Errorf("%w, prefix: %q, expected: %s", ErrUnexpectedIPVersion, line, version)
		}

		if _, ok := seenPrefixes[prefix]; ok {
			return false, fmt.Errorf("%w, prefix: %v", ErrDuplicateData, prefix)
		}

		seenPrefixes[prefix] = struct{}{}
		prefixes = append(prefixes, prefix)

		return true, nil
	}

	counter, err := scanTextSource(path, 0, handleLine)
	if err != nil {
		return nil, err
	}
	if counter == 0 {
		return nil, fmt.Errorf("%w", ErrNoValidElements)
	}

	return prefixes, nil
}
