package dataset

import (
	"fmt"
	"net/netip"
	"os"
	"strings"
)

type crawlerPrefixList struct {
	Prefixes []crawlerPrefixEntry `json:"prefixes"`
}

type crawlerPrefixEntry struct {
	IPv4Prefix string `json:"ipv4Prefix"`
	IPv6Prefix string `json:"ipv6Prefix"`
}

// loadCrawlerPrefixes reads a crawler IP range JSON file with a top-level "prefixes" array of
// {"ipv4Prefix": "..."} and/or {"ipv6Prefix": "..."} entries.
func loadCrawlerPrefixes(path string) ([]netip.Prefix, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open JSON source %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	var list crawlerPrefixList
	if err := decodeJSON(f, &list); err != nil {
		return nil, fmt.Errorf("parse JSON source %q: %w", path, err)
	}

	prefixes := make([]netip.Prefix, 0, len(list.Prefixes))
	seen := make(map[netip.Prefix]struct{}, len(list.Prefixes))
	for _, entry := range list.Prefixes {
		prefix, err := parseCrawlerPrefix(entry)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[prefix]; ok {
			continue
		}
		seen[prefix] = struct{}{}
		prefixes = append(prefixes, prefix)
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("%w", ErrNoValidElements)
	}

	return prefixes, nil
}

func parseCrawlerPrefix(entry crawlerPrefixEntry) (netip.Prefix, error) {
	v4 := strings.TrimSpace(entry.IPv4Prefix)
	v6 := strings.TrimSpace(entry.IPv6Prefix)
	switch {
	case v4 != "" && v6 == "":
		pfx, err := netip.ParsePrefix(v4)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%w: %q: %w", ErrInvalidPrefix, v4, err)
		}
		if !pfx.Addr().Is4() {
			return netip.Prefix{}, fmt.Errorf("%w: expected IPv4, got %q", ErrUnexpectedIPVersion, v4)
		}
		return pfx.Masked(), nil
	case v6 != "" && v4 == "":
		pfx, err := netip.ParsePrefix(v6)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%w: %q: %w", ErrInvalidPrefix, v6, err)
		}
		if !pfx.Addr().Is6() {
			return netip.Prefix{}, fmt.Errorf("%w: expected IPv6, got %q", ErrUnexpectedIPVersion, v6)
		}
		return pfx.Masked(), nil
	default:
		return netip.Prefix{}, fmt.Errorf("%w: entry must set exactly one prefix", ErrInvalidPrefix)
	}
}
