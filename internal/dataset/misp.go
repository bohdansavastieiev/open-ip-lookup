package dataset

import (
	"fmt"
	"net/netip"
	"os"
)

type mispWarninglist struct {
	List []jsonPrefix `json:"list"`
}

// loadMISPWarninglistPrefixes reads a MISP warninglist of CIDRs. Some lists hold bare addresses,
// which become single-address prefixes.
func loadMISPWarninglistPrefixes(path string) ([]netip.Prefix, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open JSON source %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	var warninglist mispWarninglist
	if err := decodeJSON(f, &warninglist); err != nil {
		return nil, fmt.Errorf("parse JSON source %q: %w", path, err)
	}

	prefixes := make([]netip.Prefix, 0, len(warninglist.List))
	seenPrefixes := make(map[netip.Prefix]struct{}, len(warninglist.List))
	for _, entry := range warninglist.List {
		if !entry.IsValid() {
			return nil, fmt.Errorf("%w, prefix: %q", ErrInvalidPrefix, entry)
		}
		prefix := entry.Masked()
		if _, ok := seenPrefixes[prefix]; ok {
			continue
		}
		seenPrefixes[prefix] = struct{}{}
		prefixes = append(prefixes, prefix)
	}
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("%w", ErrNoValidElements)
	}

	return prefixes, nil
}
