package dataset

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// loadOpenFiltersScanners maps each scanner prefix to its distinct organization slugs in file name
// order. The "other" file holds scanners with no organization, so its prefixes map to nil unless a
// named file also lists them.
func loadOpenFiltersScanners(path string) (map[netip.Prefix][]string, error) {
	cidrDir, err := githubArchiveSubdir(path, "cidr")
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(cidrDir)
	if err != nil {
		return nil, fmt.Errorf("read cidr directory: %w", err)
	}

	orgsByPrefix := make(map[netip.Prefix][]string)
	for _, entry := range entries {
		org, version, ok := parseOpenFiltersFileName(entry.Name())
		if !ok || !entry.Type().IsRegular() {
			continue
		}
		if org == "other" {
			org = ""
		}

		_, err := scanTextSource(filepath.Join(cidrDir, entry.Name()), 0, func(line string) (bool, error) {
			prefix, err := netip.ParsePrefix(line)
			if err != nil {
				return false, fmt.Errorf("%w, prefix: %q", ErrInvalidPrefix, line)
			}
			prefix = prefix.Masked()
			if !version.matchesPrefix(prefix) {
				return false, fmt.Errorf(
					"%w, prefix: %q, expected: %s",
					ErrUnexpectedIPVersion,
					line,
					version,
				)
			}
			orgs, exists := orgsByPrefix[prefix]
			if !exists {
				orgsByPrefix[prefix] = nil
			}
			if org != "" && !slices.Contains(orgs, org) {
				orgsByPrefix[prefix] = append(orgs, org)
			}
			return true, nil
		})
		if err != nil {
			return nil, err
		}
	}
	if len(orgsByPrefix) == 0 {
		return nil, fmt.Errorf("%w", ErrNoValidElements)
	}

	return orgsByPrefix, nil
}

func parseOpenFiltersFileName(name string) (string, ipVersion, bool) {
	if org, ok := strings.CutSuffix(name, "_v4.txt"); ok {
		return org, ipVersion4, true
	}
	if org, ok := strings.CutSuffix(name, "_v6.txt"); ok {
		return org, ipVersion6, true
	}
	return "", 0, false
}
