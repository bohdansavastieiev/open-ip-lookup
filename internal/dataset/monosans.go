package dataset

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"time"
)

const (
	publicProxyHighConfMaxDays = 7
	publicProxyRetentionDays   = 30
	monosansMaxEntries         = 200_000
)

var errInvalidMonosansProxies = errors.New("invalid monosans proxy list")

// monosansProxy holds the only field used from a monosans proxy entry: the address the proxy
// exits from. Credentials, host, ASN and geolocation are ignored.
type monosansProxy struct {
	ExitIP string `json:"exit_ip"`
}

// ValidateMonosansRawJSON checks a downloaded proxies.json before it is merged into the rolling file.
func ValidateMonosansRawJSON(path string) error {
	_, err := parseMonosansProxiesJSON(path)
	return err
}

func parseMonosansProxiesJSON(path string) ([]netip.Addr, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open JSON source %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	var addrs []netip.Addr
	seen := make(map[netip.Addr]struct{})
	entries := 0
	_, err = decodeJSONArray(f, func(proxy monosansProxy) error {
		entries++
		if entries > monosansMaxEntries {
			return fmt.Errorf("%w: exceeds %d entries", errInvalidMonosansProxies, monosansMaxEntries)
		}
		if proxy.ExitIP == "" {
			return nil
		}
		addr, err := parseStrictAddr(proxy.ExitIP)
		if err != nil {
			return err
		}
		if _, ok := seen[addr]; !ok {
			seen[addr] = struct{}{}
			addrs = append(addrs, addr)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("parse JSON source %q: %w", path, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w", ErrNoValidElements)
	}

	return addrs, nil
}

// MergeMonosansProxies folds every exit address of the downloaded proxies.json at rawJSONPath into the
// rolling file with publicProxyRetentionDays retention; see mergeRollingIPFile.
func MergeMonosansProxies(rawJSONPath, existingPath, outPath string, now time.Time) (bool, error) {
	fresh, err := parseMonosansProxiesJSON(rawJSONPath)
	if err != nil {
		return false, err
	}
	return mergeRollingIPFile(fresh, existingPath, outPath, now, publicProxyRetentionDays)
}
