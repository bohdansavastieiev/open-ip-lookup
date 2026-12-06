package dataset

import (
	"bufio"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	publicProxyHighConfMaxDays = 7
	publicProxyRetentionDays   = 30
	monosansMaxEntries         = 200_000
	monosansDateFormat         = "2006-01-02"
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
		addr, err := parseMonosansAddr(proxy.ExitIP)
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

func parseMonosansAddr(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%w, addr: %q", ErrInvalidAddr, raw)
	}
	return addr.Unmap(), nil
}

// loadMonosansRollingFile reads the rolling "<ip>\t<YYYY-MM-DD>" file the updater keeps, mapping each
// proxy exit address to the UTC day it was last listed upstream.
func loadMonosansRollingFile(path string) (map[netip.Addr]time.Time, error) {
	lastSeen := make(map[netip.Addr]time.Time)
	counter, err := scanTextSource(path, 0, func(line string) (bool, error) {
		rawAddr, rawDate, ok := strings.Cut(line, "\t")
		if !ok {
			return false, fmt.Errorf("%w, line: %q", errInvalidMonosansProxies, line)
		}
		addr, err := parseMonosansAddr(rawAddr)
		if err != nil {
			return false, err
		}
		date, err := time.Parse(monosansDateFormat, rawDate)
		if err != nil {
			return false, fmt.Errorf("%w, date: %q", errInvalidMonosansProxies, rawDate)
		}
		if _, ok := lastSeen[addr]; ok {
			return false, fmt.Errorf("%w, addr: %v", ErrDuplicateData, addr)
		}
		lastSeen[addr] = date
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	if counter == 0 {
		return nil, fmt.Errorf("%w", ErrNoValidElements)
	}

	return lastSeen, nil
}

// MergeMonosansProxies writes to outPath the rolling file at existingPath with every exit address of
// the downloaded proxies.json at rawJSONPath marked as seen today, and drops entries outside the
// 0..publicProxyRetentionDays window. A missing or corrupt existing file starts an empty history,
// returning historyReset=true when an existing file had to be rebuilt.
func MergeMonosansProxies(rawJSONPath, existingPath, outPath string, now time.Time) (bool, error) {
	fresh, err := parseMonosansProxiesJSON(rawJSONPath)
	if err != nil {
		return false, err
	}
	var historyReset bool
	merged, err := loadMonosansRollingFile(existingPath)
	switch {
	case err == nil:
	case errors.Is(err, os.ErrNotExist):
		merged = make(map[netip.Addr]time.Time, len(fresh))
	case isMonosansFormatError(err):
		historyReset = true
		merged = make(map[netip.Addr]time.Time, len(fresh))
	default:
		return false, err
	}

	today := utcDay(now)
	for addr, lastSeen := range merged {
		ageDays := utcDayDiff(today, lastSeen)
		if ageDays < 0 || ageDays > publicProxyRetentionDays {
			delete(merged, addr)
		}
	}
	for _, addr := range fresh {
		merged[addr] = today
	}

	return historyReset, writeMonosansRollingFile(outPath, merged)
}

func isMonosansFormatError(err error) bool {
	return errors.Is(err, errInvalidMonosansProxies) ||
		errors.Is(err, ErrInvalidAddr) ||
		errors.Is(err, ErrDuplicateData) ||
		errors.Is(err, ErrNoValidElements) ||
		errors.Is(err, errEmptyLine) ||
		errors.Is(err, bufio.ErrTooLong)
}

func writeMonosansRollingFile(path string, lastSeen map[netip.Addr]time.Time) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create monosans rolling file %q: %w", path, err)
	}
	w := bufio.NewWriter(f)
	for _, addr := range slices.SortedFunc(maps.Keys(lastSeen), netip.Addr.Compare) {
		_, err := w.WriteString(addr.String() + "\t" + lastSeen[addr].Format(monosansDateFormat) + "\n")
		if err != nil {
			_ = f.Close()
			return fmt.Errorf("write monosans rolling file %q: %w", path, err)
		}
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return fmt.Errorf("flush monosans rolling file %q: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync monosans rolling file %q: %w", path, err)
	}
	return f.Close()
}

func utcDay(t time.Time) time.Time {
	return t.UTC().Truncate(24 * time.Hour)
}

// utcDayDiff returns how many whole days lastSeen, a UTC midnight, lies before today.
func utcDayDiff(today, lastSeen time.Time) int {
	return int(today.Sub(lastSeen) / (24 * time.Hour))
}
