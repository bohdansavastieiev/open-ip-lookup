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

const rollingDateFormat = "2006-01-02"

var errInvalidRollingFile = errors.New("invalid rolling IP file")

func parseStrictAddr(raw string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("%w, addr: %q", ErrInvalidAddr, raw)
	}
	return addr.Unmap(), nil
}

// loadRollingIPFile reads a rolling "<ip>\t<YYYY-MM-DD>" file the updater keeps, mapping each address
// to the UTC day it was last listed upstream.
func loadRollingIPFile(path string) (map[netip.Addr]time.Time, error) {
	lastSeen := make(map[netip.Addr]time.Time)
	counter, err := scanTextSource(path, 0, func(line string) (bool, error) {
		rawAddr, rawDate, ok := strings.Cut(line, "\t")
		if !ok {
			return false, fmt.Errorf("%w, line: %q", errInvalidRollingFile, line)
		}
		addr, err := parseStrictAddr(rawAddr)
		if err != nil {
			return false, err
		}
		date, err := time.Parse(rollingDateFormat, rawDate)
		if err != nil {
			return false, fmt.Errorf("%w, date: %q", errInvalidRollingFile, rawDate)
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

// mergeRollingIPFile writes to outPath the rolling file at existingPath with every fresh address
// marked as seen today, and drops entries outside the 0..retentionDays window. A missing or corrupt
// existing file starts an empty history, returning historyReset=true when an existing file had to be
// rebuilt.
func mergeRollingIPFile(
	fresh []netip.Addr,
	existingPath, outPath string,
	now time.Time,
	retentionDays int,
) (bool, error) {
	var historyReset bool
	merged, err := loadRollingIPFile(existingPath)
	switch {
	case err == nil:
	case errors.Is(err, os.ErrNotExist):
		merged = make(map[netip.Addr]time.Time, len(fresh))
	case isRollingFormatError(err):
		historyReset = true
		merged = make(map[netip.Addr]time.Time, len(fresh))
	default:
		return false, err
	}

	today := utcDay(now)
	for addr, lastSeen := range merged {
		ageDays := utcDayDiff(today, lastSeen)
		if ageDays < 0 || ageDays > retentionDays {
			delete(merged, addr)
		}
	}
	for _, addr := range fresh {
		merged[addr] = today
	}

	return historyReset, writeRollingIPFile(outPath, merged)
}

func isRollingFormatError(err error) bool {
	return errors.Is(err, errInvalidRollingFile) ||
		errors.Is(err, ErrInvalidAddr) ||
		errors.Is(err, ErrDuplicateData) ||
		errors.Is(err, ErrNoValidElements) ||
		errors.Is(err, errEmptyLine) ||
		errors.Is(err, bufio.ErrTooLong)
}

func writeRollingIPFile(path string, lastSeen map[netip.Addr]time.Time) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create rolling file %q: %w", path, err)
	}
	w := bufio.NewWriter(f)
	for _, addr := range slices.SortedFunc(maps.Keys(lastSeen), netip.Addr.Compare) {
		_, err := w.WriteString(addr.String() + "\t" + lastSeen[addr].Format(rollingDateFormat) + "\n")
		if err != nil {
			_ = f.Close()
			return fmt.Errorf("write rolling file %q: %w", path, err)
		}
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		return fmt.Errorf("flush rolling file %q: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync rolling file %q: %w", path, err)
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
