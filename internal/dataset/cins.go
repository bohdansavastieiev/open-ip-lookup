package dataset

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
)

const (
	cinsRetentionDays = 14
	cinsMaxEntries    = 200_000
)

var errInvalidCINSArmy = errors.New("invalid CINS Army list")

// ValidateCINSArmyRaw checks a downloaded ci-badguys.txt before it is merged into the rolling file.
func ValidateCINSArmyRaw(path string) error {
	_, err := parseCINSArmyList(path)
	return err
}

func parseCINSArmyList(path string) ([]netip.Addr, error) {
	var addrs []netip.Addr
	seen := make(map[netip.Addr]struct{})
	entries := 0
	_, err := scanTextSource(path, 0, func(line string) (bool, error) {
		entries++
		if entries > cinsMaxEntries {
			return false, fmt.Errorf("%w: exceeds %d entries", errInvalidCINSArmy, cinsMaxEntries)
		}
		addr, err := parseStrictAddr(line)
		if err != nil {
			return false, err
		}
		if _, ok := seen[addr]; ok {
			return false, nil
		}
		seen[addr] = struct{}{}
		addrs = append(addrs, addr)
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w", ErrNoValidElements)
	}

	return addrs, nil
}

// MergeCINSArmy folds every address of the downloaded ci-badguys.txt at rawPath into the rolling file
// with cinsRetentionDays retention; see mergeRollingIPFile.
func MergeCINSArmy(rawPath, existingPath, outPath string, now time.Time) (bool, error) {
	fresh, err := parseCINSArmyList(rawPath)
	if err != nil {
		return false, err
	}
	return mergeRollingIPFile(fresh, existingPath, outPath, now, cinsRetentionDays)
}
