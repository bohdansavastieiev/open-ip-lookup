package dataset

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
)

var errSpamhausMetadata = errors.New("invalid Spamhaus metadata")

// spamhausLine holds the fields of any Spamhaus DROP NDJSON line: a CIDR record, an ASN record or
// the final metadata line.
type spamhausLine struct {
	CIDR      string `json:"cidr"`
	ASN       ASN    `json:"asn"`
	Type      string `json:"type"`
	Timestamp int64  `json:"timestamp"`
	Records   int    `json:"records"`
	Copyright string `json:"copyright"`
}

type spamhausMeta struct {
	copyright string
	timestamp int64
}

type spamhausPrefixes struct {
	prefixes []netip.Prefix
	meta     spamhausMeta
}

type spamhausASNs struct {
	asns []ASN
	meta spamhausMeta
}

func loadSpamhausDROPv4(path string) (spamhausPrefixes, error) {
	return loadSpamhausDROP(path, ipVersion4)
}

func loadSpamhausDROPv6(path string) (spamhausPrefixes, error) {
	return loadSpamhausDROP(path, ipVersion6)
}

func loadSpamhausDROP(path string, version ipVersion) (spamhausPrefixes, error) {
	var prefixes []netip.Prefix
	meta, err := scanSpamhaus(path, func(line spamhausLine) error {
		prefix, err := netip.ParsePrefix(line.CIDR)
		if err != nil {
			return fmt.Errorf("%w, prefix: %q", ErrInvalidPrefix, line.CIDR)
		}
		prefix = prefix.Masked()
		if !version.matchesPrefix(prefix) {
			return fmt.Errorf("%w, prefix: %q, expected: %s", ErrUnexpectedIPVersion, line.CIDR, version)
		}
		prefixes = append(prefixes, prefix)
		return nil
	})
	if err != nil {
		return spamhausPrefixes{}, err
	}
	return spamhausPrefixes{prefixes: prefixes, meta: meta}, nil
}

func loadSpamhausASNDROP(path string) (spamhausASNs, error) {
	var asns []ASN
	meta, err := scanSpamhaus(path, func(line spamhausLine) error {
		if !line.ASN.valid() {
			return fmt.Errorf("%w, ASN: %d", ErrInvalidASN, line.ASN)
		}
		asns = append(asns, line.ASN)
		return nil
	})
	if err != nil {
		return spamhausASNs{}, err
	}
	return spamhausASNs{asns: asns, meta: meta}, nil
}

// scanSpamhaus passes each record line to handle and checks the final metadata line against the
// number of records read.
func scanSpamhaus(path string, handle func(spamhausLine) error) (spamhausMeta, error) {
	f, err := os.Open(path)
	if err != nil {
		return spamhausMeta{}, fmt.Errorf("open NDJSON source %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	var meta *spamhausLine
	records := 0
	scanner := bufio.NewScanner(f)
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		if meta != nil {
			return spamhausMeta{}, fmt.Errorf("%w, line %d follows metadata", errSpamhausMetadata, lineNumber)
		}
		var line spamhausLine
		if err := json.Unmarshal(scanner.Bytes(), &line); err != nil {
			return spamhausMeta{}, fmt.Errorf("decode line %d: %w", lineNumber, err)
		}
		if line.Type == "metadata" {
			meta = &line
			continue
		}
		if err := handle(line); err != nil {
			return spamhausMeta{}, fmt.Errorf("line %d: %w", lineNumber, err)
		}
		records++
	}
	if err := scanner.Err(); err != nil {
		return spamhausMeta{}, fmt.Errorf("scan NDJSON source %q: %w", path, err)
	}
	if records == 0 {
		return spamhausMeta{}, fmt.Errorf("%w", ErrNoValidElements)
	}
	if meta == nil || meta.Timestamp <= 0 || meta.Copyright == "" || meta.Records != records {
		return spamhausMeta{}, fmt.Errorf("%w, records read: %d", errSpamhausMetadata, records)
	}

	return spamhausMeta{copyright: meta.Copyright, timestamp: meta.Timestamp}, nil
}
