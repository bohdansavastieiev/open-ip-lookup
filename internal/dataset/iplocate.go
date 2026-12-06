package dataset

import (
	"archive/zip"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

const maxIPLocateCSVBytes = 256 << 20

var (
	errIPLocateCSVCount      = errors.New("expected exactly one CSV file in zip")
	errIPLocateCSVTooLarge   = errors.New("CSV exceeds size limit")
	errIPLocateMissingColumn = errors.New("missing CSV column")
)

// loadIPLocateASNDomains streams the CSV inside the IPLocate zip and keeps only the domain of each ASN.
func loadIPLocateASNDomains(path string) (map[ASN]string, error) {
	return loadIPLocateASNDomainsWithLimit(path, maxIPLocateCSVBytes)
}

func loadIPLocateASNDomainsWithLimit(path string, maxCSVBytes int64) (map[ASN]string, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("open zip source %q: %w", path, err)
	}
	defer func() { _ = zr.Close() }()

	var csvFiles []*zip.File
	for _, f := range zr.File {
		if f.Mode().IsRegular() && strings.HasSuffix(strings.ToLower(f.Name), ".csv") {
			csvFiles = append(csvFiles, f)
		}
	}
	if len(csvFiles) != 1 {
		return nil, fmt.Errorf("%w, got: %d", errIPLocateCSVCount, len(csvFiles))
	}

	rc, err := csvFiles[0].Open()
	if err != nil {
		return nil, fmt.Errorf("open %q in zip source %q: %w", csvFiles[0].Name, path, err)
	}
	defer func() { _ = rc.Close() }()

	limited := &io.LimitedReader{R: rc, N: maxCSVBytes + 1}
	domains, err := parseIPLocateASNDomains(limited)
	if limited.N == 0 {
		return nil, fmt.Errorf("%w, limit: %d bytes", errIPLocateCSVTooLarge, maxCSVBytes)
	}
	if err != nil {
		return nil, fmt.Errorf("parse %q in zip source %q: %w", csvFiles[0].Name, path, err)
	}
	return domains, nil
}

func parseIPLocateASNDomains(r io.Reader) (map[ASN]string, error) {
	rdr := csv.NewReader(r)
	rdr.ReuseRecord = true

	header, err := rdr.Read()
	if err != nil {
		return nil, fmt.Errorf("read header: %w", err)
	}
	asnIndex, domainIndex := slices.Index(header, "asn"), slices.Index(header, "domain")
	if asnIndex < 0 || domainIndex < 0 {
		return nil, fmt.Errorf("%w, header: %q", errIPLocateMissingColumn, header)
	}

	domains := make(map[ASN]string)
	for {
		record, err := rdr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read record: %w", err)
		}
		line, _ := rdr.FieldPos(asnIndex)

		asn, err := parseASNNumeric(strings.TrimSpace(record[asnIndex]))
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		domain := strings.TrimSpace(record[domainIndex])
		if domain == "" {
			continue
		}
		if existing, ok := domains[asn]; ok {
			if existing != domain {
				return nil, fmt.Errorf("line %d: %w, ASN: %v", line, ErrDuplicateData, asn)
			}
			continue
		}
		// Clone so the map does not keep the whole CSV line the reader sliced the field from.
		domains[asn] = strings.Clone(domain)
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("%w", ErrNoValidElements)
	}

	return domains, nil
}
