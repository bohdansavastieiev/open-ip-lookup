package dataset

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/netip"
	"time"

	"github.com/bohdansavastieiev/open-ip-lookup/internal/source"
	"github.com/gaissmai/bart"
	"github.com/oschwald/geoip2-golang/v2"
)

type Dataset struct {
	logger    *slog.Logger
	geoReader *geoip2.Reader
	asnReader *geoip2.Reader

	bogons        bart.Table[uint32]
	bogonEntries  []bogonEntry
	prefixes      bart.Table[uint32]
	prefixEntries []prefixEntry
	ips           map[netip.Addr]uint32
	ipEntries     []ipEntry
	asns          map[ASN]asnEntry

	// highRiskSubnets maps each Spamhaus DROP prefix to itself, so a lookup returns the matched prefix.
	highRiskSubnets bart.Table[netip.Prefix]
	spamhaus        *SpamhausAttribution

	// publicProxyLastSeen maps a monosans proxy exit address to the UTC day it was last listed.
	publicProxyLastSeen map[netip.Addr]time.Time
	// cinsLastSeen maps a CINS Army address to the UTC day it was last listed.
	cinsLastSeen map[netip.Addr]time.Time
	now          func() time.Time

	cloudProviders []cloudProviderInfo
	vpnProviders   []string
	scanners       []string
	crawlers       []string

	skippedSources map[source.ID]error
}

// SpamhausAttribution is the copyright and update date the Spamhaus DROP terms require to be shown.
type SpamhausAttribution struct {
	Copyright string
	Date      string
}

type bogonEntry struct {
	kind IPKind
	iana *ianaInfo
}

type prefixEntry struct {
	flags              IPFlag
	asn                ASN
	cloudProviderIndex uint32
	vpnProviderIndex   uint32
	scannerIndex       uint32
	crawlerIndex       uint32
}

type ipEntry struct {
	flags            IPFlag
	vpnProviderIndex uint32
}

type asnEntry struct {
	isDatacenter         bool
	isPossibleDatacenter bool
	isHighRisk           bool
	isSpamhausASNDROP    bool
	handle               string
	description          string
	country              string
	countryCode          string
	category             string
	networkRole          string
	domain               string
}

type cloudProviderInfo struct {
	provider string
	service  string
	region   string
}

// Load builds the dataset from the given sources. A source that fails to load is left out and
// reported by SkippedSources; Load fails only when a required source is missing.
func Load(dataDir string, sourceIDs []source.ID, logger *slog.Logger) (*Dataset, error) {
	if err := validateRequiredSourceIDs(sourceIDs); err != nil {
		return nil, err
	}

	snap, skipped, err := loadSnapshot(dataDir, sourceIDs, logger)
	if err != nil {
		return nil, err
	}

	if err := validateRequiredSourcesSnapshot(snap); err != nil {
		errs := []error{err, snap.Close()}
		for _, skipErr := range skipped {
			errs = append(errs, skipErr)
		}
		return nil, errors.Join(errs...)
	}

	ds, err := build(snap, logger)
	if err != nil {
		if closeErr := snap.Close(); closeErr != nil {
			return nil, fmt.Errorf("build: %v; close snapshot: %w", err, closeErr)
		}
		return nil, err
	}

	ds.skippedSources = skipped
	return ds, nil
}

// SpamhausAttribution returns nil when no Spamhaus source is loaded.
func (d *Dataset) SpamhausAttribution() *SpamhausAttribution {
	return d.spamhaus
}

// SkippedSources returns the sources left out of the dataset because their files failed to load.
func (d *Dataset) SkippedSources() map[source.ID]error {
	return d.skippedSources
}

func (d *Dataset) Close() error {
	if d == nil {
		return nil
	}

	var errs []error
	if d.geoReader != nil {
		if err := d.geoReader.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close geo reader: %w", err))
		}
	}
	if d.asnReader != nil {
		if err := d.asnReader.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close asn reader: %w", err))
		}
	}

	return errors.Join(errs...)
}

func safeUint32[T ~int | ~uint](v T) uint32 {
	if uint64(v) > math.MaxUint32 {
		panic("integer overflow: dataset limit exceeded")
	}
	return uint32(v)
}
