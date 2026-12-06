package dataset

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const gluetunMaxProviderAge = 365 * 24 * time.Hour

type gluetunProviderFile struct {
	Timestamp int64           `json:"timestamp"`
	Servers   []gluetunServer `json:"servers"`
}

type gluetunServer struct {
	IPs []string `json:"ips"`
}

// loadGluetunServers reads provider JSON files from an extracted gluetun-servers archive, skipping
// providers whose upstream data has not been updated within gluetunMaxProviderAge.
func loadGluetunServers(path string) (map[netip.Addr]string, error) {
	return loadGluetunServersAt(path, time.Now().UTC())
}

func loadGluetunServersAt(path string, now time.Time) (map[netip.Addr]string, error) {
	serversDir, err := githubArchiveSubdir(path, "pkg", "servers")
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(serversDir)
	if err != nil {
		return nil, fmt.Errorf("read servers directory: %w", err)
	}

	providerByAddr := make(map[netip.Addr]string)
	for _, entry := range entries {
		provider, ok := parseGluetunFileName(entry.Name())
		if !ok || !entry.Type().IsRegular() {
			continue
		}
		if err := loadGluetunProviderFile(
			filepath.Join(serversDir, entry.Name()),
			provider,
			now,
			providerByAddr,
		); err != nil {
			return nil, err
		}
	}
	if len(providerByAddr) == 0 {
		return nil, fmt.Errorf("%w", ErrNoValidElements)
	}

	return providerByAddr, nil
}

func loadGluetunProviderFile(
	path string,
	provider string,
	now time.Time,
	providerByAddr map[netip.Addr]string,
) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open JSON source %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	var data gluetunProviderFile
	if err := decodeJSON(f, &data); err != nil {
		return fmt.Errorf("parse JSON source %q: %w", path, err)
	}
	if data.Timestamp <= 0 || now.Sub(time.Unix(data.Timestamp, 0)) > gluetunMaxProviderAge {
		return nil
	}

	for _, server := range data.Servers {
		for _, rawIP := range server.IPs {
			addr, err := netip.ParseAddr(rawIP)
			if err != nil || addr.Zone() != "" {
				return fmt.Errorf("%w, addr: %q", ErrInvalidAddr, rawIP)
			}
			addr = addr.Unmap()
			if _, exists := providerByAddr[addr]; !exists {
				providerByAddr[addr] = provider
			}
		}
	}
	return nil
}

func parseGluetunFileName(name string) (string, bool) {
	if name == "manifest.json" {
		return "", false
	}
	provider, ok := strings.CutSuffix(name, ".json")
	if !ok || provider == "" {
		return "", false
	}
	return provider, true
}
