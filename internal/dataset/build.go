package dataset

import (
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/bohdansavastieiev/open-ip-lookup/internal/source"
	"github.com/gaissmai/bart"
)

type builder struct {
	ds          Dataset
	snap        snapshot
	cloudSeen   map[cloudProviderInfo]uint32
	vpnSeen     map[string]uint32
	scannerSeen map[string]uint32
	crawlerSeen map[string]uint32
}

type spamhausListMeta struct {
	label string
	meta  spamhausMeta
}

func build(snap snapshot, logger *slog.Logger) (*Dataset, error) {
	b := builder{
		ds: Dataset{
			logger:        logger,
			bogons:        bart.Table[uint32]{},
			bogonEntries:  make([]bogonEntry, 0, 128),
			prefixes:      bart.Table[uint32]{},
			prefixEntries: make([]prefixEntry, 0, 256),
			ips:           make(map[netip.Addr]uint32),
			ipEntries:     make([]ipEntry, 0, 256),
			asns:          make(map[ASN]asnEntry),
			now:           time.Now,
		},
		snap:        snap,
		cloudSeen:   make(map[cloudProviderInfo]uint32),
		vpnSeen:     make(map[string]uint32),
		scannerSeen: make(map[string]uint32),
		crawlerSeen: make(map[string]uint32),
	}

	b.assignMaxmindReaders()
	b.buildASNMap()
	b.buildBogonTable()
	b.buildPrefixTable()
	b.buildIPMap()
	b.buildHighRiskSubnets()
	b.setSpamhausAttribution()
	b.ds.publicProxyLastSeen, _ = b.snap[source.MonosansProxyList].(map[netip.Addr]time.Time)
	b.ds.cinsLastSeen, _ = b.snap[source.CINSArmy].(map[netip.Addr]time.Time)

	logger.Info("built dataset",
		slog.Int("asns", len(b.ds.asns)),
		slog.Int("bogons", len(b.ds.bogonEntries)),
		slog.Int("prefixes", len(b.ds.prefixEntries)),
		slog.Int("ips", len(b.ds.ipEntries)),
	)

	return &b.ds, nil
}

func (b *builder) assignMaxmindReaders() {
	b.ds.geoReader, _ = extractReader(b.snap, source.MaxMindGeoLite2City)
	b.ds.asnReader, _ = extractReader(b.snap, source.MaxMindGeoLite2ASN)
}

func (b *builder) buildASNMap() {
	if entry, ok := b.snap[source.IPVerseASMetadataAll]; ok {
		for asn, record := range entry.(map[ASN]ipverseASMetadataRecord) {
			e := b.ds.asns[asn]
			e.handle = record.Metadata.Handle
			e.description = record.Metadata.Description
			e.country = derefStr(record.Metadata.Country)
			e.countryCode = derefStr(record.Metadata.CountryCode)
			e.category = derefStr(record.Metadata.Category)
			e.networkRole = derefStr(record.Metadata.NetworkRole)
			e.isPossibleDatacenter = hasPossibleDatacenterKeywords(e.handle, e.description)
			b.ds.asns[asn] = e
		}
	}

	if entry, ok := b.snap[source.IPLocateIPToASN]; ok {
		for asn, domain := range entry.(map[ASN]string) {
			e := b.ds.asns[asn]
			e.domain = domain
			b.ds.asns[asn] = e
		}
	}

	if entry, ok := b.snap[source.UmkusIPIndexASNDCs]; ok {
		for _, asn := range entry.([]ASN) {
			e := b.ds.asns[asn]
			e.isDatacenter = true
			b.ds.asns[asn] = e
		}
	}

	if entry, ok := b.snap[source.BountyyfiBadASNListAll]; ok {
		for asn := range entry.(map[ASN][]string) {
			e := b.ds.asns[asn]
			e.isHighRisk = true
			b.ds.asns[asn] = e
		}
	}

	if entry, ok := b.snap[source.SpamhausASNDROP]; ok {
		drop := entry.(spamhausASNs)
		for _, asn := range drop.asns {
			e := b.ds.asns[asn]
			e.isSpamhausASNDROP = true
			b.ds.asns[asn] = e
		}
	}
}

func (b *builder) buildHighRiskSubnets() {
	for _, id := range []source.ID{source.SpamhausDROPV4, source.SpamhausDROPV6} {
		if entry, ok := b.snap[id]; ok {
			drop := entry.(spamhausPrefixes)
			for _, prefix := range drop.prefixes {
				b.ds.highRiskSubnets.Insert(prefix, prefix)
			}
		}
	}
}

func (b *builder) setSpamhausAttribution() {
	var entries []spamhausListMeta
	if entry, ok := b.snap[source.SpamhausDROPV4]; ok {
		entries = append(entries, spamhausListMeta{label: "IPv4", meta: entry.(spamhausPrefixes).meta})
	}
	if entry, ok := b.snap[source.SpamhausDROPV6]; ok {
		entries = append(entries, spamhausListMeta{label: "IPv6", meta: entry.(spamhausPrefixes).meta})
	}
	if entry, ok := b.snap[source.SpamhausASNDROP]; ok {
		entries = append(entries, spamhausListMeta{label: "ASN", meta: entry.(spamhausASNs).meta})
	}
	if len(entries) == 0 {
		return
	}

	var copyrights []string
	dates := make([]string, 0, len(entries))
	firstDate := formatSpamhausDate(entries[0].meta.timestamp)
	allSameDate := true
	for _, entry := range entries {
		if !slices.Contains(copyrights, entry.meta.copyright) {
			copyrights = append(copyrights, entry.meta.copyright)
		}
		date := formatSpamhausDate(entry.meta.timestamp)
		if date != firstDate {
			allSameDate = false
		}
		dates = append(dates, entry.label+" "+date)
	}

	dateText := firstDate
	if !allSameDate {
		dateText = strings.Join(dates, ", ")
	}
	b.ds.spamhaus = &SpamhausAttribution{
		Copyright: strings.Join(copyrights, "; "),
		Date:      dateText,
	}
}

func formatSpamhausDate(timestamp int64) string {
	return time.Unix(timestamp, 0).UTC().Format(time.DateOnly)
}

func (b *builder) buildBogonTable() {
	b.insertBogonSource(source.IANASpecialIPv4)
	b.insertBogonSource(source.IANASpecialIPv6)
	b.insertBogonSource(source.CymruFullBogonsIPv4)
	b.insertBogonSource(source.CymruFullBogonsIPv6)
}

func (b *builder) insertBogonSource(sourceID source.ID) {
	entry, ok := b.snap[sourceID]
	if !ok {
		return
	}

	switch sourceID {
	case source.IANASpecialIPv4, source.IANASpecialIPv6:
		for prefix, info := range entry.(map[netip.Prefix]ianaInfo) {
			b.ds.bogonEntries = append(b.ds.bogonEntries, bogonEntry{kind: IPKindSpecialUse, iana: &info})
			b.ds.bogons.Insert(prefix, safeUint32(len(b.ds.bogonEntries)-1))
		}
	case source.CymruFullBogonsIPv4, source.CymruFullBogonsIPv6:
		for _, prefix := range entry.([]netip.Prefix) {
			if hasSupernet(&b.ds.bogons, prefix) {
				continue
			}
			b.ds.bogonEntries = append(b.ds.bogonEntries, bogonEntry{kind: IPKindUnallocated})
			b.ds.bogons.Insert(prefix, safeUint32(len(b.ds.bogonEntries)-1))
		}
	}
}

func hasSupernet(table *bart.Table[uint32], prefix netip.Prefix) bool {
	for range table.Supernets(prefix) {
		return true
	}
	return false
}

func (b *builder) buildPrefixTable() {
	b.buildVPN()
	b.buildDatacenterFlags()
	b.buildCloudProviders()
	b.buildBotPrefixes()
	b.buildScanners()
	b.buildCrawlers()
	b.buildASNPrefixes()
}

func (b *builder) buildVPN() {
	for _, id := range []source.ID{source.X4bnetListsVPNVPNIPv4, source.X4bnetListsVPNVPNIPv6} {
		if entry, ok := b.snap[id]; ok {
			for _, prefix := range entry.([]netip.Prefix) {
				b.insertPrefix(prefix, prefixEntry{flags: IPFlagVPN})
			}
		}
	}
	if entry, ok := b.snap[source.MISPWarninglistsGoogleVPN]; ok {
		vpnProviderIndex := b.addVPNProvider("google_vpn")
		for _, prefix := range entry.([]netip.Prefix) {
			b.insertPrefix(prefix, prefixEntry{flags: IPFlagVPN, vpnProviderIndex: vpnProviderIndex})
		}
	}
}

func (b *builder) buildDatacenterFlags() {
	for _, id := range []source.ID{source.X4bnetListsVPNDatacenterIPv4, source.X4bnetListsVPNDatacenterIPv6} {
		if entry, ok := b.snap[id]; ok {
			for _, prefix := range entry.([]netip.Prefix) {
				b.insertPrefix(prefix, prefixEntry{flags: IPFlagDatacenter})
			}
		}
	}
}

func (b *builder) buildCloudProviders() {
	if entry, ok := b.snap[source.RezmossCloudProviders]; ok {
		for prefix, infos := range entry.(map[netip.Prefix][]rezmossInfo) {
			info, ok := pickRezmossInfo(infos)
			if !ok {
				continue
			}
			cloudProviderIndex := b.addCloudProvider(cloudProviderInfo{
				provider: info.provider,
				service:  info.service,
				region:   info.region,
			})
			b.insertPrefix(prefix, prefixEntry{
				flags:              IPFlagDatacenter,
				cloudProviderIndex: cloudProviderIndex,
			})
		}
	}

	if entry, ok := b.snap[source.TobilgCloudProviderRanges]; ok {
		for prefix, info := range entry.(map[netip.Prefix]cloudInfo) {
			cloudProviderIndex := b.addCloudProvider(cloudProviderInfo{
				provider: info.provider,
				region:   info.region,
			})
			b.insertPrefix(prefix, prefixEntry{
				flags:              IPFlagDatacenter,
				cloudProviderIndex: cloudProviderIndex,
			})
		}
	}
}

var rezmossBotProviders = map[string]bool{
	"amazonbot":     true,
	"applebot":      true,
	"bingbot":       true,
	"claudebot":     true,
	"commoncrawl":   true,
	"duckduckbot":   true,
	"googlebot":     true,
	"gptbot":        true,
	"perplexitybot": true,
}

// pickRezmossInfo chooses one cloud record for a prefix listed by several rezmoss records.
// Tor is skipped because the torproject sources cover it directly, and crawlers are handled
// separately in buildCrawlers. Within the provider a record with a region wins. AWS lists a
// prefix once per service, so its specific services are joined instead of the generic AMAZON.
func pickRezmossInfo(infos []rezmossInfo) (rezmossInfo, bool) {
	provider := ""
	for _, info := range infos {
		if info.provider == "tor" || rezmossBotProviders[info.provider] {
			continue
		}
		provider = info.provider
		break
	}
	if provider == "" {
		return rezmossInfo{}, false
	}

	var best rezmossInfo
	var services []string
	for _, info := range infos {
		if info.provider != provider {
			continue
		}
		better := best.region == "" && (info.region != "" || (best.service == "" && info.service != ""))
		if best.provider == "" || better {
			best = info
		}
		if provider == "aws" && info.service != "" && info.service != "AMAZON" &&
			!slices.Contains(services, info.service) {
			services = append(services, info.service)
		}
	}
	if len(services) > 0 {
		best.service = strings.Join(services, ", ")
	}
	return best, true
}

func (b *builder) buildBotPrefixes() {
	if entry, ok := b.snap[source.AvastelBotIPsLists5Day]; ok {
		for prefix := range entry.(map[netip.Prefix]avastelPrefixInfo) {
			b.insertPrefix(prefix, prefixEntry{flags: IPFlagProxyHighConf})
		}
	}

	if entry, ok := b.snap[source.AvastelBotIPsLists8Day]; ok {
		for prefix := range entry.(map[netip.Prefix]avastelPrefixInfo) {
			b.insertPrefix(prefix, prefixEntry{flags: IPFlagProxyHighConf})
		}
	}
}

// mispScanners maps each MISP warninglist to the organization whose scanners it lists.
var mispScanners = []struct {
	sourceID source.ID
	name     string
}{
	{source.MISPWarninglistsShadowserver, "Shadowserver"},
	{source.MISPWarninglistsCoalition, "Coalition"},
	{source.MISPWarninglistsCIRCL, "CIRCL"},
	{source.MISPWarninglistsInternetCleanup, "Internet Cleanup Foundation"},
}

func (b *builder) buildScanners() {
	if entry, ok := b.snap[source.OpenFiltersInternetScanners]; ok {
		for prefix, orgs := range entry.(map[netip.Prefix][]string) {
			var name string
			for _, org := range orgs {
				name = mergeNames(name, normalizeScanner(org))
			}
			b.insertPrefix(prefix, prefixEntry{
				flags:        IPFlagScanner,
				scannerIndex: b.addScannerName(name),
			})
		}
	}
	for _, list := range mispScanners {
		if entry, ok := b.snap[list.sourceID]; ok {
			scannerIndex := b.addScannerName(list.name)
			for _, prefix := range entry.([]netip.Prefix) {
				b.insertPrefix(prefix, prefixEntry{flags: IPFlagScanner, scannerIndex: scannerIndex})
			}
		}
	}
}

// directCrawlers maps each standalone official crawler feed to its display name.
var directCrawlers = []struct {
	sourceID source.ID
	name     string
}{
	{source.GoogleSpecialCrawlers, "Google (Special Crawlers)"},
	{source.GoogleUserTriggeredFetchers, "Google (User-Triggered Fetchers)"},
	{source.AhrefsCrawlerIPRanges, "AhrefsBot"},
	{source.OpenAIAdsBot, "OpenAI (OAI-AdsBot)"},
	{source.MistralIndex, "Mistral (MistralAI-Index)"},
	{source.MistralUser, "Mistral (MistralAI-User)"},
	{source.NaverBot, "Naver (Yeti)"},
}

func (b *builder) buildCrawlers() {
	if entry, ok := b.snap[source.RezmossCloudProviders]; ok {
		for prefix, infos := range entry.(map[netip.Prefix][]rezmossInfo) {
			var name string
			for _, info := range infos {
				if !rezmossBotProviders[info.provider] {
					continue
				}
				name = mergeNames(name, normalizeRezmossCrawler(info.provider, info.service))
			}
			if name == "" {
				continue
			}
			b.insertPrefix(prefix, prefixEntry{
				flags:        IPFlagCrawler,
				crawlerIndex: b.addCrawlerName(name),
			})
		}
	}
	for _, list := range directCrawlers {
		if entry, ok := b.snap[list.sourceID]; ok {
			crawlerIndex := b.addCrawlerName(list.name)
			for _, prefix := range entry.([]netip.Prefix) {
				b.insertPrefix(prefix, prefixEntry{flags: IPFlagCrawler, crawlerIndex: crawlerIndex})
			}
		}
	}
}

func (b *builder) buildASNPrefixes() {
	if entry, ok := b.snap[source.IPVerseASIPBlocksAll]; ok {
		for asn, record := range entry.(map[ASN]ipverseASBlocksRecord) {
			prefixes := make([]netip.Prefix, 0, len(record.Prefixes.IPv4)+len(record.Prefixes.IPv6))
			prefixes = append(prefixes, record.Prefixes.IPv4...)
			prefixes = append(prefixes, record.Prefixes.IPv6...)
			for _, prefix := range prefixes {
				b.insertPrefix(prefix, prefixEntry{asn: asn})
			}
		}
	}
}

func (b *builder) buildIPMap() {
	b.buildTorRelays()
	b.buildTorExits()
	b.buildTorProject()
	b.buildVPNIPs()
	b.buildBotIPs()
}

func (b *builder) buildTorRelays() {
	if entry, ok := b.snap[source.DanTorFull]; ok {
		for _, addr := range entry.([]netip.Addr) {
			b.insertIP(addr, ipEntry{flags: IPFlagTorRelay})
		}
	}
}

func (b *builder) buildTorExits() {
	if entry, ok := b.snap[source.DanTorExit]; ok {
		for _, addr := range entry.([]netip.Addr) {
			b.insertTorExit(addr)
		}
	}
}

func (b *builder) buildTorProject() {
	if entry, ok := b.snap[source.TorProjectOnionooDetails]; ok {
		for addr, flag := range entry.(map[netip.Addr]IPFlag) {
			if flag == IPFlagTorExit {
				b.insertTorExit(addr)
				continue
			}
			if entryIndex, ok := b.ds.ips[addr]; ok && b.ds.ipEntries[entryIndex].flags&IPFlagTorExit != 0 {
				continue
			}
			b.insertIP(addr, ipEntry{flags: flag})
		}
	}

	if entry, ok := b.snap[source.TorProjectExitIPv4]; ok {
		for _, addr := range entry.([]netip.Addr) {
			b.insertTorExit(addr)
		}
	}
}

func (b *builder) insertTorExit(addr netip.Addr) {
	if entryIndex, ok := b.ds.ips[addr]; ok {
		flags := b.ds.ipEntries[entryIndex].flags
		b.ds.ipEntries[entryIndex].flags = (flags &^ IPFlagTorRelay) | IPFlagTorExit
		return
	}
	b.insertIP(addr, ipEntry{flags: IPFlagTorExit})
}

func (b *builder) buildVPNIPs() {
	for _, id := range []source.ID{source.Az0VPNIP, source.GluetunServers} {
		if entry, ok := b.snap[id]; ok {
			for addr, provider := range entry.(map[netip.Addr]string) {
				vpnProviderIndex := b.addVPNProvider(provider)
				b.insertIP(addr, ipEntry{flags: IPFlagVPN, vpnProviderIndex: vpnProviderIndex})
			}
		}
	}
}

func (b *builder) buildBotIPs() {
	if entry, ok := b.snap[source.AvastelBotIPsLists1Day]; ok {
		for addr := range entry.(map[netip.Addr]avastelAddrInfo) {
			b.insertIP(addr, ipEntry{flags: IPFlagProxyLowConf})
		}
	}
}

func (b *builder) addCloudProvider(info cloudProviderInfo) uint32 {
	info.provider = normalizeCloudProvider(info.provider)
	if cloudProviderIndex, ok := b.cloudSeen[info]; ok {
		return cloudProviderIndex
	}
	cloudProviderIndex := safeUint32(len(b.ds.cloudProviders)) + 1
	b.ds.cloudProviders = append(b.ds.cloudProviders, info)
	b.cloudSeen[info] = cloudProviderIndex
	return cloudProviderIndex
}

func (b *builder) addVPNProvider(provider string) uint32 {
	provider = normalizeVPNProvider(provider)
	if vpnProviderIndex, ok := b.vpnSeen[provider]; ok {
		return vpnProviderIndex
	}
	vpnProviderIndex := safeUint32(len(b.ds.vpnProviders)) + 1
	b.ds.vpnProviders = append(b.ds.vpnProviders, provider)
	b.vpnSeen[provider] = vpnProviderIndex
	return vpnProviderIndex
}

// addScannerName interns a display name and returns 0 for a scanner with no organization.
func (b *builder) addScannerName(name string) uint32 {
	if name == "" {
		return 0
	}
	if scannerIndex, ok := b.scannerSeen[name]; ok {
		return scannerIndex
	}
	scannerIndex := safeUint32(len(b.ds.scanners)) + 1
	b.ds.scanners = append(b.ds.scanners, name)
	b.scannerSeen[name] = scannerIndex
	return scannerIndex
}

// addCrawlerName interns a display name and returns 0 for an empty name.
func (b *builder) addCrawlerName(name string) uint32 {
	if name == "" {
		return 0
	}
	if crawlerIndex, ok := b.crawlerSeen[name]; ok {
		return crawlerIndex
	}
	crawlerIndex := safeUint32(len(b.ds.crawlers)) + 1
	b.ds.crawlers = append(b.ds.crawlers, name)
	b.crawlerSeen[name] = crawlerIndex
	return crawlerIndex
}

func mergeNames(existing, incoming string) string {
	if existing == "" {
		return incoming
	}
	if incoming == "" || existing == incoming {
		return existing
	}
	names := strings.Split(existing, ", ")
	for name := range strings.SplitSeq(incoming, ", ") {
		if !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return strings.Join(names, ", ")
}

var cloudProviderNames = map[string]string{
	"aws":                 "AWS",
	"azure":               "Azure",
	"cloudflare":          "Cloudflare",
	"digitalocean":        "DigitalOcean",
	"fastly":              "Fastly",
	"googlecloud":         "Google Cloud",
	"linode":              "Linode",
	"oracle":              "Oracle",
	"vultr":               "Vultr",
	"zoom":                "Zoom",
	"apple_private_relay": "Apple Private Relay",
	"atlassian":           "Atlassian",
	"github":              "GitHub",
	"telegram":            "Telegram",
}

func normalizeRezmossCrawler(provider, service string) string {
	switch provider {
	case "googlebot":
		return "Googlebot"
	case "bingbot":
		return "Bingbot"
	case "applebot":
		return "Applebot"
	case "duckduckbot":
		return "DuckDuckBot"
	case "claudebot":
		return "Anthropic (ClaudeBot)"
	case "commoncrawl":
		return "Common Crawl (CCBot)"
	case "gptbot":
		switch service {
		case "gptbot":
			return "OpenAI (GPTBot)"
		case "searchbot":
			return "OpenAI (OAI-SearchBot)"
		case "chatgpt-user":
			return "OpenAI (ChatGPT-User)"
		default:
			return "OpenAI"
		}
	case "perplexitybot":
		if service == "perplexity-user" {
			return "Perplexity (Perplexity-User)"
		}
		return "PerplexityBot"
	case "amazonbot":
		switch service {
		case "amzn-searchbot":
			return "Amazon (Amzn-SearchBot)"
		case "amzn-user":
			return "Amazon (Amzn-User)"
		default:
			return "Amazonbot"
		}
	default:
		return capitalize(provider)
	}
}

var vpnProviderNames = map[string]string{
	"airvpn":                    "AirVPN",
	"browsec":                   "Browsec",
	"cyberghost":                "CyberGhost",
	"expressvpn":                "ExpressVPN",
	"fastestvpn":                "FastestVPN",
	"giganews":                  "Giganews",
	"google_vpn":                "Google VPN",
	"hide.me":                   "Hide.me",
	"hideme":                    "Hide.me",
	"hidemyass":                 "HideMyAss",
	"hola":                      "Hola",
	"ipvanish":                  "IPVanish",
	"ivpn":                      "IVPN",
	"mullvad":                   "Mullvad",
	"nordvpn":                   "NordVPN",
	"ovpn":                      "OVPN",
	"pia":                       "PIA",
	"pia,privacy.network":       "PIA",
	"privacy.network":           "PIA",
	"privado":                   "PrivadoVPN",
	"private internet access":   "PIA",
	"privateinternetaccess.com": "PIA",
	"privatevpn":                "PrivateVPN",
	"proton.me":                 "Proton",
	"protonvpn":                 "ProtonVPN",
	"protonvpn.com":             "ProtonVPN",
	"protonvpn.net":             "ProtonVPN",
	"purevpn":                   "PureVPN",
	"slickvpn":                  "SlickVPN",
	"surfshark":                 "Surfshark",
	"torguard":                  "TorGuard",
	"vpn unlimited":             "VPN Unlimited",
	"vpnsecure":                 "VPNSecure",
	"vyprvpn":                   "VyprVPN",
	"windscribe":                "Windscribe",
}

// scannerNames maps OpenFilters file names to organization names. Upstream misspells Stretchoid.
var scannerNames = map[string]string{
	"a10networks":                 "A10 Networks",
	"adscore":                     "Adscore",
	"agentcensus":                 "agentcensus",
	"alphastrike":                 "Alpha Strike Labs",
	"apcosys":                     "Apcosys",
	"binaryedge":                  "BinaryEdge",
	"bitsight":                    "BitSight",
	"bufferoverrun":               "bufferover.run",
	"censys":                      "Censys",
	"criminalip":                  "Criminal IP",
	"crowdstrikefalconsurface":    "CrowdStrike Falcon Surface",
	"cybcube":                     "CyberCube",
	"cyberconvoy":                 "CyberConvoy",
	"cybergreen":                  "CyberGreen",
	"cyberok":                     "CyberOK",
	"cyberresilience":             "CyberResilience",
	"cypex":                       "Cypex",
	"dataplane":                   "Dataplane.org",
	"deepfield":                   "Nokia Deepfield",
	"detectify":                   "Detectify",
	"driftnet":                    "Driftnet",
	"edgewatch":                   "Edgewatch",
	"eset":                        "ESET",
	"flowiq":                      "FlowIQ Labs",
	"fofa":                        "FOFA",
	"forestengine":                "ForestEngine",
	"groupib":                     "Group-IB",
	"hackertarget":                "Hacker Target",
	"hadrian":                     "Hadrian",
	"hunter":                      "Hunter",
	"infrawatch":                  "Infrawatch",
	"internetdata":                "InternetData",
	"internetmeasurementresearch": "Internet Measurement Research",
	"internetmetrics":             "Internet Metrics",
	"internetresearchproject":     "Internet Research Project",
	"internettl":                  "InterneTTL",
	"intrinsec":                   "Intrinsec",
	"intruder":                    "Intruder",
	"ipinfo":                      "IPinfo",
	"ipip":                        "IPIP",
	"ki3":                         "KI3",
	"knoq":                        "Knoq",
	"leakix":                      "LeakIX",
	"mandiantasm":                 "Mandiant ASM",
	"modat":                       "Modat",
	"netlas":                      "Netlas",
	"netscout":                    "NETSCOUT",
	"odin":                        "Cyble ODIN",
	"onlyscans":                   "ONLYSCANS",
	"onyphe":                      "ONYPHE",
	"paloaltonetworks":            "Palo Alto Networks",
	"pocnroll":                    "pocnroll",
	"probethenet":                 "ProbeTheNet",
	"quake":                       "360 Quake",
	"rapid7":                      "Rapid7",
	"recordedfuture":              "Recorded Future",
	"recyber":                     "Recyber",
	"researchscanner":             "Research Scanner",
	"rootevidence":                "Root Evidence",
	"securityresearch":            "securityresearch.net",
	"shadowforce":                 "Shadowforce",
	"shadowserver":                "Shadowserver",
	"shodan":                      "Shodan",
	"silentpush":                  "Silent Push",
	"strechoid":                   "Stretchoid",
	"synthient":                   "Synthient",
	"tenableasm":                  "Tenable ASM",
	"tttx":                        "tttx",
	"universities":                "University",
	"virustotal":                  "VirusTotal",
	"visionheight":                "VisionHeight",
	"xmco":                        "XMCO",
	"zern":                        "ZERN",
	"zoomeye":                     "ZoomEye",
}

func normalizeCloudProvider(name string) string {
	if display, ok := cloudProviderNames[name]; ok {
		return display
	}
	return capitalize(name)
}

func normalizeVPNProvider(name string) string {
	if display, ok := vpnProviderNames[name]; ok {
		return display
	}
	return capitalize(name)
}

func normalizeScanner(slug string) string {
	if display, ok := scannerNames[slug]; ok {
		return display
	}
	return capitalize(slug)
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func (b *builder) insertPrefix(prefix netip.Prefix, entry prefixEntry) {
	b.ds.prefixes.Modify(prefix, func(old uint32, exists bool) (uint32, bool) {
		if !exists {
			entryIndex := safeUint32(len(b.ds.prefixEntries))
			b.ds.prefixEntries = append(b.ds.prefixEntries, entry)
			return entryIndex, false
		}
		b.mergePrefixEntry(old, entry)
		return old, false
	})
}

func (b *builder) mergePrefixEntry(entryIndex uint32, newEntry prefixEntry) {
	entry := &b.ds.prefixEntries[entryIndex]
	entry.flags |= newEntry.flags
	if !entry.asn.valid() && newEntry.asn.valid() {
		entry.asn = newEntry.asn
	}
	if entry.cloudProviderIndex == 0 && newEntry.cloudProviderIndex != 0 {
		entry.cloudProviderIndex = newEntry.cloudProviderIndex
	}
	if entry.vpnProviderIndex == 0 && newEntry.vpnProviderIndex != 0 {
		entry.vpnProviderIndex = newEntry.vpnProviderIndex
	}
	if newEntry.scannerIndex != 0 {
		if entry.scannerIndex == 0 {
			entry.scannerIndex = newEntry.scannerIndex
		} else if entry.scannerIndex != newEntry.scannerIndex {
			merged := mergeNames(
				b.ds.scanners[entry.scannerIndex-1],
				b.ds.scanners[newEntry.scannerIndex-1],
			)
			entry.scannerIndex = b.addScannerName(merged)
		}
	}
	if newEntry.crawlerIndex != 0 {
		if entry.crawlerIndex == 0 {
			entry.crawlerIndex = newEntry.crawlerIndex
		} else if entry.crawlerIndex != newEntry.crawlerIndex {
			merged := mergeNames(
				b.ds.crawlers[entry.crawlerIndex-1],
				b.ds.crawlers[newEntry.crawlerIndex-1],
			)
			entry.crawlerIndex = b.addCrawlerName(merged)
		}
	}
}

func (b *builder) insertIP(addr netip.Addr, entry ipEntry) {
	if entryIndex, ok := b.ds.ips[addr]; ok {
		existing := &b.ds.ipEntries[entryIndex]
		existing.flags |= entry.flags
		if existing.vpnProviderIndex == 0 && entry.vpnProviderIndex != 0 {
			existing.vpnProviderIndex = entry.vpnProviderIndex
		}
		return
	}
	entryIndex := safeUint32(len(b.ds.ipEntries))
	b.ds.ipEntries = append(b.ds.ipEntries, entry)
	b.ds.ips[addr] = entryIndex
}

func derefStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
