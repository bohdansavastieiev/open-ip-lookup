// Package source acts as a registry for the sources expected in the app.
package source

import (
	"maps"
	"time"
)

type ID string

type Definition struct {
	ID               ID
	LocalBaseName    string
	URL              string
	SHA256URL        string
	FreshnessKind    FreshnessKind
	ArtifactKind     ArtifactKind
	AuthKind         AuthKind
	outdatedInterval time.Duration
	staleInterval    time.Duration
	minFetchInterval time.Duration
}

const (
	IANASpecialIPv4                 ID = "iana_special_ipv4"
	IANASpecialIPv6                 ID = "iana_special_ipv6"
	CymruFullBogonsIPv4             ID = "cymru_fullbogons_ipv4"
	CymruFullBogonsIPv6             ID = "cymru_fullbogons_ipv6"
	MaxMindGeoLite2City             ID = "maxmind_geolite2_city"
	MaxMindGeoLite2ASN              ID = "maxmind_geolite2_asn"
	DanTorExit                      ID = "dan_tor_exit"
	DanTorFull                      ID = "dan_tor_full"
	TorProjectExitIPv4              ID = "torproject_exit_ipv4"
	TorProjectOnionooDetails        ID = "torproject_onionoo_details"
	X4bnetListsVPNVPNIPv4           ID = "x4bnet_lists-vpn_vpn-ipv4"
	X4bnetListsVPNDatacenterIPv4    ID = "x4bnet_lists-vpn_datacenter-ipv4"
	X4bnetListsVPNVPNIPv6           ID = "x4bnet_lists-vpn_vpn-ipv6"
	X4bnetListsVPNDatacenterIPv6    ID = "x4bnet_lists-vpn_datacenter-ipv6"
	TobilgCloudProviderRanges       ID = "tobilg_public-cloud-provider-ip-ranges_all"
	RezmossCloudProviders           ID = "rezmoss_cloud-provider-ip-addresses_all-providers"
	Az0VPNIP                        ID = "az0_vpn-ip_ip"
	Az0VPNHostname                  ID = "az0_vpn-ip_hostname"
	AvastelBotIPsLists1Day          ID = "avastel_bot-ips-lists_1-day"
	AvastelBotIPsLists5Day          ID = "avastel_bot-ips-lists_5-day"
	AvastelBotIPsLists8Day          ID = "avastel_bot-ips-lists_8-day"
	BountyyfiBadASNListAll          ID = "bountyyfi_bad-asn-list_all"
	UmkusIPIndexASNDCs              ID = "umkus_ip-index_asn-dcs"
	IPVerseASIPBlocksAll            ID = "ipverse_as-ip-blocks_all"
	IPVerseASMetadataAll            ID = "ipverse_as-metadata_all"
	OpenFiltersInternetScanners     ID = "openfilters_internet-scanners"
	MISPWarninglistsShadowserver    ID = "misp_warninglists_shadowserver"
	MISPWarninglistsCoalition       ID = "misp_warninglists_coalition"
	MISPWarninglistsCIRCL           ID = "misp_warninglists_circl"
	MISPWarninglistsInternetCleanup ID = "misp_warninglists_internetcleanup"
	MISPWarninglistsGoogleVPN       ID = "misp_warninglists_google-vpn"
	GluetunServers                  ID = "gluetun_servers"
	IPLocateIPToASN                 ID = "iplocate_ip-to-asn"
	SpamhausDROPV4                  ID = "spamhaus_drop_v4"
	SpamhausDROPV6                  ID = "spamhaus_drop_v6"
	SpamhausASNDROP                 ID = "spamhaus_asndrop"
	MonosansProxyList               ID = "monosans_proxy-list"
	CINSArmy                        ID = "cins_army"
	GoogleSpecialCrawlers           ID = "google_special-crawlers"
	GoogleUserTriggeredFetchers     ID = "google_user-triggered-fetchers-google"
	AhrefsCrawlerIPRanges           ID = "ahrefs_crawler-ip-ranges"
	OpenAIAdsBot                    ID = "openai_adsbot"
	MistralIndex                    ID = "mistral_index"
	MistralUser                     ID = "mistral_user"
	NaverBot                        ID = "naver_naverbot"
)

const (
	oneHour        = time.Hour
	oneDay         = 24 * time.Hour
	threeDays      = 3 * oneDay
	sevenDays      = 7 * oneDay
	fourteenDays   = 14 * oneDay
	twentyFiveDays = 25 * oneDay
	thirtyDays     = 30 * oneDay
	ninetyDays     = 90 * oneDay
	none           = 0
)

var allDefinitions = []Definition{
	{
		ID:               IANASpecialIPv4,
		LocalBaseName:    "iana_special_ipv4.csv",
		URL:              "https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv",
		FreshnessKind:    FreshnessKindLastModified,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: none,
		staleInterval:    none,
	},
	{
		ID:               IANASpecialIPv6,
		LocalBaseName:    "iana_special_ipv6.csv",
		URL:              "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv",
		FreshnessKind:    FreshnessKindLastModified,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: none,
		staleInterval:    none,
	},
	{
		ID:               CymruFullBogonsIPv4,
		LocalBaseName:    "cymru_fullbogons_ipv4.txt",
		URL:              "https://www.team-cymru.org/Services/Bogons/fullbogons-ipv4.txt",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: threeDays,
		staleInterval:    thirtyDays,
	},
	{
		ID:               CymruFullBogonsIPv6,
		LocalBaseName:    "cymru_fullbogons_ipv6.txt",
		URL:              "https://www.team-cymru.org/Services/Bogons/fullbogons-ipv6.txt",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: threeDays,
		staleInterval:    thirtyDays,
	},
	{
		ID:               MaxMindGeoLite2City,
		LocalBaseName:    "maxmind_geolite2_city.mmdb",
		URL:              "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz",
		SHA256URL:        "https://download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz.sha256",
		FreshnessKind:    FreshnessKindLastModified,
		ArtifactKind:     ArtifactKindTarGzFile,
		AuthKind:         AuthKindMaxMind,
		outdatedInterval: sevenDays,
		staleInterval:    twentyFiveDays,
	},
	{
		ID:               MaxMindGeoLite2ASN,
		LocalBaseName:    "maxmind_geolite2_asn.mmdb",
		URL:              "https://download.maxmind.com/geoip/databases/GeoLite2-ASN/download?suffix=tar.gz",
		SHA256URL:        "https://download.maxmind.com/geoip/databases/GeoLite2-ASN/download?suffix=tar.gz.sha256",
		FreshnessKind:    FreshnessKindLastModified,
		ArtifactKind:     ArtifactKindTarGzFile,
		AuthKind:         AuthKindMaxMind,
		outdatedInterval: sevenDays,
		staleInterval:    twentyFiveDays,
	},
	{
		ID:               DanTorExit,
		LocalBaseName:    "dan_tor_exit.txt",
		URL:              "https://www.dan.me.uk/torlist/?exit",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: threeDays,
		staleInterval:    none,
	},
	{
		ID:               DanTorFull,
		LocalBaseName:    "dan_tor_full.txt",
		URL:              "https://www.dan.me.uk/torlist/?full",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: threeDays,
		staleInterval:    none,
	},
	{
		ID:               TorProjectExitIPv4,
		LocalBaseName:    "torproject_exit_ipv4.txt",
		URL:              "https://check.torproject.org/torbulkexitlist",
		FreshnessKind:    FreshnessKindLastModified,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: threeDays,
		staleInterval:    thirtyDays,
	},
	{
		ID:               TorProjectOnionooDetails,
		LocalBaseName:    "torproject_onionoo_details.json",
		URL:              "https://onionoo.torproject.org/details?type=relay&running=true&fields=exit_addresses,or_addresses,flags,exit_policy_v6_summary",
		FreshnessKind:    FreshnessKindLastModified,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: threeDays,
		staleInterval:    thirtyDays,
	},
	{
		ID:               X4bnetListsVPNVPNIPv4,
		LocalBaseName:    "x4bnet_lists-vpn_vpn-ipv4.txt",
		URL:              "https://raw.githubusercontent.com/X4BNet/lists_vpn/refs/heads/main/output/vpn/ipv4.txt",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               X4bnetListsVPNDatacenterIPv4,
		LocalBaseName:    "x4bnet_lists-vpn_datacenter-ipv4.txt",
		URL:              "https://raw.githubusercontent.com/X4BNet/lists_vpn/refs/heads/main/output/datacenter/ipv4.txt",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               X4bnetListsVPNVPNIPv6,
		LocalBaseName:    "x4bnet_lists-vpn_vpn-ipv6.txt",
		URL:              "https://raw.githubusercontent.com/X4BNet/lists_vpn/refs/heads/main/output/vpn/ipv6.txt",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               X4bnetListsVPNDatacenterIPv6,
		LocalBaseName:    "x4bnet_lists-vpn_datacenter-ipv6.txt",
		URL:              "https://raw.githubusercontent.com/X4BNet/lists_vpn/refs/heads/main/output/datacenter/ipv6.txt",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               TobilgCloudProviderRanges,
		LocalBaseName:    "tobilg_public-cloud-provider-ip-ranges_all.json",
		URL:              "https://raw.githubusercontent.com/tobilg/public-cloud-provider-ip-ranges/main/data/providers/all.json",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               RezmossCloudProviders,
		LocalBaseName:    "rezmoss_cloud-provider-ip-addresses_all-providers.json",
		URL:              "https://raw.githubusercontent.com/rezmoss/cloud-provider-ip-addresses/refs/heads/main/all_providers/all_providers.json",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    thirtyDays,
	},
	{
		ID:               Az0VPNIP,
		LocalBaseName:    "az0_vpn-ip_ip.txt",
		URL:              "https://az0-vpnip-public.oooninja.com/ip.txt",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    thirtyDays,
	},
	{
		ID:               Az0VPNHostname,
		LocalBaseName:    "az0_vpn-ip_hostname.txt",
		URL:              "https://az0-vpnip-public.oooninja.com/hostname.txt",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               AvastelBotIPsLists1Day,
		LocalBaseName:    "avastel_bot-ips-lists_1-day.txt",
		URL:              "https://raw.githubusercontent.com/antoinevastel/avastel-bot-ips-lists/refs/heads/master/avastel-proxy-bot-ips-1day.txt",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    thirtyDays,
	},
	{
		ID:               AvastelBotIPsLists5Day,
		LocalBaseName:    "avastel_bot-ips-lists_5-day.txt",
		URL:              "https://raw.githubusercontent.com/antoinevastel/avastel-bot-ips-lists/refs/heads/master/avastel-proxy-bot-ips-blocklist-5days.txt",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    thirtyDays,
	},
	{
		ID:               AvastelBotIPsLists8Day,
		LocalBaseName:    "avastel_bot-ips-lists_8-day.txt",
		URL:              "https://raw.githubusercontent.com/antoinevastel/avastel-bot-ips-lists/refs/heads/master/avastel-proxy-bot-ips-blocklist-8days.txt",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    thirtyDays,
	},
	{
		ID:               BountyyfiBadASNListAll,
		LocalBaseName:    "bountyyfi_bad-asn-list_all.txt",
		URL:              "https://raw.githubusercontent.com/bountyyfi/bad-asn-list/refs/heads/main/all.txt",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: none,
		staleInterval:    none,
	},
	{
		ID:               UmkusIPIndexASNDCs,
		LocalBaseName:    "umkus_ip-index_asn-dcs.txt",
		URL:              "https://raw.githubusercontent.com/Umkus/ip-index/refs/heads/master/data/asns_dcs.csv",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               IPVerseASIPBlocksAll,
		LocalBaseName:    "ipverse_as-ip-blocks_all",
		URL:              "https://github.com/ipverse/as-ip-blocks/releases/latest/download/as-ip-blocks.tar.gz",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindTarGzDir,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    thirtyDays,
	},
	{
		ID:               IPVerseASMetadataAll,
		LocalBaseName:    "ipverse_as-metadata_all.json",
		URL:              "https://raw.githubusercontent.com/ipverse/as-metadata/refs/heads/master/as.json",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    thirtyDays,
	},
	{
		ID:               OpenFiltersInternetScanners,
		LocalBaseName:    "openfilters_internet-scanners",
		URL:              "https://codeload.github.com/OpenFilters/internet-scanners/tar.gz/refs/heads/main",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindTarGzDir,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    ninetyDays,
	},
	{
		ID:               MISPWarninglistsShadowserver,
		LocalBaseName:    "misp_warninglists_shadowserver.json",
		URL:              "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/shadowserver/list.json",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               MISPWarninglistsCoalition,
		LocalBaseName:    "misp_warninglists_coalition.json",
		URL:              "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/coalition-signals-intelligence-nt-scanning/list.json",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               MISPWarninglistsCIRCL,
		LocalBaseName:    "misp_warninglists_circl.json",
		URL:              "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/circl-security-scanning/list.json",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               MISPWarninglistsInternetCleanup,
		LocalBaseName:    "misp_warninglists_internetcleanup.json",
		URL:              "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/internetcleanup-scanner/list.json",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               MISPWarninglistsGoogleVPN,
		LocalBaseName:    "misp_warninglists_google-vpn.json",
		URL:              "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/google-vpn/list.json",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               GluetunServers,
		LocalBaseName:    "gluetun_servers",
		URL:              "https://codeload.github.com/qdm12/gluetun-servers/tar.gz/refs/heads/main",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindTarGzDir,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               IPLocateIPToASN,
		LocalBaseName:    "iplocate_ip-to-asn.csv.zip",
		URL:              "https://media.githubusercontent.com/media/iplocate/ip-address-databases/main/ip-to-asn/ip-to-asn.csv.zip",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    thirtyDays,
	},
	{
		ID:               SpamhausDROPV4,
		LocalBaseName:    "spamhaus_drop_v4.json",
		URL:              "https://www.spamhaus.org/drop/drop_v4.json",
		FreshnessKind:    FreshnessKindLastModified,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    thirtyDays,
		minFetchInterval: oneHour,
	},
	{
		ID:               SpamhausDROPV6,
		LocalBaseName:    "spamhaus_drop_v6.json",
		URL:              "https://www.spamhaus.org/drop/drop_v6.json",
		FreshnessKind:    FreshnessKindLastModified,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    ninetyDays,
		minFetchInterval: oneHour,
	},
	{
		ID:               SpamhausASNDROP,
		LocalBaseName:    "spamhaus_asndrop.json",
		URL:              "https://www.spamhaus.org/drop/asndrop.json",
		FreshnessKind:    FreshnessKindLastModified,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    thirtyDays,
		minFetchInterval: oneHour,
	},
	{
		ID:               MonosansProxyList,
		LocalBaseName:    "monosans_proxy-list.tsv",
		URL:              "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies.json",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: thirtyDays,
		staleInterval:    sevenDays,
	},
	{
		ID:               CINSArmy,
		LocalBaseName:    "cins_army.tsv",
		URL:              "https://cinsscore.com/list/ci-badguys.txt",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: fourteenDays,
		staleInterval:    sevenDays,
	},
	{
		ID:               GoogleSpecialCrawlers,
		LocalBaseName:    "google_special-crawlers.json",
		URL:              "https://developers.google.com/crawling/ipranges/special-crawlers.json",
		FreshnessKind:    FreshnessKindLastModified,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               GoogleUserTriggeredFetchers,
		LocalBaseName:    "google_user-triggered-fetchers-google.json",
		URL:              "https://developers.google.com/crawling/ipranges/user-triggered-fetchers-google.json",
		FreshnessKind:    FreshnessKindLastModified,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               AhrefsCrawlerIPRanges,
		LocalBaseName:    "ahrefs_crawler-ip-ranges.json",
		URL:              "https://api.ahrefs.com/v3/public/crawler-ip-ranges",
		FreshnessKind:    FreshnessKindNone,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               OpenAIAdsBot,
		LocalBaseName:    "openai_adsbot.json",
		URL:              "https://openai.com/adsbot.json",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               MistralIndex,
		LocalBaseName:    "mistral_index.json",
		URL:              "https://mistral.ai/mistralai-index-ips.json",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               MistralUser,
		LocalBaseName:    "mistral_user.json",
		URL:              "https://mistral.ai/mistralai-user-ips.json",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
	{
		ID:               NaverBot,
		LocalBaseName:    "naver_naverbot.json",
		URL:              "https://searchadvisor.naver.com/doc/naverbot.json",
		FreshnessKind:    FreshnessKindETag,
		ArtifactKind:     ArtifactKindDirectFile,
		AuthKind:         AuthKindNone,
		outdatedInterval: sevenDays,
		staleInterval:    none,
	},
}

var definitionsByID = buildDefinitionsByID(allDefinitions)

func (id ID) IsValid() bool {
	_, ok := Lookup(id)
	return ok
}

func Definitions() []Definition {
	defs := make([]Definition, len(allDefinitions))
	copy(defs, allDefinitions)
	return defs
}

func DefinitionsByID() map[ID]Definition {
	defs := make(map[ID]Definition, len(definitionsByID))
	maps.Copy(defs, definitionsByID)
	return defs
}

func Lookup(id ID) (Definition, bool) {
	def, ok := definitionsByID[id]
	return def, ok
}

func LookupIDByLocalBaseName(baseName string) (ID, bool) {
	for _, def := range allDefinitions {
		if def.LocalBaseName == baseName {
			return def.ID, true
		}
	}
	return "", false
}

func DefinitionFor(id ID) Definition {
	def, ok := Lookup(id)
	if !ok {
		panic("unknown source definition: " + string(id))
	}
	return def
}

func (d Definition) OutdatedInterval() (time.Duration, bool) {
	if d.outdatedInterval <= 0 {
		return 0, false
	}

	return d.outdatedInterval, true
}

// StaleInterval reports how long a source may keep serving unchanged content before its upstream
// is considered to have stopped updating.
func (d Definition) StaleInterval() (time.Duration, bool) {
	if d.staleInterval <= 0 {
		return 0, false
	}

	return d.staleInterval, true
}

func (d Definition) MinFetchInterval() (time.Duration, bool) {
	if d.minFetchInterval <= 0 {
		return 0, false
	}

	return d.minFetchInterval, true
}

func buildDefinitionsByID(allDefinitions []Definition) map[ID]Definition {
	defs := make(map[ID]Definition, len(allDefinitions))
	for _, def := range allDefinitions {
		if !def.FreshnessKind.isValid() {
			panic("invalid source freshness kind: " + string(def.ID))
		}
		if !def.ArtifactKind.isValid() {
			panic("invalid source artifact kind: " + string(def.ID))
		}
		if !def.AuthKind.isValid() {
			panic("invalid source auth kind: " + string(def.ID))
		}
		if _, exists := defs[def.ID]; exists {
			panic("duplicate source definition: " + string(def.ID))
		}
		defs[def.ID] = def
	}
	return defs
}
