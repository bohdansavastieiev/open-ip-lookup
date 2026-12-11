# Open IP Lookup

Open IP Lookup is a free aggregator of open-source information providers designed for bulk IP analysis.

The goal of this project is to provide a free and offline alternative to corporate tools for security analysis. It provides Geolocation, ASN data, and flags like VPN, proxy, cloud, etc, from logs, alerts, or any text input.

You can use the live site at [openiplookup.com](https://openiplookup.com), or run it entirely locally without sending any data to a third party during the lookup phase.

## Getting Started

To run the application locally using Docker:

1. Copy the example environment file:

   ```bash
   cp .env.example .env
   ```

2. Add your MaxMind GeoLite2 credentials to `.env` (see below).
3. Start the application:

   ```bash
   docker compose up -d
   ```

4. Open `http://localhost:8080` in your browser.

## MaxMind GeoLite2 Dependency

This application requires the **MaxMind GeoLite2 City** dataset for geographic lookups, as it is currently the only supported geo data source.

You need a free MaxMind account to run the app:

1. Register at [MaxMind](https://www.maxmind.com/en/geolite2/signup).
2. Generate a license key.
3. Add your Account ID and License Key to your `.env` file.

## Sanctions Flags

Each IP gets at most one sanctions flag, the strongest that applies. Select "Sanctions" in Overview to see IPs with any sanctions flag.

`OFAC` marks IPs geolocated to territories under comprehensive US sanctions: Cuba, Iran, North Korea, Crimea and Sevastopol, and cities inside the pre-2022 line of the so-called DNR and LNR. It also covers networks of known operators in those regions, which usually geolocate to Russia.

`Possible OFAC` marks the rest of Donetsk and Luhansk oblasts, occupied parts of Zaporizhzhia and Kherson oblasts, and IPs registered in Cuba, Iran or North Korea but geolocated elsewhere.

`Sanctioned Country` marks IPs geolocated to countries under broad targeted US sanctions: Russia, Belarus, Venezuela and Burma.

The flags are intentionally broad and are a screening aid, not a compliance decision.

The lists live in `internal/dataset/ofac.go` and are updated by hand. A daily watcher checks the OFAC SDN list, the eCFR and the Federal Register, and sends an alert when a program behind the lists disappears or a new program, regulation part or relevant document appears.

## Alerts

Alerts about OFAC program changes, outdated sources and stale sources are always written to the log. A source is outdated when it keeps failing to download and its copy is dropped, and stale when it still downloads but its content has not changed for longer than expected. To also receive them and every logged error in Telegram, create a bot with [@BotFather](https://t.me/BotFather) and set `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` in `.env`.

## Data Sources

The application aggregates data from the following public sources. If you use this tool, you must comply with the upstream licenses and terms of use for these datasets.

| Source | Link | Upstream License / Terms |
| :--- | :--- | :--- |
| **MaxMind GeoLite2** | [City & ASN](https://www.maxmind.com/en/geolite2/eula) | Custom EULA |
| **IANA** | [IPv4](https://www.iana.org/assignments/iana-ipv4-special-registry), [IPv6](https://www.iana.org/assignments/iana-ipv6-special-registry) | Public Domain |
| **Team Cymru** | [IPv4 & IPv6 Full Bogons](https://www.team-cymru.com/bogons/) | Free to Use |
| **IPverse** | [AS IP Blocks](https://github.com/ipverse/as-ip-blocks), [Metadata](https://github.com/ipverse/as-metadata) | CC0 1.0 Universal |
| **X4BNet** | [VPN & Datacenter IPv4 & IPv6](https://github.com/X4BNet/lists_vpn) | MIT; includes [IPLocate.io](https://www.iplocate.io) data under CC BY-SA 4.0 |
| **IPLocate** | [IP to ASN](https://github.com/iplocate/ip-address-databases) | CC BY-SA 4.0; data by [IPLocate.io](https://www.iplocate.io) |
| **az0** | [VPN IPs & Hostnames](https://github.com/az0/vpn_ip) | GPL-3.0 |
| **tobilg** | [Cloud Provider IPs](https://github.com/tobilg/public-cloud-provider-ip-ranges) | MIT |
| **rezmoss** | [Cloud Provider IPs](https://github.com/rezmoss/cloud-provider-ip-addresses) | CC0 1.0 Universal |
| **Tor Project** | [Exit List](https://check.torproject.org/torbulkexitlist), [Onionoo Relays](https://metrics.torproject.org/onionoo.html) | CC0 1.0 Universal |
| **avastel** | [Bot IPs Lists](https://github.com/antoinevastel/avastel-bot-ips-lists) | MIT |
| **OpenFilters** | [Internet Scanners](https://github.com/OpenFilters/internet-scanners) | Unlicense |
| **MISP Warninglists** | [Shadowserver](https://github.com/MISP/misp-warninglists/tree/main/lists/shadowserver), [Coalition](https://github.com/MISP/misp-warninglists/tree/main/lists/coalition-signals-intelligence-nt-scanning), [CIRCL](https://github.com/MISP/misp-warninglists/tree/main/lists/circl-security-scanning), [Internet Cleanup Foundation](https://github.com/MISP/misp-warninglists/tree/main/lists/internetcleanup-scanner), [Google VPN](https://github.com/MISP/misp-warninglists/tree/main/lists/google-vpn) | CC0 1.0 Universal |
| **Gluetun** | [VPN Server Lists](https://github.com/qdm12/gluetun-servers) | MIT |
| **monosans** | [Proxy List](https://github.com/monosans/proxy-list) | MIT |
| **CINS Army** | [CINS Army List](https://cinsscore.com/) ([ci-badguys.txt](https://cinsscore.com/list/ci-badguys.txt)) | Free community threat intelligence, "use in any way you see fit"; data by Sentinel IPS |
| **Spamhaus** | [DROP (IPv4 & IPv6) & ASN-DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | [Spamhaus DROP Terms](https://www.spamhaus.org/blocklists/drop-fair-use-policy/); data by The Spamhaus Project |
| **Google** | [Special Crawlers & User-Triggered Fetchers](https://developers.google.com/crawling/docs/crawlers-fetchers/verify-google-requests) | [CC BY 4.0](https://developers.google.com/terms/site-policies) |
| **Ahrefs** | [Crawler IP Ranges](https://ahrefs.com/robot) | Published for bot verification |
| **OpenAI** | [OAI-AdsBot](https://developers.openai.com/api/docs/bots) | Published for bot verification |
| **Mistral AI** | [MistralAI-Index & MistralAI-User](https://docs.mistral.ai/robots/) | Published for bot verification |
| **Naver** | [Naver Yeti (`naverbot.json`)](https://searchadvisor.naver.com/guide/seo-basic-firewall) | Published for bot verification |

## License

The code in this repository is licensed under the MIT License. The data sources are governed by their own licenses as listed above.
