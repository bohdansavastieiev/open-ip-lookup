package dataset

type IPFlag uint32

const (
	IPFlagVPN IPFlag = 1 << iota
	IPFlagDatacenter
	IPFlagPossibleDatacenter
	IPFlagTorExit
	IPFlagTorRelay
	IPFlagProxyHighConf
	IPFlagProxyLowConf
	IPFlagScanner
	IPFlagCrawler
	IPFlagHighRisk
	IPFlagOFAC
	IPFlagPossibleOFAC
	IPFlagSanctionedCountry
)

var ipFlagDefs = []struct {
	flag  IPFlag
	label string
}{
	{IPFlagVPN, "VPN"},
	{IPFlagDatacenter, "Datacenter"},
	{IPFlagPossibleDatacenter, "Possible Datacenter"},
	{IPFlagTorExit, "Tor Exit"},
	{IPFlagTorRelay, "Tor Relay"},
	{IPFlagProxyHighConf, "Proxy"},
	{IPFlagProxyLowConf, "Possible Proxy"},
	{IPFlagScanner, "Scanner"},
	{IPFlagCrawler, "Crawler"},
	{IPFlagHighRisk, "High Risk"},
	{IPFlagOFAC, "OFAC"},
	{IPFlagPossibleOFAC, "Possible OFAC"},
	{IPFlagSanctionedCountry, "Sanctioned Country"},
}

func (f IPFlag) Label() string {
	for _, d := range ipFlagDefs {
		if f == d.flag {
			return d.label
		}
	}
	return ""
}

func (f IPFlag) ActiveFlags() []IPFlag {
	var result []IPFlag
	for _, d := range ipFlagDefs {
		if f&d.flag != 0 {
			result = append(result, d.flag)
		}
	}
	return result
}
