package netscan

import (
	"bufio"
	"context"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// WifiSignal describes one Wi-Fi radio/SSID broadcast by the router (e.g. MERMA 1 on 2.4 GHz
// and MERMA AC on 5 GHz AC).
type WifiSignal struct {
	ID        string `json:"id"` // "2.4GHz" or "5GHz"
	SSID      string `json:"ssid"`
	Band      string `json:"band"` // "2.4 GHz" or "5 GHz AC"
	BSSID     string `json:"bssid,omitempty"`
	Channel   int    `json:"channel,omitempty"`
	Connected bool   `json:"connected"`
}

var (
	reNetshKV      = regexp.MustCompile(`^\s*([^:]+?)\s*:\s*(.*)$`)
	reNetshSSIDHdr = regexp.MustCompile(`(?i)^\s*SSID\s+\d+\s*:\s*(.*)$`)
	reNetshBSSID   = regexp.MustCompile(`(?i)^\s*BSSID\s+\d*\s*:\s*([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})`)
	reFirstInt     = regexp.MustCompile(`\d+`)
)

// DetectLocalWifiSignals queries Windows `netsh wlan` (when on Windows) to discover
// the connected SSID and its sibling dual-band Wi-Fi signal from the same router.
func DetectLocalWifiSignals(ctx context.Context) []WifiSignal {
	if runtime.GOOS != "windows" {
		return nil
	}
	wCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	var current *WifiSignal
	if out, err := exec.CommandContext(wCtx, "netsh", "wlan", "show", "interfaces").Output(); err == nil {
		if sig, ok := ParseNetshInterfaces(string(out)); ok {
			current = &sig
		}
	}

	var scanned []WifiSignal
	if out, err := exec.CommandContext(wCtx, "netsh", "wlan", "show", "networks", "mode=bssid").Output(); err == nil {
		scanned = ParseNetshNetworks(string(out))
	}

	if current == nil && len(scanned) == 0 {
		return nil
	}

	var result []WifiSignal
	seenID := make(map[string]bool)
	if current != nil {
		result = append(result, *current)
		seenID[current.ID] = true
	}

	if current != nil {
		curPrefix := bssidPrefix5(current.BSSID)
		curBase := ssidBasePrefix(current.SSID)
		for _, cand := range scanned {
			if cand.SSID == "" || seenID[cand.ID] {
				continue
			}
			sameRadioPrefix := curPrefix != "" && bssidPrefix5(cand.BSSID) == curPrefix
			sameBaseName := curBase != "" && ssidBasePrefix(cand.SSID) == curBase
			if sameRadioPrefix || sameBaseName {
				cand.Connected = false
				result = append(result, cand)
				seenID[cand.ID] = true
			}
		}
	} else {
		// No connected interface reported; return first pair matching 2.4/5 GHz if available.
		for _, cand := range scanned {
			if cand.SSID == "" || seenID[cand.ID] {
				continue
			}
			if isLikelyMerma(cand.SSID) {
				result = append(result, cand)
				seenID[cand.ID] = true
			}
		}
	}

	return result
}

// ParseNetshInterfaces parses Spanish or English `netsh wlan show interfaces` output.
func ParseNetshInterfaces(output string) (WifiSignal, bool) {
	var sig WifiSignal
	var radioType, bandStr string

	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := scanner.Text()
		m := reNetshKV.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(m[1]))
		val := strings.TrimSpace(m[2])
		switch {
		case key == "ssid":
			if val != "" {
				sig.SSID = val
			}
		case key == "bssid" || key == "ap bssid":
			if val != "" {
				sig.BSSID = strings.ToUpper(val)
			}
		case strings.Contains(key, "radio") || strings.Contains(key, "tipo de radio"):
			radioType = val
		case strings.Contains(key, "banda") || key == "band":
			bandStr = val
		case key == "canal" || key == "channel":
			if n := parseFirstInt(val); n > 0 {
				sig.Channel = n
			}
		}
	}

	if sig.SSID == "" {
		return WifiSignal{}, false
	}
	sig.ID, sig.Band = classifyWifiBand(sig.SSID, bandStr, radioType, sig.Channel)
	sig.Connected = true
	return sig, true
}

// ParseNetshNetworks parses Spanish or English `netsh wlan show networks mode=bssid` output.
func ParseNetshNetworks(output string) []WifiSignal {
	var out []WifiSignal
	var curSSID, curBSSID, curRadio, curBand string
	var curChannel int

	flush := func() {
		if curSSID == "" || (curBSSID == "" && curChannel == 0 && curRadio == "" && curBand == "") {
			return
		}
		id, band := classifyWifiBand(curSSID, curBand, curRadio, curChannel)
		out = append(out, WifiSignal{
			ID:      id,
			SSID:    curSSID,
			Band:    band,
			BSSID:   strings.ToUpper(curBSSID),
			Channel: curChannel,
		})
		curBSSID = ""
		curRadio = ""
		curBand = ""
		curChannel = 0
	}

	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := scanner.Text()
		if m := reNetshSSIDHdr.FindStringSubmatch(line); len(m) == 2 {
			flush()
			curSSID = strings.TrimSpace(m[1])
			continue
		}
		if curSSID == "" {
			continue
		}
		if m := reNetshBSSID.FindStringSubmatch(line); len(m) == 2 {
			flush()
			curBSSID = strings.ToUpper(strings.TrimSpace(m[1]))
			continue
		}
		if m := reNetshKV.FindStringSubmatch(line); len(m) == 3 {
			key := strings.ToLower(strings.TrimSpace(m[1]))
			val := strings.TrimSpace(m[2])
			switch {
			case strings.Contains(key, "radio") || strings.Contains(key, "tipo de radio"):
				curRadio = val
			case strings.Contains(key, "banda") || key == "band":
				curBand = val
			case key == "canal" || key == "channel":
				if n := parseFirstInt(val); n > 0 {
					curChannel = n
				}
			}
		}
	}
	flush()
	return out
}

func classifyWifiBand(ssid, bandStr, radioType string, channel int) (id, label string) {
	b := strings.ToLower(bandStr)
	r := strings.ToLower(radioType)
	s := strings.ToLower(strings.TrimSpace(ssid))

	if strings.Contains(b, "5") || channel >= 36 || strings.Contains(r, "802.11ac") || strings.Contains(r, "802.11a") {
		return "5GHz", "5 GHz AC"
	}
	if strings.HasSuffix(s, " ac") || strings.HasSuffix(s, "-ac") || strings.HasSuffix(s, "_ac") || strings.HasSuffix(s, " 5g") || strings.HasSuffix(s, "-5g") || strings.HasSuffix(s, "_5g") || strings.HasSuffix(s, "5ghz") {
		return "5GHz", "5 GHz AC"
	}
	return "2.4GHz", "2.4 GHz"
}

func bssidPrefix5(bssid string) string {
	parts := strings.Split(strings.ToUpper(strings.TrimSpace(bssid)), ":")
	if len(parts) < 5 {
		return ""
	}
	return strings.Join(parts[:5], ":")
}

func ssidBasePrefix(ssid string) string {
	s := strings.ToUpper(strings.TrimSpace(ssid))
	for _, suf := range []string{" 5GHZ", "-5GHZ", "_5GHZ", " 5G", "-5G", "_5G", " AC", "-AC", "_AC", " 2.4G", " 2.4", " 1", "-1", "_1", " 2"} {
		if strings.HasSuffix(s, suf) {
			return strings.TrimSpace(strings.TrimSuffix(s, suf))
		}
	}
	fields := strings.Fields(s)
	if len(fields) > 1 {
		return fields[0]
	}
	return s
}

func isLikelyMerma(ssid string) bool {
	return strings.Contains(strings.ToUpper(ssid), "MERMA")
}

func parseFirstInt(s string) int {
	m := reFirstInt.FindString(s)
	if m == "" {
		return 0
	}
	n, err := strconv.Atoi(m)
	if err != nil {
		return 0
	}
	return n
}
