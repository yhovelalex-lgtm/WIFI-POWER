package netscan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/oui"
)

// NetworkInfo describes the active LAN interface and default gateway.
type NetworkInfo struct {
	InterfaceName string `json:"interfaceName"`
	HostIP        string `json:"hostIp"`
	HostMAC       string `json:"hostMac"`
	SubnetCIDR    string `json:"subnetCidr"`
	GatewayIP     string `json:"gatewayIp"`
}

var (
	reIPv4            = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reDefaultRouteWin = regexp.MustCompile(`(?m)^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+((?:\d{1,3}\.){3}\d{1,3})\s+((?:\d{1,3}\.){3}\d{1,3})`)
	reIPConfigGW      = regexp.MustCompile(`(?i)(?:default gateway|puerta de enlace)[^:\r\n]*:\s*(?:\r?\n\s*)*((?:\d{1,3}\.){3}\d{1,3})`)
)

// DetectNetworkInfo inspects active network interfaces and OS routing tables
// to identify the PC's LAN IPv4 address, MAC, /24 prefix, and router gateway IP.
func DetectNetworkInfo() (NetworkInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return NetworkInfo{}, fmt.Errorf("no se pudieron listar las interfaces de red: %w", err)
	}

	var best NetworkInfo
	bestScore := -1

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() {
				continue
			}
			score := scoreInterface(iface.Name, ip4)
			if score > bestScore {
				bestScore = score
				mac := ""
				if len(iface.HardwareAddr) == 6 {
					if norm, normErr := oui.NormalizeMAC(iface.HardwareAddr.String()); normErr == nil {
						mac = norm
					}
				}
				ones, bits := ipNet.Mask.Size()
				cidr := ""
				if ones > 0 && bits == 32 {
					netIP := ip4.Mask(ipNet.Mask)
					cidr = fmt.Sprintf("%s/%d", netIP.String(), ones)
				} else {
					cidr = fmt.Sprintf("%d.%d.%d.0/24", ip4[0], ip4[1], ip4[2])
				}
				best = NetworkInfo{
					InterfaceName: iface.Name,
					HostIP:        ip4.String(),
					HostMAC:       mac,
					SubnetCIDR:    cidr,
				}
			}
		}
	}

	if best.HostIP == "" {
		return NetworkInfo{}, fmt.Errorf("no se detectó una conexión Wi-Fi o LAN IPv4 activa")
	}

	gw := detectDefaultGateway(best.HostIP)
	if gw == "" {
		gw = fallbackGateway(best.HostIP)
	}
	best.GatewayIP = gw
	return best, nil
}

func scoreInterface(name string, ip net.IP) int {
	score := 1
	if isPrivateIPv4(ip) {
		score += 10
	}
	if ip[0] == 192 && ip[1] == 168 {
		score += 5
	}
	low := strings.ToLower(name)
	switch {
	case strings.Contains(low, "wi-fi") || strings.Contains(low, "wifi") || strings.Contains(low, "wlan") || strings.Contains(low, "wireless"):
		score += 6
	case strings.Contains(low, "eth") || strings.Contains(low, "ethernet") || strings.Contains(low, "en"):
		score += 3
	case strings.Contains(low, "vethernet") || strings.Contains(low, "virtual") || strings.Contains(low, "vmware") || strings.Contains(low, "vbox") || strings.Contains(low, "docker") || strings.Contains(low, "hyper-v") || strings.Contains(low, "tailscale") || strings.Contains(low, "wsl"):
		score -= 8
	}
	return score
}

func isPrivateIPv4(ip net.IP) bool {
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	switch {
	case ip4[0] == 192 && ip4[1] == 168:
		return true
	case ip4[0] == 10:
		return true
	case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
		return true
	default:
		return false
	}
}

func detectDefaultGateway(hostIP string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if runtime.GOOS == "windows" {
		if out, err := exec.CommandContext(ctx, "route", "print", "-4").Output(); err == nil {
			if gw := ParseWindowsRoutePrint(string(out), hostIP); gw != "" {
				return gw
			}
		}
		if out, err := exec.CommandContext(ctx, "ipconfig").Output(); err == nil {
			if gw := ParseWindowsIPConfigGateway(string(out)); gw != "" {
				return gw
			}
		}
		return ""
	}

	if data, err := os.ReadFile("/proc/net/route"); err == nil {
		if gw := ParseLinuxProcNetRoute(string(data)); gw != "" {
			return gw
		}
	}
	if out, err := exec.CommandContext(ctx, "ip", "route", "show", "default").Output(); err == nil {
		for _, tok := range strings.Fields(string(out)) {
			if ip := net.ParseIP(tok); ip != nil && ip.To4() != nil && !ip.IsUnspecified() {
				return ip.String()
			}
		}
	}
	return ""
}

// ParseWindowsRoutePrint extracts the default gateway IPv4 from `route print -4`,
// preferring a route bound to hostIP if present.
func ParseWindowsRoutePrint(output, hostIP string) string {
	matches := reDefaultRouteWin.FindAllStringSubmatch(output, -1)
	fallback := ""
	for _, m := range matches {
		gw := strings.TrimSpace(m[1])
		iface := strings.TrimSpace(m[2])
		if net.ParseIP(gw) == nil || gw == "0.0.0.0" {
			continue
		}
		if hostIP != "" && iface == hostIP {
			return gw
		}
		if fallback == "" {
			fallback = gw
		}
	}
	return fallback
}

// ParseWindowsIPConfigGateway extracts the default gateway from Spanish or English
// `ipconfig` output, ignoring blank or 0.0.0.0 values.
func ParseWindowsIPConfigGateway(output string) string {
	matches := reIPConfigGW.FindAllStringSubmatch(output, -1)
	for _, m := range matches {
		gw := strings.TrimSpace(m[1])
		if ip := net.ParseIP(gw); ip != nil && ip.To4() != nil && !ip.IsUnspecified() && !ip.IsLoopback() {
			return gw
		}
	}
	// Language-agnostic backup scan for lines mentioning enlace / gateway,
	// including continuation lines when Windows prints an IPv6 link-local gateway first.
	scanner := bufio.NewScanner(strings.NewReader(output))
	inGatewayBlock := false
	for scanner.Scan() {
		line := scanner.Text()
		low := strings.ToLower(line)
		isGWLine := strings.Contains(low, "enlace") || strings.Contains(low, "gateway")
		isContinuation := inGatewayBlock && strings.HasPrefix(line, " ") && !strings.Contains(line, ". .")
		if isGWLine || isContinuation {
			for _, candidate := range reIPv4.FindAllString(line, -1) {
				if ip := net.ParseIP(candidate); ip != nil && ip.To4() != nil && !ip.IsUnspecified() && !ip.IsLoopback() {
					return candidate
				}
			}
			inGatewayBlock = true
		} else {
			inGatewayBlock = false
		}
	}
	return ""
}

// ParseLinuxProcNetRoute decodes the little-endian hex gateway from /proc/net/route.
func ParseLinuxProcNetRoute(content string) string {
	scanner := bufio.NewScanner(bytes.NewBufferString(content))
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		dest, gwHex, flagsHex := fields[1], fields[2], fields[3]
		if dest != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(flagsHex, 16, 32)
		if err != nil || (flags&0x2) == 0 { // RTF_GATEWAY
			continue
		}
		raw, err := hex.DecodeString(gwHex)
		if err != nil || len(raw) != 4 {
			continue
		}
		ip := net.IPv4(raw[3], raw[2], raw[1], raw[0])
		if !ip.IsUnspecified() {
			return ip.String()
		}
	}
	return ""
}

func fallbackGateway(hostIP string) string {
	ip4 := net.ParseIP(hostIP).To4()
	if ip4 != nil {
		return fmt.Sprintf("%d.%d.%d.1", ip4[0], ip4[1], ip4[2])
	}
	for _, candidate := range []string{"192.168.0.1", "192.168.100.1", "192.168.1.1"} {
		conn, err := net.DialTimeout("tcp", candidate+":80", 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return candidate
		}
	}
	return "192.168.1.1"
}
