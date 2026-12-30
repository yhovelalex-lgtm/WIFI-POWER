package netscan

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/yhovelalex-lgtm/WIFI-POWER/internal/oui"
)

// DiscoveredHost is a live host discovered on the local Wi-Fi/LAN segment.
type DiscoveredHost struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Hostname  string `json:"hostname"`
	LatencyMs int    `json:"latencyMs"`
	IsGateway bool   `json:"isGateway"`
	IsHost    bool   `json:"isHost"`
}

var (
	reARPPair   = regexp.MustCompile(`((?:\d{1,3}\.){3}\d{1,3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})`)
	reIPNeigh   = regexp.MustCompile(`^((?:\d{1,3}\.){3}\d{1,3})\s+.*\blladdr\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b`)
	reNBStatRow = regexp.MustCompile(`^\s*([A-Za-z0-9._-]{1,15})\s+<00>\s+(?:UNIQUE|ÚNICO|UNICO)`)
)

// ScanLAN warms the OS ARP cache across the local /24 subnet using non-admin
// UDP/TCP probes, reads the OS ARP table, includes the host PC, and resolves
// hostnames with tight timeouts.
func ScanLAN(ctx context.Context, info NetworkInfo) ([]DiscoveredHost, error) {
	scanCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()

	latencies := warmSubnetARP(scanCtx, info.HostIP)
	arpEntries := readARPCache(scanCtx)

	// Merge into map keyed by normalized MAC.
	byMAC := make(map[string]DiscoveredHost, len(arpEntries)+2)
	subnetPrefix := subnetPrefix24(info.HostIP)

	for ipStr, rawMAC := range arpEntries {
		ip4 := net.ParseIP(ipStr).To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsMulticast() || ip4[3] == 255 {
			continue
		}
		if subnetPrefix != "" && !strings.HasPrefix(ipStr, subnetPrefix) && ipStr != info.GatewayIP {
			continue
		}
		normMAC, err := oui.NormalizeMAC(rawMAC)
		if err != nil {
			continue
		}
		lat := -1
		if ms, ok := latencies[ipStr]; ok {
			lat = ms
		}
		byMAC[normMAC] = DiscoveredHost{
			IP:        ipStr,
			MAC:       normMAC,
			LatencyMs: lat,
			IsGateway: ipStr == info.GatewayIP,
			IsHost:    ipStr == info.HostIP,
		}
	}

	// Ensure host PC is always present even though it won't appear in ARP cache.
	if info.HostMAC != "" {
		if normMAC, err := oui.NormalizeMAC(info.HostMAC); err == nil {
			hn, _ := os.Hostname()
			byMAC[normMAC] = DiscoveredHost{
				IP:        info.HostIP,
				MAC:       normMAC,
				Hostname:  strings.TrimSpace(hn),
				LatencyMs: 0,
				IsHost:    true,
			}
		}
	}

	hosts := make([]DiscoveredHost, 0, len(byMAC))
	for _, h := range byMAC {
		hosts = append(hosts, h)
	}

	// Best-effort parallel hostname lookup bounded by scanCtx.
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	resolver := &net.Resolver{}
	for i := range hosts {
		if hosts[i].Hostname != "" || hosts[i].IsHost {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-scanCtx.Done():
				return
			}
			ip := hosts[idx].IP
			lookupCtx, lCancel := context.WithTimeout(scanCtx, 280*time.Millisecond)
			names, err := resolver.LookupAddr(lookupCtx, ip)
			lCancel()
			if err == nil && len(names) > 0 {
				hosts[idx].Hostname = strings.TrimSuffix(strings.TrimSpace(names[0]), ".")
				return
			}
			if runtime.GOOS == "windows" {
				if nb := lookupNetBIOS(scanCtx, ip); nb != "" {
					hosts[idx].Hostname = nb
				}
			}
		}(i)
	}
	wg.Wait()

	return hosts, nil
}

// warmSubnetARP pokes .1..254 concurrently to force the OS kernel to issue ARP
// requests without administrator/raw-socket privileges.
func warmSubnetARP(ctx context.Context, hostIP string) map[string]int {
	prefix := subnetPrefix24(hostIP)
	var mu sync.Mutex
	latencies := make(map[string]int)
	if prefix == "" {
		return latencies
	}

	jobs := make(chan string, 254)
	for i := 1; i <= 254; i++ {
		target := fmt.Sprintf("%s%d", prefix, i)
		if target == hostIP {
			continue
		}
		jobs <- target
	}
	close(jobs)

	var wg sync.WaitGroup
	workers := 48
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				// Send tiny UDP probes to mDNS and NetBIOS ports to wake sleeping phones/TVs.
				sendWakeUDP(ip, 5353)
				sendWakeUDP(ip, 137)

				bestMs := -1
				for _, port := range []int{80, 443, 62078, 8008} {
					if ctx.Err() != nil {
						return
					}
					start := time.Now()
					d := net.Dialer{Timeout: 110 * time.Millisecond}
					conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", ip, port))
					elapsed := int(time.Since(start).Milliseconds())
					if err == nil {
						_ = conn.Close()
						if bestMs < 0 || elapsed < bestMs {
							bestMs = elapsed
						}
						break
					}
					if errors.Is(err, syscall.ECONNREFUSED) || strings.Contains(strings.ToLower(err.Error()), "refused") {
						if bestMs < 0 || elapsed < bestMs {
							bestMs = elapsed
						}
						break
					}
				}
				if bestMs >= 0 {
					mu.Lock()
					latencies[ip] = bestMs
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	return latencies
}

func sendWakeUDP(ip string, port int) {
	conn, err := net.DialTimeout("udp4", fmt.Sprintf("%s:%d", ip, port), 40*time.Millisecond)
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = conn.Write([]byte{0x00})
}

func readARPCache(ctx context.Context) map[string]string {
	if runtime.GOOS == "windows" {
		out, err := exec.CommandContext(ctx, "arp", "-a").Output()
		if err != nil {
			return nil
		}
		return ParseARPOutput(string(out))
	}

	if data, err := os.ReadFile("/proc/net/arp"); err == nil {
		res := ParseLinuxProcNetARP(string(data))
		if len(res) > 0 {
			return res
		}
	}
	if out, err := exec.CommandContext(ctx, "ip", "neigh").Output(); err == nil {
		return ParseIPNeighOutput(string(out))
	}
	return nil
}

// ParseARPOutput parses Windows `arp -a` output in any OS language (Spanish, English, etc.).
func ParseARPOutput(output string) map[string]string {
	result := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		// Skip section headers like "Interfaz: 192.168.100.5 --- 0x9"
		if strings.Contains(line, "---") {
			continue
		}
		m := reARPPair.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		ipStr, rawMAC := m[1], m[2]
		if _, err := oui.NormalizeMAC(rawMAC); err != nil {
			continue
		}
		ip4 := net.ParseIP(ipStr).To4()
		if ip4 == nil || ip4.IsMulticast() || ip4[3] == 255 {
			continue
		}
		result[ipStr] = rawMAC
	}
	return result
}

// ParseLinuxProcNetARP parses /proc/net/arp skipping incomplete (flags 0x0) entries.
func ParseLinuxProcNetARP(content string) map[string]string {
	result := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(content))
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
		ipStr, flags, rawMAC := fields[0], fields[2], fields[3]
		if flags == "0x0" {
			continue
		}
		if _, err := oui.NormalizeMAC(rawMAC); err != nil {
			continue
		}
		result[ipStr] = rawMAC
	}
	return result
}

// ParseIPNeighOutput parses `ip neigh` lines.
func ParseIPNeighOutput(output string) map[string]string {
	result := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasSuffix(line, "FAILED") || strings.HasSuffix(line, "INCOMPLETE") {
			continue
		}
		m := reIPNeigh.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		if _, err := oui.NormalizeMAC(m[2]); err != nil {
			continue
		}
		result[m[1]] = m[2]
	}
	return result
}

func lookupNetBIOS(ctx context.Context, ip string) string {
	nbCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(nbCtx, "nbtstat", "-A", ip).Output()
	if err != nil {
		return ""
	}
	scanner := bufio.NewScanner(strings.NewReader(string(out)))
	for scanner.Scan() {
		m := reNBStatRow.FindStringSubmatch(scanner.Text())
		if len(m) == 2 {
			return strings.TrimSpace(m[1])
		}
	}
	return ""
}

func subnetPrefix24(ipStr string) string {
	ip4 := net.ParseIP(ipStr).To4()
	if ip4 == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.", ip4[0], ip4[1], ip4[2])
}
