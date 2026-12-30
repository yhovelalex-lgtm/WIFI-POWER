package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVaultEncryptionAndPIN(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wifi-power-vault.json")

	v, err := OpenVault(path)
	if err != nil {
		t.Fatalf("OpenVault failed: %v", err)
	}
	if v.IsConfigured() {
		t.Fatalf("expected new vault not to be configured")
	}

	if err := v.SetupPIN("12"); err == nil {
		t.Fatalf("expected short PIN error")
	}
	if err := v.SetupPIN("4829"); err != nil {
		t.Fatalf("SetupPIN failed: %v", err)
	}

	secretPassword := "ClaroSuperSecret#2026"
	if err := v.SaveRouterCredentials(RouterCredentials{
		GatewayIP: "192.168.100.1",
		Brand:     "Huawei",
		Model:     "HG8245Q2",
		Username:  "root",
		Password:  secretPassword,
	}); err != nil {
		t.Fatalf("SaveRouterCredentials failed: %v", err)
	}

	rawBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile vault failed: %v", err)
	}
	if strings.Contains(string(rawBytes), secretPassword) {
		t.Fatalf("plaintext router password leaked in vault file!")
	}
	if strings.Contains(string(rawBytes), "4829") {
		t.Fatalf("plaintext PIN leaked in vault file!")
	}

	// Reopen cold vault and unlock.
	v2, err := OpenVault(path)
	if err != nil {
		t.Fatalf("reopen OpenVault failed: %v", err)
	}
	if !v2.IsConfigured() || v2.IsUnlocked() {
		t.Fatalf("expected reopened vault configured=true unlocked=false")
	}
	if err := v2.VerifyPIN("9999"); err == nil {
		t.Fatalf("expected wrong PIN to fail")
	}
	if err := v2.VerifyPIN("4829"); err != nil {
		t.Fatalf("expected right PIN to unlock: %v", err)
	}
	creds, ok, err := v2.LoadRouterCredentials()
	if err != nil || !ok {
		t.Fatalf("LoadRouterCredentials failed: ok=%v err=%v", ok, err)
	}
	if creds.Password != secretPassword || creds.Username != "root" {
		t.Fatalf("unexpected decrypted credentials: %+v", creds)
	}
	pub := v2.PublicRouterInfo()
	if !pub.HasPassword || !pub.Configured || pub.Brand != "Huawei" {
		t.Fatalf("unexpected PublicRouterInfo: %+v", pub)
	}
}

func TestStateAntiLockoutAndUnknownBlocking(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wifi-power-data.json")
	st, err := OpenState(path)
	if err != nil {
		t.Fatalf("OpenState failed: %v", err)
	}

	routerMAC := "00:18:82:11:22:33"
	hostMAC := "F4:8C:50:44:55:66"
	adminPhoneMAC := "A4:83:E7:77:88:99"
	intruder1 := "14:F6:5A:AA:BB:CC"
	intruder2 := "DA:42:99:10:20:30" // randomized

	protected := map[string]string{
		routerMAC:     "gateway_router",
		hostMAC:       "host_pc",
		adminPhoneMAC: "admin_device",
	}

	now := time.Now()
	newUnknowns, err := st.MergeObservations([]ObservedHost{
		{MAC: routerMAC, IP: "192.168.100.1", Hostname: "claro-gw", Source: "lan", IsGateway: true},
		{MAC: hostMAC, IP: "192.168.100.10", Hostname: "DESKTOP-MI-PC", Source: "lan", WifiSSID: "MERMA AC", WifiBand: Scope5GHz, IsHost: true},
		{MAC: adminPhoneMAC, IP: "192.168.100.11", Hostname: "iPhone-Admin", Source: "lan", WifiSSID: "MERMA AC", WifiBand: Scope5GHz, IsAdmin: true},
		{MAC: intruder1, IP: "192.168.100.25", Hostname: "Redmi-Vecino", Source: "lan", WifiSSID: "MERMA 1", WifiBand: Scope24GHz},
		{MAC: intruder2, IP: "192.168.100.39", Hostname: "", Source: "lan", WifiSSID: "MERMA AC", WifiBand: Scope5GHz},
	}, protected, now)
	if err != nil {
		t.Fatalf("MergeObservations failed: %v", err)
	}
	if len(newUnknowns) != 2 {
		t.Fatalf("expected 2 newly unknown intruders, got %v", newUnknowns)
	}

	_, _, initCounts, _, _ := st.Snapshot()
	if initCounts.Band24Online != 1 || initCounts.Band24Unknown != 1 || initCounts.Band5Online != 3 || initCounts.Band5Unknown != 1 {
		t.Fatalf("unexpected dual-band counts: %+v", initCounts)
	}

	// Anti-lockout checks.
	for _, m := range []string{routerMAC, hostMAC, adminPhoneMAC} {
		if _, err := st.SetBlocked(m, ScopeBoth, protected); err == nil {
			t.Fatalf("expected anti-lockout error when blocking %s", m)
		}
	}

	// Trust intruder1 with custom name, then verify 1-click empty-name trust keeps CustomName.
	if _, err := st.SetTrusted(intruder1, "Celular de Ana", "phone", "Familiar", ScopeBoth); err != nil {
		t.Fatalf("SetTrusted failed: %v", err)
	}
	if dev, err := st.SetTrusted(intruder1, "", "", "", Scope5GHz); err != nil || dev.CustomName != "Celular de Ana" || dev.PolicyScope != Scope5GHz {
		t.Fatalf("1-click SetTrusted unexpected result: %+v err=%v", dev, err)
	}
	blocked, err := st.BlockAllUnknowns(ScopeBoth, protected)
	if err != nil {
		t.Fatalf("BlockAllUnknowns failed: %v", err)
	}
	if len(blocked) != 1 || blocked[0] != intruder2 {
		t.Fatalf("expected only %s blocked, got %v", intruder2, blocked)
	}
	if scopes := st.BlockedByMAC(); scopes[intruder2] != ScopeBoth {
		t.Fatalf("expected blocked scope 'both' for %s, got %+v", intruder2, scopes)
	}

	// Fortress mode keeps protected devices trusted.
	if err := st.SetFilterMode(FilterModeWhitelist, protected); err != nil {
		t.Fatalf("SetFilterMode whitelist failed: %v", err)
	}
	mode, devices, counts, events, _ := st.Snapshot()
	if mode != FilterModeWhitelist {
		t.Fatalf("got mode %q, want whitelist", mode)
	}
	if counts.UnknownOnline != 0 || counts.BlockedCount != 1 || counts.TrustedCount != 4 {
		t.Fatalf("unexpected counts: %+v", counts)
	}
	if len(events) == 0 || len(devices) != 5 {
		t.Fatalf("unexpected devices=%d events=%d", len(devices), len(events))
	}

	// Confirm persistence across reopen.
	st2, err := OpenState(path)
	if err != nil {
		t.Fatalf("reopen OpenState failed: %v", err)
	}
	m2, d2, _, _, _ := st2.Snapshot()
	if m2 != FilterModeWhitelist || len(d2) != 5 {
		t.Fatalf("state did not persist: mode=%q len=%d", m2, len(d2))
	}
}
