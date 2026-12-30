package oui

import "testing"

func TestNormalizeMAC(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"aa-bb-cc-dd-ee-ff", "AA:BB:CC:DD:EE:FF"},
		{"a4:83:e7:11:22:33", "A4:83:E7:11:22:33"},
		{"105f.49aa.bbcc", "10:5F:49:AA:BB:CC"},
		{"  00:18:82:01:02:03  ", "00:18:82:01:02:03"},
	}
	for _, tc := range valid {
		got, err := NormalizeMAC(tc.in)
		if err != nil {
			t.Fatalf("NormalizeMAC(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeMAC(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	invalid := []string{
		"",
		"FF:FF:FF:FF:FF:FF",
		"00:00:00:00:00:00",
		"01:00:5E:00:00:FB", // multicast
		"03:11:22:33:44:55", // multicast + local
		"ZZ:11:22:33:44:55",
		"AA:BB:CC:DD:EE",
	}
	for _, raw := range invalid {
		if got, err := NormalizeMAC(raw); err == nil {
			t.Fatalf("NormalizeMAC(%q) succeeded with %q, want error", raw, got)
		}
	}
}

func TestIsRandomizedMAC(t *testing.T) {
	if !IsRandomizedMAC("DA:A1:19:44:55:66") {
		t.Fatalf("expected DA:A1:19:44:55:66 to be randomized (bit 1 set)")
	}
	if !IsRandomizedMAC("2e-7b-aa-bb-cc-dd") {
		t.Fatalf("expected 2e-7b-aa-bb-cc-dd to be randomized")
	}
	if IsRandomizedMAC("A4:83:E7:11:22:33") {
		t.Fatalf("expected A4:83:E7:11:22:33 (Apple global) not to be randomized")
	}
	if IsRandomizedMAC("00:18:82:AA:BB:CC") {
		t.Fatalf("expected Huawei global MAC not to be randomized")
	}
}

func TestLookupVendorAndSuggestType(t *testing.T) {
	if v := LookupVendor("00:18:82:11:22:33"); v != "Huawei" {
		t.Fatalf("got vendor %q, want Huawei", v)
	}
	if v := LookupVendor("10:5F:49:11:22:33"); v != "Arris Group" {
		t.Fatalf("got vendor %q, want Arris Group", v)
	}
	if v := LookupVendor("DA:44:55:66:77:88"); v != "Dirección MAC Privada / Aleatoria" {
		t.Fatalf("got vendor %q, want Dirección MAC Privada / Aleatoria", v)
	}
	if typ := SuggestDeviceType("Huawei", "gateway", false, true, false); typ != "router" {
		t.Fatalf("got %q, want router", typ)
	}
	if typ := SuggestDeviceType("LG Electronics", "LGwebOSTV", false, false, false); typ != "tv" {
		t.Fatalf("got %q, want tv", typ)
	}
	if typ := SuggestDeviceType("Intel", "DESKTOP-CASA", false, false, false); typ != "pc" {
		t.Fatalf("got %q, want pc", typ)
	}
	if typ := SuggestDeviceType("Dirección MAC Privada / Aleatoria", "", true, false, false); typ != "phone" {
		t.Fatalf("got %q, want phone", typ)
	}
}
