package netscan

import "testing"

func TestParseARPOutputSpanishWindows(t *testing.T) {
	sample := `
Interfaz: 192.168.100.12 --- 0x9
  Dirección de Internet          Dirección física      Tipo
  192.168.100.1         00-18-82-11-22-33     dinámico
  192.168.100.25        da-a1-19-44-55-66     dinámico
  192.168.100.255       ff-ff-ff-ff-ff-ff     estático
  224.0.0.22            01-00-5e-00-00-16     estático
  239.255.255.250       01-00-5e-7f-ff-fa     estático
`
	got := ParseARPOutput(sample)
	if len(got) != 2 {
		t.Fatalf("expected 2 valid unicast hosts, got %d: %v", len(got), got)
	}
	if got["192.168.100.1"] != "00-18-82-11-22-33" {
		t.Fatalf("missing gateway entry: %v", got)
	}
	if got["192.168.100.25"] != "da-a1-19-44-55-66" {
		t.Fatalf("missing device entry: %v", got)
	}
}

func TestParseARPOutputEnglishWindows(t *testing.T) {
	sample := `
Interface: 192.168.0.15 --- 0xd
  Internet Address      Physical Address      Type
  192.168.0.1           10-5f-49-aa-bb-cc     dynamic
  192.168.0.20          a4-83-e7-12-34-56     static
  192.168.0.255         ff-ff-ff-ff-ff-ff     static
`
	got := ParseARPOutput(sample)
	if len(got) != 2 {
		t.Fatalf("expected 2 hosts, got %v", got)
	}
}

func TestParseLinuxProcNetARP(t *testing.T) {
	sample := `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         00:18:82:aa:bb:cc     *        wlan0
192.168.1.18     0x1         0x0         00:00:00:00:00:00     *        wlan0
192.168.1.33     0x1         0x2         14:f6:5a:22:33:44     *        wlan0
`
	got := ParseLinuxProcNetARP(sample)
	if len(got) != 2 {
		t.Fatalf("expected 2 entries, got %v", got)
	}
	if _, ok := got["192.168.1.18"]; ok {
		t.Fatalf("incomplete 0x0 ARP entry should be skipped")
	}
}

func TestParseWindowsGatewaySpanishAndEnglish(t *testing.T) {
	ipcfgES := `
Adaptador de LAN inalámbrica Wi-Fi:
   Dirección IPv4. . . . . . . . . . . . . . : 192.168.100.14
   Máscara de subred . . . . . . . . . . . . : 255.255.255.0
   Puerta de enlace predeterminada . . . . . : fe80::1%12
                                       192.168.100.1
`
	if gw := ParseWindowsIPConfigGateway(ipcfgES); gw != "192.168.100.1" {
		t.Fatalf("Spanish ipconfig got %q, want 192.168.100.1", gw)
	}

	routePrint := `
Rutas activas:
Destino de red        Máscara de red   Puerta de acceso   Interfaz       Métrica
          0.0.0.0          0.0.0.0      192.168.0.1    192.168.0.22     35
          0.0.0.0          0.0.0.0    192.168.100.1   192.168.100.14     25
`
	if gw := ParseWindowsRoutePrint(routePrint, "192.168.100.14"); gw != "192.168.100.1" {
		t.Fatalf("route print got %q, want 192.168.100.1", gw)
	}
}

func TestParseLinuxProcNetRoute(t *testing.T) {
	sample := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
wlan0	00000000	0164A8C0	0003	0	0	600	00000000	0	0	0
wlan0	0064A8C0	00000000	0001	0	0	600	00FFFFFF	0	0	0
`
	if gw := ParseLinuxProcNetRoute(sample); gw != "192.168.100.1" {
		t.Fatalf("got %q, want 192.168.100.1", gw)
	}
}
