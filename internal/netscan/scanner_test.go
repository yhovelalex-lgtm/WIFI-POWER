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

func TestParseWindowsNetshDualSignals(t *testing.T) {
	ifaceOut := `
Hay 1 interfaz en el sistema:

    Nombre                 : Wi-Fi
    Estado                 : conectado
    SSID                   : MERMA AC
    BSSID                  : 00:18:82:4a:91:05
    Tipo de radio          : 802.11ac
    Banda                  : 5 GHz
    Canal                  : 149
`
	cur, ok := ParseNetshInterfaces(ifaceOut)
	if !ok {
		t.Fatalf("expected connected interface to parse")
	}
	if cur.SSID != "MERMA AC" || cur.ID != "5GHz" || cur.Channel != 149 || !cur.Connected {
		t.Fatalf("unexpected current signal: %+v", cur)
	}

	netOut := `
Nombre de interfaz : Wi-Fi
Hay 2 redes visibles actualmente.

SSID 1 : MERMA 1
    Tipo de red            : Infraestructura
    BSSID 1                : 00:18:82:4a:91:01
         Tipo de radio     : 802.11n
         Canal             : 6

SSID 2 : MERMA AC
    Tipo de red            : Infraestructura
    BSSID 1                : 00:18:82:4a:91:05
         Tipo de radio     : 802.11ac
         Canal             : 149
`
	sigs := ParseNetshNetworks(netOut)
	if len(sigs) != 2 {
		t.Fatalf("expected 2 signals, got %d: %+v", len(sigs), sigs)
	}
	if sigs[0].SSID != "MERMA 1" || sigs[0].ID != "2.4GHz" || sigs[0].Channel != 6 {
		t.Fatalf("unexpected 2.4GHz signal: %+v", sigs[0])
	}
	if sigs[1].SSID != "MERMA AC" || sigs[1].ID != "5GHz" || sigs[1].Channel != 149 {
		t.Fatalf("unexpected 5GHz signal: %+v", sigs[1])
	}
	if bssidPrefix5(sigs[0].BSSID) != bssidPrefix5(sigs[1].BSSID) {
		t.Fatalf("expected matching BSSID 5-octet prefix for dual-band sibling router")
	}
}

