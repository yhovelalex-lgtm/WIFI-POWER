(() => {
  'use strict';

  const STORAGE_TOKEN_KEY = 'wifi_power_session_token';
  const LOCAL_BRIDGE_ORIGIN = 'http://127.0.0.1:8787';

  const state = {
    isRemotePreview: false, // true on github.io without active local backend bridge
    token: sessionStorage.getItem(STORAGE_TOKEN_KEY) || '',
    authConfigured: false,
    isLoopback: true,
    dashboard: null,
    activeTab: 'devices',
    activeFilter: 'all',
    activeSignal: 'all', // "all", "2.4GHz", "5GHz"
    policyScope: 'both', // "both", "2.4GHz", "5GHz"
    search: '',
    toastTimer: null,
    lastAssisted: null,
    demoData: null,
  };

  // ---------- DOM Helpers ----------
  const $ = (id) => document.getElementById(id);
  const escapeHTML = (str) => String(str ?? '').replace(/[&<>"']/g, (c) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));

  const DEVICE_ICONS = {
    router: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="14" width="20" height="8" rx="2"/><path d="M6.01 18H6"/><path d="M10.01 18H10"/><path d="M15 10v4"/><path d="M17.84 7.17a4 4 0 0 0-5.66 0"/><path d="M20.66 4.34a8 8 0 0 0-11.31 0"/></svg>',
    pc: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>',
    phone: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="2" width="14" height="20" rx="2"/><line x1="12" y1="18" x2="12.01" y2="18"/></svg>',
    tv: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="7" width="20" height="15" rx="2"/><polyline points="17 2 12 7 7 2"/></svg>',
    console: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="6" y1="12" x2="10" y2="12"/><line x1="8" y1="10" x2="8" y2="14"/><line x1="15" y1="13" x2="15.01" y2="13"/><line x1="18" y1="11" x2="18.01" y2="11"/><rect x="2" y="6" width="20" height="12" rx="4"/></svg>',
    iot: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/></svg>',
    unknown: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
  };

  const DEVICE_TYPE_LABELS = {
    router: 'Router',
    pc: 'PC / Laptop',
    phone: 'Celular / Tablet',
    tv: 'Smart TV',
    console: 'Consola',
    iot: 'Hogar / IoT',
    unknown: 'Equipo desconocido',
  };

  const PROTECTED_LABELS = {
    host_pc: 'Esta PC',
    gateway_router: 'Router Principal',
    admin_device: 'Tu Celular Vinculado',
  };

  function getSSIDNames() {
    const sigs = state.dashboard?.signals || [];
    const r = state.dashboard?.router || {};
    const s24 = sigs.find((s) => s.id === '2.4GHz')?.ssid || r.ssid24 || 'MERMA 1';
    const s5 = sigs.find((s) => s.id === '5GHz')?.ssid || r.ssid5 || 'MERMA AC';
    return { s24, s5 };
  }

  function scopeText(scope) {
    const { s24, s5 } = getSSIDNames();
    if (scope === '2.4GHz') return `${s24} (2.4 GHz)`;
    if (scope === '5GHz') return `${s5} (5 GHz AC)`;
    return `${s24} y ${s5}`;
  }

  // ---------- Environment Detection ----------
  function isLocalServedHost() {
    const h = window.location.hostname;
    if (h === '127.0.0.1' || h === 'localhost' || h === '[::1]') return true;
    if (/^192\.168\.\d+\.\d+$/.test(h)) return true;
    if (/^10\.\d+\.\d+\.\d+$/.test(h)) return true;
    if (/^172\.(1[6-9]|2\d|3[0-1])\.\d+\.\d+$/.test(h)) return true;
    return false;
  }

  async function probeLocalPortable() {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 1200);
    try {
      const res = await fetch(`${LOCAL_BRIDGE_ORIGIN}/api/health`, { signal: ctrl.signal, mode: 'cors' });
      if (!res.ok) return false;
      const data = await res.json();
      return Boolean(data && data.ok && data.app === 'wifi-power');
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  // ---------- Client-Side Demo Store (GitHub Pages mode) ----------
  function initBrowserDemoData() {
    const now = new Date();
    const ago = (mins) => new Date(now.getTime() - mins * 60000).toISOString();
    state.demoData = {
      version: '1.1.0',
      simulator: true,
      routerConnected: true,
      signals: [
        { id: '2.4GHz', ssid: 'MERMA 1', band: '2.4 GHz', connected: true },
        { id: '5GHz', ssid: 'MERMA AC', band: '5 GHz AC', connected: true },
      ],
      filterMode: 'blacklist',
      lastScanAt: now.toISOString(),
      lanUrl: 'http://192.168.100.10:8787',
      network: {
        interfaceName: 'Wi-Fi',
        hostIp: '192.168.100.10',
        hostMac: 'F4:8C:50:22:18:9A',
        gatewayIp: '192.168.100.1',
      },
      router: {
        gatewayIp: '192.168.100.1',
        url: 'http://192.168.100.1',
        brand: 'Huawei',
        model: 'HG8245Q2 (Simulador Dual-Band)',
        ssid24: 'MERMA 1',
        ssid5: 'MERMA AC',
        reachable: true,
        menuSteps: 'Avanzado → Seguridad → Filtro MAC Wi-Fi → Aplicar en MERMA 1 (SSID-1) y MERMA AC (SSID-5).',
      },
      routerSaved: {
        configured: true,
        hasPassword: false,
        gatewayIp: '192.168.100.1',
        brand: 'Huawei',
        model: 'HG8245Q2',
        username: 'root',
        ssid24: 'MERMA 1',
        ssid5: 'MERMA AC',
        useSimulator: true,
      },
      syncNote: 'Simulador interactivo (MERMA 1 + MERMA AC). Descarga WIFI-POWER.exe para controlar tu router real.',
      devices: [
        { mac: '14:F6:5A:99:4E:72', ip: '192.168.100.37', hostname: 'Redmi-Note-12', customName: '', deviceType: 'phone', vendor: 'Xiaomi', isRandomized: false, status: 'unknown', online: true, latencyMs: 28, signalInfo: 'MERMA 1 · Wi-Fi 2.4 GHz (-71 dBm)', wifiSsid: 'MERMA 1', wifiBand: '2.4GHz', policyScope: 'both', source: 'router', routerSyncState: 'local_only', firstSeen: ago(18), lastSeen: ago(0) },
        { mac: 'DA:4E:91:7B:23:C5', ip: '192.168.100.43', hostname: '', customName: '', deviceType: 'phone', vendor: 'Dirección MAC Privada / Aleatoria', isRandomized: true, status: 'unknown', online: true, latencyMs: 39, signalInfo: 'MERMA AC · Wi-Fi 5 GHz (-76 dBm)', wifiSsid: 'MERMA AC', wifiBand: '5GHz', policyScope: 'both', source: 'lan', routerSyncState: 'local_only', firstSeen: ago(6), lastSeen: ago(0) },
        { mac: '00:18:82:4A:91:01', ip: '192.168.100.1', hostname: 'claro-hg8245q2', customName: 'Router Claro Principal', deviceType: 'router', vendor: 'Huawei', isRandomized: false, status: 'trusted', protectedReason: 'gateway_router', online: true, latencyMs: 1, signalInfo: 'Fibra Óptica ONT', wifiSsid: 'Router Principal', wifiBand: 'LAN', policyScope: 'both', source: 'router', routerSyncState: 'synced', firstSeen: ago(480), lastSeen: ago(0) },
        { mac: 'F4:8C:50:22:18:9A', ip: '192.168.100.10', hostname: 'DESKTOP-CASA-WIN11', customName: 'Esta PC (Administrador)', deviceType: 'pc', vendor: 'Intel', isRandomized: false, status: 'trusted', protectedReason: 'host_pc', online: true, latencyMs: 0, signalInfo: 'MERMA AC · Wi-Fi 5 GHz (-42 dBm)', wifiSsid: 'MERMA AC', wifiBand: '5GHz', policyScope: 'both', source: 'lan', routerSyncState: 'synced', firstSeen: ago(480), lastSeen: ago(0) },
        { mac: '78:5D:C8:11:44:20', ip: '192.168.100.14', hostname: 'LGwebOSTV-Sala', customName: 'Smart TV LG Sala', deviceType: 'tv', vendor: 'LG Electronics', isRandomized: false, status: 'trusted', online: true, latencyMs: 6, signalInfo: 'MERMA AC · Wi-Fi 5 GHz (-51 dBm)', wifiSsid: 'MERMA AC', wifiBand: '5GHz', policyScope: 'both', source: 'router', routerSyncState: 'synced', firstSeen: ago(480), lastSeen: ago(0) },
        { mac: '90:18:7C:65:B2:11', ip: '192.168.100.18', hostname: 'Galaxy-A54-Mama', customName: 'Celular Samsung de Mamá', deviceType: 'phone', vendor: 'Samsung', isRandomized: false, status: 'trusted', online: true, latencyMs: 12, signalInfo: 'MERMA 1 · Wi-Fi 2.4 GHz (-58 dBm)', wifiSsid: 'MERMA 1', wifiBand: '2.4GHz', policyScope: 'both', source: 'router', routerSyncState: 'synced', firstSeen: ago(360), lastSeen: ago(0) },
        { mac: 'A4:83:E7:33:C0:44', ip: '192.168.100.21', hostname: 'iPhone-Admin', customName: 'Celular Vinculado (Admin)', deviceType: 'phone', vendor: 'Apple', isRandomized: false, status: 'trusted', protectedReason: 'admin_device', online: true, latencyMs: 9, signalInfo: 'MERMA AC · Wi-Fi 5 GHz (-48 dBm)', wifiSsid: 'MERMA AC', wifiBand: '5GHz', policyScope: 'both', source: 'router', routerSyncState: 'synced', firstSeen: ago(240), lastSeen: ago(0) },
        { mac: 'F8:46:1C:77:09:3E', ip: '192.168.100.24', hostname: 'PS5-Sala', customName: 'PlayStation 5', deviceType: 'console', vendor: 'Sony Interactive (PlayStation)', isRandomized: false, status: 'trusted', online: true, latencyMs: 4, signalInfo: 'MERMA AC · Wi-Fi 5 GHz (-46 dBm)', wifiSsid: 'MERMA AC', wifiBand: '5GHz', policyScope: 'both', source: 'router', routerSyncState: 'synced', firstSeen: ago(190), lastSeen: ago(0) },
      ],
      events: [
        { id: 'e1', timestamp: ago(6), type: 'new_unknown', message: '¡Nuevo equipo sin permiso en MERMA AC! (Dirección MAC Privada / Aleatoria — DA:4E:91:7B:23:C5)' },
        { id: 'e2', timestamp: ago(18), type: 'new_unknown', message: '¡Nuevo equipo sin permiso en MERMA 1! (Redmi-Note-12 — 14:F6:5A:99:4E:72)' },
        { id: 'e3', timestamp: ago(240), type: 'trusted', message: 'Equipo protegido vinculado: Celular Vinculado (Admin) (192.168.100.21)' },
      ],
    };
    recomputeDemoCounts();
  }

  function recomputeDemoCounts() {
    const d = state.demoData;
    const c = {
      totalOnline: 0, totalKnown: d.devices.length,
      unknownOnline: 0, unknownTotal: 0,
      trustedCount: 0, blockedCount: 0, randomizedCount: 0,
      band24Online: 0, band24Unknown: 0,
      band5Online: 0, band5Unknown: 0,
    };
    for (const dev of d.devices) {
      if (dev.online) {
        c.totalOnline++;
        if (dev.status === 'unknown') c.unknownOnline++;
        if (dev.isRandomized) c.randomizedCount++;
        if (dev.wifiBand === '2.4GHz') {
          c.band24Online++;
          if (dev.status === 'unknown') c.band24Unknown++;
        } else if (dev.wifiBand === '5GHz') {
          c.band5Online++;
          if (dev.status === 'unknown') c.band5Unknown++;
        }
      }
      if (dev.status === 'unknown') c.unknownTotal++;
      if (dev.status === 'trusted') c.trustedCount++;
      if (dev.status === 'blocked') c.blockedCount++;
    }
    d.devices.sort((a, b) => {
      const rank = (x) => {
        if (x.online && x.status === 'unknown') return 0;
        if (x.online && x.status === 'blocked') return 1;
        if (x.online && x.status === 'trusted') return 2;
        if (x.status === 'blocked') return 3;
        if (x.status === 'unknown') return 4;
        return 5;
      };
      return rank(a) - rank(b);
    });
    d.counts = c;
  }

  // ---------- API Client ----------
  async function api(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    if (state.token) headers['Authorization'] = `Bearer ${state.token}`;
    const res = await fetch(path, {
      method: opts.method || 'GET',
      headers,
      credentials: 'same-origin',
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    let data = {};
    try { data = await res.json(); } catch {}
    if (!res.ok) {
      const err = new Error(data.error || `Error HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  // ---------- Bootstrap ----------
  async function init() {
    bindEvents();

    if (!isLocalServedHost()) {
      $('portable-bar').classList.remove('hidden');
      state.isRemotePreview = true;
      initBrowserDemoData();
      state.dashboard = state.demoData;
      showAppShell();
      renderDashboard();
      $('footer-mode-tag').textContent = 'Vista previa interactiva (GitHub Pages)';

      const localRunning = await probeLocalPortable();
      if (localRunning) {
        $('btn-connect-local').classList.remove('hidden');
        $('portable-bar-title').textContent = '¡WIFI-POWER.exe detectado en tu PC!';
        $('portable-bar-desc').textContent = 'Haz clic en conectar para controlar tu router Claro real en vivo.';
      }
      return;
    }

    const params = new URLSearchParams(window.location.search);
    const pairCode = params.get('pair');
    if (pairCode) {
      try {
        const res = await api('/api/auth/pair', { method: 'POST', body: { code: pairCode } });
        saveToken(res.token);
        window.history.replaceState({}, document.title, window.location.pathname);
        showToast('Celular vinculado y protegido contra autobloqueos.');
        await loadLiveDashboard();
        showAppShell();
        return;
      } catch (err) {
        showAuthScreen(true, err.message);
        return;
      }
    }

    try {
      const status = await api('/api/auth/status');
      state.authConfigured = status.configured;
      state.isLoopback = status.isLoopback;
      if (status.authenticated) {
        await loadLiveDashboard();
        showAppShell();
      } else {
        showAuthScreen(status.configured, '');
      }
    } catch {
      showAuthScreen(true, 'No se pudo conectar con el servicio local de WIFI-POWER.');
    }
  }

  function saveToken(tok) {
    state.token = tok || '';
    if (tok) sessionStorage.setItem(STORAGE_TOKEN_KEY, tok);
    else sessionStorage.removeItem(STORAGE_TOKEN_KEY);
  }

  function showAuthScreen(configured, errorMsg) {
    $('app-shell').classList.add('hidden');
    $('auth-screen').classList.remove('hidden');
    state.authConfigured = configured;
    $('auth-pin-input').value = '';
    $('auth-pin-confirm').value = '';
    if (configured) {
      $('auth-heading').textContent = 'Desbloquear WIFI-POWER';
      $('auth-subtitle').textContent = 'Ingresa tu PIN o contraseña maestra para ver y controlar tus redes Wi-Fi.';
      $('auth-confirm-group').classList.add('hidden');
      $('btn-auth-submit').textContent = 'Entrar al panel';
    } else {
      $('auth-heading').textContent = 'Crea tu PIN maestro';
      $('auth-subtitle').textContent = 'Protege WIFI-POWER para que ningún intruso conectado al mismo Wi-Fi pueda abrir este panel.';
      $('auth-confirm-group').classList.remove('hidden');
      $('btn-auth-submit').textContent = 'Guardar PIN y escanear mi Wi-Fi';
    }
    const errEl = $('auth-error');
    if (errorMsg) {
      errEl.textContent = errorMsg;
      errEl.classList.remove('hidden');
    } else {
      errEl.classList.add('hidden');
    }
    setTimeout(() => $('auth-pin-input').focus(), 60);
  }

  function showAppShell() {
    $('auth-screen').classList.add('hidden');
    $('app-shell').classList.remove('hidden');
  }

  async function loadLiveDashboard() {
    const data = await api('/api/dashboard');
    state.dashboard = data;
    renderDashboard();
  }

  // ---------- Rendering ----------
  function renderDashboard() {
    const d = state.dashboard;
    if (!d) return;

    const { s24, s5 } = getSSIDNames();
    const counts = d.counts || {
      totalOnline: 0, unknownOnline: 0, trustedCount: 0, blockedCount: 0,
      band24Online: 0, band24Unknown: 0, band5Online: 0, band5Unknown: 0,
    };

    $('stat-online').textContent = counts.totalOnline;
    $('stat-unknown').textContent = counts.unknownOnline;
    $('stat-trusted').textContent = counts.trustedCount;
    $('stat-blocked').textContent = counts.blockedCount;

    // Dual-signal cards (MERMA 1 + MERMA AC)
    $('sig-24-name').textContent = s24;
    $('sig-5-name').textContent = s5;
    $('callout-ssids').textContent = `${s24} y ${s5}`;

    const setSignalCounter = (onlineId, unkId, online, unknown) => {
      $(onlineId).textContent = `${online} conectado${online === 1 ? '' : 's'}`;
      const uEl = $(unkId);
      if (unknown > 0) {
        uEl.textContent = `${unknown} sin permiso`;
        uEl.classList.remove('hidden');
      } else {
        uEl.classList.add('hidden');
      }
    };
    setSignalCounter('sig-all-online', 'sig-all-unknown', counts.totalOnline, counts.unknownOnline);
    setSignalCounter('sig-24-online', 'sig-24-unknown', counts.band24Online || 0, counts.band24Unknown || 0);
    setSignalCounter('sig-5-online', 'sig-5-unknown', counts.band5Online || 0, counts.band5Unknown || 0);

    // Sync scope selector option labels dynamically
    const sel = $('policy-scope-select');
    sel.options[0].textContent = `${s24} y ${s5} (Ambas)`;
    sel.options[1].textContent = `Solo ${s24} (2.4 GHz)`;
    sel.options[2].textContent = `Solo ${s5} (5 GHz AC)`;
    sel.value = state.policyScope;

    // Show router connect callout in live mode when credentials aren't saved yet
    const needsRouterCreds = !state.isRemotePreview && !d.simulator && !d.routerConnected;
    $('router-connect-callout').classList.toggle('hidden', !needsRouterCreds);

    // Dynamic browser tab title & intruder banner
    if (counts.unknownOnline > 0) {
      document.title = `(${counts.unknownOnline} ${counts.unknownOnline === 1 ? 'INTRUSO' : 'INTRUSOS'}) WIFI-POWER`;
      $('intruder-banner').classList.remove('hidden');
      $('safe-banner').classList.add('hidden');
      $('intruder-banner-title').textContent = counts.unknownOnline === 1
        ? '¡INTRUSO / SIN PERMISO DETECTADO!'
        : `¡${counts.unknownOnline} EQUIPOS SIN PERMISO DETECTADOS!`;
      $('intruder-banner-desc').textContent = `Hay equipos fuera de tu lista en ${s24} / ${s5}. Puedes darles permiso o quitarlos del Wi-Fi en 1 clic.`;
    } else {
      document.title = 'WIFI-POWER — Red limpia';
      $('intruder-banner').classList.add('hidden');
      $('safe-banner').classList.remove('hidden');
    }

    $('last-scan-chip').textContent = d.lastScanAt
      ? `Último escaneo: ${formatTime(d.lastScanAt)}`
      : 'Escaneo listo';

    // Fortress toggle
    const isWL = d.filterMode === 'whitelist';
    $('toggle-fortress').checked = isWL;
    $('policy-mode-label').textContent = isWL ? 'Modo Fortaleza' : 'Lista Negra';
    $('policy-mode-desc').textContent = isWL
      ? 'Solo equipos con permiso'
      : 'Quita equipos manualmente';

    // Topbar & Router status
    const router = d.router || {};
    const gw = router.gatewayIp || (d.network && d.network.gatewayIp) || '192.168.100.1';
    const routerURL = router.url || `http://${gw}`;
    $('topbar-subtitle').textContent = d.simulator
      ? `Simulador Claro · ${s24} + ${s5}`
      : `Router Claro ${router.brand || ''} · ${s24} + ${s5}`;
    $('router-brand-label').textContent = router.brand
      ? `${router.brand} · ${router.model || gw}`
      : `Router ${gw}`;
    $('router-sync-note').textContent = d.syncNote || '';
    $('router-dot').className = `status-dot ${router.reachable || d.simulator ? 'dot-ok' : 'dot-warn'}`;
    $('router-direct-link').href = routerURL;
    $('btn-copy-all-blocked').classList.toggle('hidden', counts.blockedCount === 0);
    if (!state.isRemotePreview) {
      $('footer-mode-tag').textContent = d.simulator ? 'Modo Simulador local' : `Red LAN: ${d.network?.hostIp || ''}`;
    }

    renderDevices();
    renderEvents();
  }

  function renderDevices() {
    const d = state.dashboard;
    const listEl = $('devices-list');
    const emptyEl = $('devices-empty');
    if (!d || !Array.isArray(d.devices)) return;

    const { s24, s5 } = getSSIDNames();
    const q = state.search.trim().toLowerCase();
    const filtered = d.devices.filter((dev) => {
      if (state.activeSignal !== 'all' && dev.wifiBand !== state.activeSignal) return false;
      if (state.activeFilter === 'unknown' && dev.status !== 'unknown') return false;
      if (state.activeFilter === 'trusted' && dev.status !== 'trusted') return false;
      if (state.activeFilter === 'blocked' && dev.status !== 'blocked') return false;
      if (state.activeFilter === 'offline' && dev.online) return false;
      if (q) {
        const hay = `${dev.customName} ${dev.hostname} ${dev.vendor} ${dev.wifiSsid || ''} ${dev.wifiBand || ''} ${dev.ip} ${dev.mac} ${dev.notes || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      listEl.innerHTML = '';
      emptyEl.classList.remove('hidden');
      return;
    }
    emptyEl.classList.add('hidden');

    listEl.innerHTML = filtered.map((dev) => {
      const displayName = dev.customName || dev.hostname || (dev.vendor && dev.vendor !== 'Fabricante desconocido' ? dev.vendor : `Equipo ${dev.ip}`);
      const icon = DEVICE_ICONS[dev.deviceType] || DEVICE_ICONS.unknown;
      const typeLabel = DEVICE_TYPE_LABELS[dev.deviceType] || 'Equipo';
      const statusBadge = dev.status === 'unknown'
        ? '<span class="badge badge-unknown">Sin permiso</span>'
        : dev.status === 'blocked'
          ? '<span class="badge badge-blocked">Quitado</span>'
          : '<span class="badge badge-trusted">Con permiso</span>';

      // Signal badge (MERMA 1 / MERMA AC / Cable LAN)
      let signalBadge = '';
      if (dev.wifiBand === '2.4GHz') {
        signalBadge = `<span class="badge badge-signal-24">${escapeHTML(dev.wifiSsid || s24)} · 2.4 GHz</span>`;
      } else if (dev.wifiBand === '5GHz') {
        signalBadge = `<span class="badge badge-signal-5">${escapeHTML(dev.wifiSsid || s5)} · 5 GHz</span>`;
      } else if (dev.wifiBand === 'LAN') {
        signalBadge = '<span class="badge badge-signal-lan">Cable LAN</span>';
      }

      const syncBadge = dev.status === 'blocked'
        ? (dev.routerSyncState === 'synced'
          ? '<span class="badge badge-sync-ok">Aplicado en router</span>'
          : '<span class="badge badge-sync-pending">Pendiente en router</span>')
        : '';

      const protectedBadge = dev.protectedReason
        ? `<span class="badge badge-protected">${escapeHTML(PROTECTED_LABELS[dev.protectedReason] || 'Protegido')}</span>`
        : '';
      const randomBadge = dev.isRandomized
        ? '<span class="badge badge-random" title="Este celular o laptop usa una dirección MAC aleatoria/privada para ocultar su marca real.">MAC aleatoria</span>'
        : '';
      const offlineBadge = !dev.online ? '<span class="badge badge-offline">Desconectado</span>' : '';
      const pingText = dev.online && dev.latencyMs >= 0 ? `${dev.latencyMs} ms` : '—';

      let actions = '';
      if (dev.status === 'unknown') {
        actions = `
          <button type="button" class="btn btn-emerald" data-action="quick-trust" data-mac="${escapeHTML(dev.mac)}">Dar permiso</button>
          <button type="button" class="btn btn-danger-solid" data-action="block" data-mac="${escapeHTML(dev.mac)}">Quitar del Wi-Fi</button>
          <button type="button" class="btn btn-secondary" data-action="edit" data-mac="${escapeHTML(dev.mac)}">Poner nombre</button>
        `;
      } else if (dev.status === 'blocked') {
        actions = `
          <button type="button" class="btn btn-emerald" data-action="quick-trust" data-mac="${escapeHTML(dev.mac)}">Dar permiso</button>
          <button type="button" class="btn btn-secondary" data-action="edit" data-mac="${escapeHTML(dev.mac)}">Editar nombre</button>
        `;
      } else {
        actions = `<button type="button" class="btn btn-secondary" data-action="edit" data-mac="${escapeHTML(dev.mac)}">Editar nombre</button>`;
        if (!dev.protectedReason) {
          actions += `<button type="button" class="btn btn-danger-outline" data-action="block" data-mac="${escapeHTML(dev.mac)}">Quitar del Wi-Fi</button>`;
        }
      }

      return `
        <article class="device-card is-${escapeHTML(dev.status)}">
          <div class="device-main">
            <div class="device-icon" aria-hidden="true">${icon}</div>
            <div class="device-info">
              <div class="device-title-row">
                <h3 class="device-name">${escapeHTML(displayName)}</h3>
                ${statusBadge}
                ${signalBadge}
                ${protectedBadge}
                ${randomBadge}
                ${syncBadge}
                ${offlineBadge}
              </div>
              <div class="device-meta-row">
                <span>${escapeHTML(dev.vendor || 'Fabricante desconocido')} · ${escapeHTML(typeLabel)}</span>
                <span class="mono">${escapeHTML(dev.ip || 'Sin IP')}</span>
                <button type="button" class="mac-copy-btn" data-action="copy-mac" data-mac="${escapeHTML(dev.mac)}" title="Copiar dirección MAC">${escapeHTML(dev.mac)}</button>
                <span>Ping: ${escapeHTML(pingText)}</span>
              </div>
              <div class="device-sub-row">
                <span>Primera vez: ${formatTime(dev.firstSeen)}</span>
                <span>Última vez: ${formatTime(dev.lastSeen)}</span>
                ${dev.status === 'blocked' && dev.policyScope ? `<span>Alcance: ${escapeHTML(scopeText(dev.policyScope))}</span>` : ''}
                ${dev.notes ? `<span>Nota: ${escapeHTML(dev.notes)}</span>` : ''}
              </div>
            </div>
          </div>
          <div class="device-actions">${actions}</div>
        </article>
      `;
    }).join('');
  }

  function renderEvents() {
    const events = (state.dashboard && state.dashboard.events) || [];
    const list = $('events-list');
    const empty = $('events-empty');
    if (events.length === 0) {
      list.innerHTML = '';
      empty.classList.remove('hidden');
      return;
    }
    empty.classList.add('hidden');
    list.innerHTML = events.map((ev) => `
      <li class="event-row">
        <div class="event-msg-wrap">
          <span class="event-dot type-${escapeHTML(ev.type)}" aria-hidden="true"></span>
          <span>${escapeHTML(ev.message)}</span>
        </div>
        <span class="event-time">${formatTime(ev.timestamp)}</span>
      </li>
    `).join('');
  }

  function formatTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    const now = new Date();
    const sameDay = d.toDateString() === now.toDateString();
    return sameDay
      ? `Hoy ${d.toLocaleTimeString('es-PE', { hour: '2-digit', minute: '2-digit' })}`
      : d.toLocaleString('es-PE', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
  }

  // ---------- Actions ----------
  async function handleScan() {
    const btn = $('btn-scan-now');
    btn.disabled = true;
    btn.querySelector('span').textContent = 'Escaneando…';
    try {
      if (state.isRemotePreview) {
        await new Promise((r) => setTimeout(r, 400));
        state.demoData.lastScanAt = new Date().toISOString();
        state.dashboard = state.demoData;
        renderDashboard();
        showToast('Escaneo simulado completado. Descarga WIFI-POWER.exe para escanear tu Wi-Fi real.');
        return;
      }
      const data = await api('/api/scan', { method: 'POST' });
      state.dashboard = data;
      renderDashboard();
      showToast(data.message || 'Escaneo de red completado.');
    } catch (err) {
      showToast(err.message);
    } finally {
      btn.disabled = false;
      btn.querySelector('span').textContent = 'Escanear ahora';
    }
  }

  async function handleQuickTrust(mac) {
    const scope = state.policyScope;
    try {
      if (state.isRemotePreview) {
        const dev = state.demoData.devices.find((x) => x.mac === mac);
        if (!dev) return;
        dev.status = 'trusted';
        dev.online = true;
        dev.policyScope = scope;
        dev.routerSyncState = 'synced';
        state.demoData.events.unshift({
          id: String(Date.now()), timestamp: new Date().toISOString(), type: 'trusted',
          message: `Permiso concedido en ${scopeText(scope)} (Simulador): ${dev.customName || dev.hostname || dev.vendor} (${dev.mac})`,
        });
        recomputeDemoCounts();
        state.dashboard = state.demoData;
        renderDashboard();
        showToast(`Permiso concedido en ${scopeText(scope)}.`);
        return;
      }
      const data = await api('/api/devices/trust', { method: 'POST', body: { mac, scope } });
      state.dashboard = data;
      renderDashboard();
      showToast(data.message || `Permiso concedido en ${scopeText(scope)}.`);
      maybeOpenAssisted(data.syncResult);
    } catch (err) {
      showToast(err.message);
    }
  }

  async function handleBlock(mac) {
    const scope = state.policyScope;
    try {
      if (state.isRemotePreview) {
        const dev = state.demoData.devices.find((x) => x.mac === mac);
        if (!dev) return;
        if (dev.protectedReason) return showToast('Protección anti-autobloqueo: equipo protegido.');
        dev.status = 'blocked';
        dev.policyScope = scope;
        if (scope === 'both' || dev.wifiBand === scope) dev.online = false;
        dev.routerSyncState = 'synced';
        state.demoData.events.unshift({
          id: String(Date.now()), timestamp: new Date().toISOString(), type: 'blocked',
          message: `Quitado del Wi-Fi en ${scopeText(scope)} (Simulador): ${dev.customName || dev.hostname || dev.vendor} (${dev.mac})`,
        });
        recomputeDemoCounts();
        state.dashboard = state.demoData;
        renderDashboard();
        showToast(`Equipo quitado de ${scopeText(scope)} (Simulador).`);
        return;
      }
      const data = await api('/api/devices/block', { method: 'POST', body: { mac, scope } });
      state.dashboard = data;
      renderDashboard();
      showToast(data.message || `Equipo quitado de ${scopeText(scope)}.`);
      maybeOpenAssisted(data.syncResult);
    } catch (err) {
      showToast(err.message);
    }
  }

  async function handleBlockAllUnknowns() {
    const scope = state.policyScope;
    try {
      if (state.isRemotePreview) {
        let count = 0;
        for (const dev of state.demoData.devices) {
          if (dev.status === 'unknown' && !dev.protectedReason) {
            dev.status = 'blocked';
            dev.policyScope = scope;
            if (scope === 'both' || dev.wifiBand === scope) dev.online = false;
            dev.routerSyncState = 'synced';
            count++;
          }
        }
        state.demoData.events.unshift({
          id: String(Date.now()), timestamp: new Date().toISOString(), type: 'blocked',
          message: `Quitado masivo en ${scopeText(scope)} (Simulador): ${count} equipo(s) sin permiso.`,
        });
        recomputeDemoCounts();
        state.dashboard = state.demoData;
        renderDashboard();
        showToast(`Se quitaron ${count} equipo(s) de ${scopeText(scope)}.`);
        return;
      }
      const data = await api('/api/devices/block-unknowns', { method: 'POST', body: { scope } });
      state.dashboard = data;
      renderDashboard();
      showToast(data.message || `Equipos sin permiso quitados de ${scopeText(scope)}.`);
      maybeOpenAssisted(data.syncResult);
    } catch (err) {
      showToast(err.message);
    }
  }

  async function handleSetFilterMode(mode) {
    const scope = state.policyScope;
    try {
      if (state.isRemotePreview) {
        state.demoData.filterMode = mode;
        for (const dev of state.demoData.devices) {
          if (mode === 'whitelist' && dev.status === 'unknown' && !dev.protectedReason) dev.online = false;
          if (mode === 'blacklist' && dev.status === 'unknown') dev.online = true;
        }
        state.demoData.events.unshift({
          id: String(Date.now()), timestamp: new Date().toISOString(), type: 'mode_changed',
          message: `Política cambiada en ${scopeText(scope)} (Simulador): ${mode === 'whitelist' ? 'Modo Fortaleza (Lista Blanca)' : 'Lista Negra'}.`,
        });
        recomputeDemoCounts();
        state.dashboard = state.demoData;
        renderDashboard();
        showToast(mode === 'whitelist' ? 'Modo Fortaleza activado.' : 'Lista Negra reactivada.');
        return;
      }
      const data = await api('/api/policy/mode', { method: 'POST', body: { mode, scope } });
      state.dashboard = data;
      renderDashboard();
      showToast(data.message || 'Política actualizada.');
      maybeOpenAssisted(data.syncResult);
    } catch (err) {
      showToast(err.message);
      renderDashboard();
    }
  }

  function openTrustModal(mac) {
    const dev = (state.dashboard?.devices || []).find((x) => x.mac === mac);
    if (!dev) return;
    $('trust-mac').value = dev.mac;
    $('trust-device-meta').textContent = `${dev.vendor || 'Equipo'} · ${dev.wifiSsid || dev.wifiBand || 'Wi-Fi'} · IP ${dev.ip || '—'} · MAC ${dev.mac}`;
    $('trust-name').value = dev.customName || dev.hostname || '';
    $('trust-type').value = dev.deviceType || 'phone';
    $('trust-notes').value = dev.notes || '';
    $('modal-trust').classList.remove('hidden');
    setTimeout(() => $('trust-name').focus(), 40);
  }

  async function submitTrustForm(ev) {
    ev.preventDefault();
    const mac = $('trust-mac').value;
    const customName = $('trust-name').value.trim();
    const deviceType = $('trust-type').value;
    const notes = $('trust-notes').value.trim();
    const scope = state.policyScope;
    try {
      if (state.isRemotePreview) {
        const dev = state.demoData.devices.find((x) => x.mac === mac);
        if (dev) {
          dev.status = 'trusted';
          dev.online = true;
          dev.policyScope = scope;
          dev.customName = customName;
          dev.deviceType = deviceType;
          dev.notes = notes;
          dev.routerSyncState = 'synced';
          state.demoData.events.unshift({
            id: String(Date.now()), timestamp: new Date().toISOString(), type: 'trusted',
            message: `Permiso concedido en ${scopeText(scope)} (Simulador): ${customName} (${mac})`,
          });
          recomputeDemoCounts();
          state.dashboard = state.demoData;
          renderDashboard();
        }
      } else {
        const data = await api('/api/devices/trust', {
          method: 'POST',
          body: { mac, customName, deviceType, notes, scope },
        });
        state.dashboard = data;
        renderDashboard();
      }
      $('modal-trust').classList.add('hidden');
      showToast(`"${customName}" guardado con permiso en ${scopeText(scope)}.`);
    } catch (err) {
      showToast(err.message);
    }
  }

  async function openRouterModal() {
    $('router-test-result').classList.add('hidden');
    const { s24, s5 } = getSSIDNames();
    if (state.isRemotePreview) {
      const r = state.demoData.router;
      $('router-detected-summary').textContent = `Simulador Web GitHub (${r.brand} ${r.model}). Descarga WIFI-POWER.exe para controlar ${s24} y ${s5} en tu router real.`;
      $('cfg-gateway').value = r.gatewayIp;
      $('cfg-brand').value = r.brand;
      $('cfg-username').value = 'root';
      $('cfg-password').value = '';
      $('cfg-ssid24').value = s24;
      $('cfg-ssid5').value = s5;
      $('cfg-simulator').checked = true;
      $('modal-router').classList.remove('hidden');
      return;
    }
    try {
      const info = await api('/api/router/info');
      const det = info.detected || {};
      const saved = info.saved || {};
      $('router-detected-summary').textContent = det.reachable
        ? `Detectado: ${det.brand} ${det.model} en ${det.gatewayIp}. Ruta MAC: ${det.menuSteps}`
        : `Puerta de enlace detectada: ${det.gatewayIp}. Marca sugerida: ${det.brand}.`;
      $('cfg-gateway').value = saved.gatewayIp || det.gatewayIp || '192.168.100.1';
      $('cfg-brand').value = saved.brand || det.brand || 'Huawei';
      $('cfg-username').value = saved.username || '';
      $('cfg-password').value = '';
      $('cfg-ssid24').value = saved.ssid24 || det.ssid24 || s24;
      $('cfg-ssid5').value = saved.ssid5 || det.ssid5 || s5;
      $('cfg-simulator').checked = Boolean(saved.useSimulator || state.dashboard?.simulator);
      $('modal-router').classList.remove('hidden');
    } catch (err) {
      showToast(err.message);
    }
  }

  async function submitRouterConfig(ev) {
    ev.preventDefault();
    if (state.isRemotePreview) {
      const n24 = $('cfg-ssid24').value.trim() || 'MERMA 1';
      const n5 = $('cfg-ssid5').value.trim() || 'MERMA AC';
      state.demoData.router.ssid24 = n24;
      state.demoData.router.ssid5 = n5;
      state.demoData.signals = [
        { id: '2.4GHz', ssid: n24, band: '2.4 GHz', connected: true },
        { id: '5GHz', ssid: n5, band: '5 GHz AC', connected: true },
      ];
      state.dashboard = state.demoData;
      renderDashboard();
      $('modal-router').classList.add('hidden');
      showToast(`Señales actualizadas en vista previa: ${n24} + ${n5}.`);
      return;
    }
    try {
      const data = await api('/api/router/config', {
        method: 'POST',
        body: {
          gatewayIp: $('cfg-gateway').value.trim(),
          brand: $('cfg-brand').value,
          username: $('cfg-username').value.trim(),
          password: $('cfg-password').value,
          ssid24: $('cfg-ssid24').value.trim() || 'MERMA 1',
          ssid5: $('cfg-ssid5').value.trim() || 'MERMA AC',
          useSimulator: $('cfg-simulator').checked,
        },
      });
      state.dashboard = data;
      renderDashboard();
      $('modal-router').classList.add('hidden');
      showToast(data.message || 'Configuración cifrada guardada.');
    } catch (err) {
      showToast(err.message);
    }
  }

  async function testRouterConnection() {
    const out = $('router-test-result');
    out.classList.remove('hidden');
    out.textContent = 'Probando conexión con el router…';
    if (state.isRemotePreview) {
      out.textContent = 'Simulador Web activo. Ejecuta WIFI-POWER.exe en Windows para conectar tu router Claro físico.';
      return;
    }
    try {
      const res = await api('/api/router/test', { method: 'POST' });
      out.textContent = res.message || (res.ok ? 'Conexión exitosa.' : 'Se usará escaneo LAN + asistente rápido.');
    } catch (err) {
      out.textContent = err.message;
    }
  }

  async function openQRModal() {
    $('modal-qr').classList.remove('hidden');
    const box = $('qr-container');
    if (state.isRemotePreview) {
      box.innerHTML = '<div style="padding:18px;font-size:13px;color:#475569;text-align:center;">Para vincular tu celular por Wi-Fi real con código QR único, abre <strong>WIFI-POWER.exe</strong> en tu PC Windows.</div>';
      $('qr-url-label').textContent = 'Disponible en la versión portable Windows';
      $('btn-refresh-qr').classList.add('hidden');
      return;
    }
    $('btn-refresh-qr').classList.remove('hidden');
    box.textContent = 'Generando código QR…';
    try {
      const res = await api('/api/auth/qr', { method: 'POST' });
      box.innerHTML = res.qrSvg;
      $('qr-url-label').textContent = res.pairUrl;
    } catch (err) {
      box.textContent = err.message;
    }
  }

  function maybeOpenAssisted(syncResult) {
    if (!syncResult || !syncResult.assistedAction || !syncResult.assistedAction.required) return;
    openAssistedModal(syncResult.assistedAction);
  }

  function openAssistedModal(info) {
    state.lastAssisted = info;
    $('assisted-reason').textContent = info.reason || 'Aplica esta dirección MAC en el panel de tu router Claro.';
    $('assisted-brand-name').textContent = info.brand || 'Claro';
    $('assisted-steps').textContent = info.menuSteps || 'Wi-Fi → Filtrado MAC.';
    $('assisted-mac-colon').value = info.formattedMacColon || '';
    $('assisted-mac-dash').value = info.formattedMacDash || '';
    $('assisted-open-router').href = info.routerUrl || 'http://192.168.100.1';
    $('modal-assisted').classList.remove('hidden');
  }

  function openAllBlockedAssistant() {
    const d = state.dashboard;
    if (!d) return;
    const { s24, s5 } = getSSIDNames();
    const macs = d.devices.filter((x) => x.status === 'blocked').map((x) => x.mac);
    if (macs.length === 0) return;
    openAssistedModal({
      required: true,
      reason: `Tienes ${macs.length} dirección(es) MAC quitadas para confirmar en ${s24} y ${s5}:`,
      brand: d.router?.brand || 'Claro',
      menuSteps: d.router?.menuSteps || `Inalámbrico / Wi-Fi → Filtrado MAC (${s24} y ${s5}).`,
      routerUrl: d.router?.url || `http://${d.network?.gatewayIp || '192.168.100.1'}`,
      formattedMacColon: macs.join('\n'),
      formattedMacDash: macs.map((m) => m.replace(/:/g, '-')).join('\n'),
    });
  }

  function copyText(text, okMsg) {
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => showToast(okMsg)).catch(() => fallbackCopy(text, okMsg));
    } else {
      fallbackCopy(text, okMsg);
    }
  }

  function fallbackCopy(text, okMsg) {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
    showToast(okMsg);
  }

  function showToast(msg) {
    const el = $('toast-bar');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => el.classList.add('hidden'), 4200);
  }

  // ---------- Event Binding ----------
  function bindEvents() {
    $('auth-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const pin = $('auth-pin-input').value.trim();
      const errEl = $('auth-error');
      errEl.classList.add('hidden');
      try {
        if (!state.authConfigured) {
          const confirmPin = $('auth-pin-confirm').value.trim();
          if (pin !== confirmPin) {
            errEl.textContent = 'Los PIN ingresados no coinciden.';
            errEl.classList.remove('hidden');
            return;
          }
          const res = await api('/api/auth/setup', { method: 'POST', body: { pin } });
          saveToken(res.token);
        } else {
          const res = await api('/api/auth/login', { method: 'POST', body: { pin } });
          saveToken(res.token);
        }
        await loadLiveDashboard();
        showAppShell();
      } catch (err) {
        errEl.textContent = err.message;
        errEl.classList.remove('hidden');
      }
    });

    $('btn-scan-now').addEventListener('click', handleScan);
    $('btn-open-qr').addEventListener('click', openQRModal);
    $('btn-refresh-qr').addEventListener('click', openQRModal);
    $('btn-open-router').addEventListener('click', openRouterModal);
    $('btn-callout-connect').addEventListener('click', openRouterModal);
    $('btn-test-router').addEventListener('click', testRouterConnection);
    $('btn-copy-all-blocked').addEventListener('click', openAllBlockedAssistant);
    $('btn-block-all-unknowns').addEventListener('click', handleBlockAllUnknowns);

    $('btn-view-unknowns').addEventListener('click', () => {
      switchTab('devices');
      setSignal('all');
      setFilter('unknown');
    });

    $('btn-logout').addEventListener('click', async () => {
      if (state.isRemotePreview) {
        showToast('En la vista web de GitHub no hay sesión real; usa WIFI-POWER.exe para proteger con PIN.');
        return;
      }
      try { await api('/api/auth/logout', { method: 'POST' }); } catch {}
      saveToken('');
      showAuthScreen(true, '');
    });

    // Dual-signal cards & scope selector
    document.querySelectorAll('.signal-card').forEach((btn) => {
      btn.addEventListener('click', () => setSignal(btn.dataset.signal));
    });
    $('policy-scope-select').addEventListener('change', (ev) => {
      state.policyScope = ev.target.value || 'both';
      showToast(`Acciones configuradas para: ${scopeText(state.policyScope)}.`);
    });

    // Fortress switch
    $('toggle-fortress').addEventListener('change', (ev) => {
      if (ev.target.checked) {
        ev.target.checked = false;
        $('modal-fortress').classList.remove('hidden');
      } else {
        handleSetFilterMode('blacklist');
      }
    });
    $('confirm-modal-fortress').addEventListener('click', () => {
      $('modal-fortress').classList.add('hidden');
      handleSetFilterMode('whitelist');
    });

    // Tabs
    $('tab-devices').addEventListener('click', () => switchTab('devices'));
    $('tab-history').addEventListener('click', () => switchTab('history'));

    // Filter chips
    document.querySelectorAll('.filter-chip').forEach((btn) => {
      btn.addEventListener('click', () => setFilter(btn.dataset.filter));
    });
    $('btn-empty-reset').addEventListener('click', () => {
      $('search-input').value = '';
      state.search = '';
      setSignal('all');
      setFilter('all');
    });
    $('search-input').addEventListener('input', (ev) => {
      state.search = ev.target.value;
      renderDevices();
    });

    // Delegated device actions (1-click Dar permiso / Quitar del Wi-Fi / Poner nombre)
    $('devices-list').addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-action]');
      if (!btn) return;
      const action = btn.dataset.action;
      const mac = btn.dataset.mac;
      if (action === 'quick-trust') handleQuickTrust(mac);
      else if (action === 'edit') openTrustModal(mac);
      else if (action === 'block') handleBlock(mac);
      else if (action === 'copy-mac') copyText(mac, `MAC copiada: ${mac}`);
    });

    // Forms & Modal close buttons
    $('form-trust').addEventListener('submit', submitTrustForm);
    $('form-router').addEventListener('submit', submitRouterConfig);
    $('btn-copy-colon').addEventListener('click', () => copyText($('assisted-mac-colon').value, 'MACs copiadas con dos puntos (:).'));
    $('btn-copy-dash').addEventListener('click', () => copyText($('assisted-mac-dash').value, 'MACs copiadas con guiones (-).'));

    const closeBindings = [
      ['close-modal-trust', 'modal-trust'],
      ['cancel-modal-trust', 'modal-trust'],
      ['close-modal-router', 'modal-router'],
      ['cancel-modal-router', 'modal-router'],
      ['close-modal-qr', 'modal-qr'],
      ['btn-close-qr-ok', 'modal-qr'],
      ['close-modal-assisted', 'modal-assisted'],
      ['btn-close-assisted', 'modal-assisted'],
      ['close-modal-fortress', 'modal-fortress'],
      ['cancel-modal-fortress', 'modal-fortress'],
    ];
    for (const [btnId, modalId] of closeBindings) {
      $(btnId).addEventListener('click', () => $(modalId).classList.add('hidden'));
    }

    document.querySelectorAll('.modal-backdrop').forEach((bd) => {
      bd.addEventListener('click', (ev) => {
        if (ev.target === bd) bd.classList.add('hidden');
      });
    });
  }

  function switchTab(tab) {
    state.activeTab = tab;
    const isDev = tab === 'devices';
    $('tab-devices').classList.toggle('active', isDev);
    $('tab-devices').setAttribute('aria-selected', String(isDev));
    $('tab-history').classList.toggle('active', !isDev);
    $('tab-history').setAttribute('aria-selected', String(!isDev));
    $('devices-section').classList.toggle('hidden', !isDev);
    $('device-filters').classList.toggle('hidden', !isDev);
    $('history-section').classList.toggle('hidden', isDev);
  }

  function setSignal(sig) {
    state.activeSignal = sig || 'all';
    document.querySelectorAll('.signal-card').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.signal === state.activeSignal);
    });
    renderDevices();
  }

  function setFilter(filter) {
    state.activeFilter = filter;
    document.querySelectorAll('.filter-chip').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.filter === filter);
    });
    renderDevices();
  }

  document.addEventListener('DOMContentLoaded', init);
})();
