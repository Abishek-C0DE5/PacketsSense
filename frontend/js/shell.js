/* PacketSense — Minimal Application Shell (Sidebar, Clean Topbar, Auth, Theme) */

(function (global) {
  'use strict';

  const NAV_GROUPS = [
    {
      label: 'Monitor',
      items: [
        { href: '/', label: 'Overview', match: ['/', '/index.html'], icon: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>' },
        { href: '/threats.html', label: 'Threats', badgeId: 'nav-badge-threats', match: ['/threats.html'], icon: '<path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/>' },
        { href: '/blocked.html', label: 'Blocked IPs', badgeId: 'nav-badge-blocks', match: ['/blocked.html'], icon: '<circle cx="12" cy="12" r="9"/><line x1="5.6" y1="5.6" x2="18.4" y2="18.4"/>' },
        { href: '/whitelist.html', label: 'Whitelist', match: ['/whitelist.html'], icon: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/>' },
      ],
    },
    {
      label: 'Inspect',
      items: [
        { href: '/rules.html', label: 'Rules', match: ['/rules.html'], icon: '<line x1="4" y1="7" x2="20" y2="7"/><line x1="4" y1="17" x2="20" y2="17"/><circle cx="9" cy="7" r="2.2"/><circle cx="15" cy="17" r="2.2"/>' },
        { href: '/analytics.html', label: 'Analytics', match: ['/analytics.html', '/analytics'], icon: '<line x1="18" y1="20" x2="18" y2="10"/><line x1="12" y1="20" x2="12" y2="4"/><line x1="6" y1="20" x2="6" y2="14"/>' },
        { href: '/timeline.html', label: 'Timeline', match: ['/timeline.html', '/timeline'], icon: '<circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15 14"/>' },
      ],
    },
    {
      label: 'System',
      items: [
        { href: '/logs.html', label: 'Logs', match: ['/logs.html'], icon: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/>' },
        { href: '/settings.html', label: 'Settings', match: ['/settings.html'], icon: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.85 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/>' },
      ],
    },
  ];

  let currentUser = {
    username: localStorage.getItem('ng_username') || '',
    role: localStorage.getItem('ng_role') || 'viewer',
  };

  function applyTheme(theme) {
    const t = theme === 'dark' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', t);
    localStorage.setItem('ps_theme', t);
    const btn = document.getElementById('theme-toggle-btn');
    if (btn) btn.textContent = t === 'light' ? 'Dark' : 'Light';
    window.dispatchEvent(new CustomEvent('packetsense:themechange', { detail: { theme: t } }));
  }

  function initThemeEarly() {
    const saved = localStorage.getItem('ps_theme') || 'light';
    document.documentElement.setAttribute('data-theme', saved);
  }

  function currentPath() {
    return window.location.pathname || '/';
  }

  function svgIcon(paths) {
    return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${paths}</svg>`;
  }

  function renderNavHtml() {
    const path = currentPath();
    return NAV_GROUPS.map((group) => {
      const items = group.items
        .map((item) => {
          const active = item.match.includes(path) ? ' active' : '';
          const badge = item.badgeId ? `<span id="${item.badgeId}" class="nav-badge" hidden>0</span>` : '';
          return `<a class="nav-link${active}" href="${item.href}">${svgIcon(item.icon)}<span>${item.label}</span>${badge}</a>`;
        })
        .join('');
      return `<div class="nav-section-label">${group.label}</div>${items}`;
    }).join('');
  }

  function updateNavCounts(alertsToday, activeBlocks) {
    const tEl = document.getElementById('nav-badge-threats');
    if (tEl && alertsToday !== undefined) {
      const n = Number(alertsToday) || 0;
      tEl.textContent = n > 99 ? '99+' : String(n);
      tEl.hidden = n <= 0;
      tEl.className = n > 0 ? 'nav-badge has-items' : 'nav-badge';
    }
    const bEl = document.getElementById('nav-badge-blocks');
    if (bEl && activeBlocks !== undefined) {
      const n = Number(activeBlocks) || 0;
      bEl.textContent = String(n);
      bEl.hidden = n <= 0;
      bEl.className = n > 0 ? 'nav-badge has-items' : 'nav-badge';
    }
  }

  function updateMonitoringBadge(active, iface) {
    const badge = document.getElementById('monitoring-badge');
    if (!badge) return;
    if (active) {
      badge.className = 'status-badge active';
      badge.innerHTML = `<span class="status-dot"></span><span>Live${iface ? ` · ${Utils.escHtml(iface)}` : ''}</span>`;
    } else {
      badge.className = 'status-badge';
      badge.innerHTML = '<span class="status-dot"></span><span>Capture Stopped</span>';
    }
  }

  function updateUserPill() {
    const el = document.getElementById('user-pill');
    if (!el) return;
    const uname = currentUser.username || 'user';
    const role = currentUser.role || 'viewer';
    const initial = uname.charAt(0).toUpperCase() || 'U';
    el.innerHTML = `
      <span class="user-avatar">${Utils.escHtml(initial)}</span>
      <div style="min-width:0;line-height:1.25;">
        <div class="user-name">${Utils.escHtml(uname)}</div>
        <div class="user-role">${Utils.escHtml(role)}</div>
      </div>
    `;
  }

  async function init(pageTitle) {
    initThemeEarly();

    if (!api.getToken()) {
      api.redirectToLogin();
      return false;
    }

    const savedTheme = localStorage.getItem('ps_theme') || 'light';
    const sidebar = document.getElementById('app-sidebar');
    if (sidebar) {
      sidebar.innerHTML = `
        <a href="/" class="sidebar-brand" aria-label="PacketSense Home">
          <img src="/assets/packetsense-logo.png" alt="PacketSense" class="brand-logo brand-logo-light">
          <img src="/assets/packetsense-logo-dark.png" alt="PacketSense" class="brand-logo brand-logo-dark">
        </a>
        <nav class="sidebar-nav" aria-label="Primary Navigation">
          ${renderNavHtml()}
        </nav>
        <div class="sidebar-footer">
          <div class="sidebar-user-row">
            <div id="user-pill" class="sidebar-user-info"></div>
            <span id="ws-indicator" class="ws-status" title="WebSocket status"><span class="ws-dot"></span><span>Sync</span></span>
          </div>
          <div class="sidebar-actions">
            <button type="button" class="sidebar-action-btn" id="theme-toggle-btn">${savedTheme === 'light' ? 'Dark' : 'Light'}</button>
            <button type="button" class="sidebar-action-btn" id="logout-btn">Sign Out</button>
          </div>
        </div>
      `;
    }

    const topbar = document.getElementById('app-topbar');
    if (topbar) {
      topbar.innerHTML = `
        <div class="topbar-left">
          <button type="button" class="hamburger" id="mobile-menu-btn" aria-label="Toggle navigation">
            ${svgIcon('<line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="18" x2="21" y2="18"/>')}
          </button>
          <h1 class="page-title">${Utils.escHtml(pageTitle || 'PacketSense')}</h1>
        </div>
        <div class="topbar-right">
          <div id="monitoring-badge" class="status-badge"><span class="status-dot"></span><span>Capture Stopped</span></div>
        </div>
      `;
    }

    const menuBtn = document.getElementById('mobile-menu-btn');
    const overlay = document.getElementById('sidebar-overlay');
    const toggleDrawer = (open) => {
      if (sidebar) sidebar.classList.toggle('open', open);
      if (overlay) overlay.classList.toggle('open', open);
    };
    if (menuBtn) menuBtn.addEventListener('click', () => toggleDrawer(!sidebar.classList.contains('open')));
    if (overlay) overlay.addEventListener('click', () => toggleDrawer(false));

    const themeBtn = document.getElementById('theme-toggle-btn');
    if (themeBtn) {
      themeBtn.addEventListener('click', () => {
        const cur = document.documentElement.getAttribute('data-theme') || 'dark';
        applyTheme(cur === 'light' ? 'dark' : 'light');
      });
    }
    const logoutBtn = document.getElementById('logout-btn');
    if (logoutBtn) logoutBtn.addEventListener('click', () => api.logout());

    updateUserPill();

    if (global.SocketManager) {
      SocketManager.on('_connected', () => {
        const ind = document.getElementById('ws-indicator');
        if (ind) {
          ind.className = 'ws-status live';
          ind.innerHTML = '<span class="ws-dot"></span><span>Live</span>';
        }
      });
      SocketManager.on('_disconnected', () => {
        const ind = document.getElementById('ws-indicator');
        if (ind) {
          ind.className = 'ws-status';
          ind.innerHTML = '<span class="ws-dot"></span><span>Offline</span>';
        }
      });
      SocketManager.on('monitoring_status', (data) => {
        updateMonitoringBadge(Boolean(data && data.active), (data && data.interface) || '');
      });
      SocketManager.on('live_stats', (data) => {
        if (data) updateNavCounts(data.alerts_today, data.blocked_ips ?? data.active_threats);
      });
      SocketManager.on('monitoring_error', (data) => {
        updateMonitoringBadge(false, '');
        if (data && data.error) Utils.showToast(data.error, 'error', 6000);
      });
      SocketManager.connect();
    }

    try {
      const [meRes, statusRes, liveRes] = await Promise.all([
        api.get('/auth/me').catch(() => null),
        api.get('/status').catch(() => null),
        api.get('/dashboard/live').catch(() => null),
      ]);
      if (meRes && meRes.data) {
        currentUser = { username: meRes.data.username, role: meRes.data.role };
        localStorage.setItem('ng_username', currentUser.username);
        localStorage.setItem('ng_role', currentUser.role);
        updateUserPill();
      }
      if (statusRes && statusRes.data) {
        updateMonitoringBadge(Boolean(statusRes.data.monitoring), statusRes.data.interface || '');
      }
      if (liveRes && liveRes.data) {
        updateNavCounts(liveRes.data.alerts_today, liveRes.data.blocked_ips ?? liveRes.data.active_threats);
      }
    } catch {
      // Non-fatal
    }

    return true;
  }

  function canMutate() {
    return currentUser.role === 'admin' || currentUser.role === 'analyst';
  }

  function isAdmin() {
    return currentUser.role === 'admin';
  }

  function getUser() {
    return { ...currentUser };
  }

  global.Shell = {
    init,
    applyTheme,
    updateMonitoringBadge,
    updateNavCounts,
    canMutate,
    isAdmin,
    getUser,
  };
})(window);
