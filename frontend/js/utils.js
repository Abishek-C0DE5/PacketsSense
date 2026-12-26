/* PacketSense IDPS — Shared UI Utilities */

(function (global) {
  'use strict';

  function escHtml(val) {
    if (val === null || val === undefined) return '';
    return String(val)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatTime(iso) {
    if (!iso) return '—';
    try {
      const d = new Date(iso);
      if (isNaN(d.getTime())) return String(iso);
      return d.toLocaleTimeString([], { hour12: false });
    } catch {
      return String(iso);
    }
  }

  function formatDateTime(iso) {
    if (!iso) return '—';
    try {
      const d = new Date(iso);
      if (isNaN(d.getTime())) return String(iso);
      return d.toLocaleString([], {
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false,
      });
    } catch {
      return String(iso);
    }
  }

  function formatCountdown(seconds) {
    const s = Math.max(0, Math.floor(Number(seconds) || 0));
    if (s <= 0) return 'Expired';
    const hrs = Math.floor(s / 3600);
    const mins = Math.floor((s % 3600) / 60);
    const rem = s % 60;
    if (hrs > 0) return `${hrs}h ${mins}m ${rem}s`;
    if (mins > 0) return `${mins}m ${rem}s`;
    return `${rem}s`;
  }

  function severityBadge(severity) {
    const s = String(severity || 'Low');
    const cls = {
      Critical: 'badge-critical',
      High: 'badge-high',
      Medium: 'badge-medium',
      Low: 'badge-low',
    }[s] || 'badge-muted';
    return `<span class="badge ${cls}">${escHtml(s)}</span>`;
  }

  function levelBadge(level) {
    const l = String(level || 'INFO').toUpperCase();
    const cls = {
      CRITICAL: 'badge-critical',
      ERROR: 'badge-high',
      WARNING: 'badge-medium',
      INFO: 'badge-low',
      DEBUG: 'badge-muted',
    }[l] || 'badge-muted';
    return `<span class="badge ${cls}">${escHtml(l)}</span>`;
  }

  function showToast(message, type = 'info', durationMs = 4000) {
    let container = document.getElementById('toast-container');
    if (!container) {
      container = document.createElement('div');
      container.id = 'toast-container';
      container.className = 'toast-container';
      container.setAttribute('aria-live', 'polite');
      document.body.appendChild(container);
    }
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = String(message);
    container.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, durationMs);
  }

  function debounce(fn, delayMs = 250) {
    let timer = null;
    return function (...args) {
      clearTimeout(timer);
      timer = setTimeout(() => fn.apply(this, args), delayMs);
    };
  }

  global.Utils = {
    escHtml,
    formatTime,
    formatDateTime,
    formatCountdown,
    severityBadge,
    levelBadge,
    showToast,
    debounce,
  };
  global.escHtml = escHtml;
  global.showToast = showToast;
})(window);
