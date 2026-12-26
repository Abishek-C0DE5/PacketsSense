/* PacketSense IDPS — System Logs Page Controller */

(function () {
  'use strict';

  const LIMIT = 50;
  let offset = 0;
  let total = 0;

  document.addEventListener('DOMContentLoaded', async () => {
    const ok = await Shell.init('System Logs');
    if (!ok) return;

    const resetAndLoad = () => {
      offset = 0;
      loadLogs();
    };

    document.getElementById('log-level').addEventListener('change', resetAndLoad);
    document.getElementById('log-module').addEventListener('input', Utils.debounce(resetAndLoad, 300));
    document.getElementById('log-date').addEventListener('change', resetAndLoad);
    document.getElementById('log-refresh-btn').addEventListener('click', loadLogs);

    document.getElementById('log-clear-btn').addEventListener('click', () => {
      document.getElementById('log-level').value = '';
      document.getElementById('log-module').value = '';
      document.getElementById('log-date').value = '';
      resetAndLoad();
    });

    document.getElementById('logs-prev-btn').addEventListener('click', () => {
      offset = Math.max(0, offset - LIMIT);
      loadLogs();
    });

    document.getElementById('logs-next-btn').addEventListener('click', () => {
      if (offset + LIMIT < total) {
        offset += LIMIT;
        loadLogs();
      }
    });

    await loadLogs();
  });

  async function loadLogs() {
    const tbody = document.getElementById('logs-tbody');
    const params = new URLSearchParams({ limit: String(LIMIT), offset: String(offset) });
    const level = document.getElementById('log-level').value;
    const mod = (document.getElementById('log-module').value || '').trim();
    const date = document.getElementById('log-date').value;

    if (level) params.set('severity', level);
    if (mod) params.set('module', mod);
    if (date) params.set('date', date);

    try {
      const res = await api.get(`/logs?${params.toString()}`);
      const d = res.data || {};
      const logs = d.logs || [];
      total = Number(d.total || 0);

      document.getElementById('logs-total').textContent = `${total.toLocaleString()} entr${total === 1 ? 'y' : 'ies'}`;
      const page = Math.floor(offset / LIMIT) + 1;
      const pages = Math.max(1, Math.ceil(total / LIMIT));
      document.getElementById('logs-page-info').textContent = `Page ${page} of ${pages}`;
      document.getElementById('logs-prev-btn').disabled = offset <= 0;
      document.getElementById('logs-next-btn').disabled = offset + LIMIT >= total;

      if (!logs.length) {
        tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No logs match the current filters.</td></tr>';
        return;
      }

      tbody.innerHTML = logs
        .map((l) => `
          <tr>
            <td class="mono" style="white-space:nowrap;">${Utils.escHtml(Utils.formatDateTime(l.timestamp))}</td>
            <td>${Utils.levelBadge(l.level)}</td>
            <td class="mono">${Utils.escHtml(l.module || '—')}</td>
            <td class="mono">${Utils.escHtml(l.event || '—')}</td>
            <td>${Utils.escHtml(l.message || '')}</td>
          </tr>
        `)
        .join('');
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="5" class="empty-state">${Utils.escHtml(err.message || 'Failed to load logs.')}</td></tr>`;
    }
  }
})();
