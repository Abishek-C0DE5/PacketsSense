/* PacketSense IDPS — Threats Page Controller */

(function () {
  'use strict';

  const LIMIT = 25;
  let offset = 0;
  let total = 0;
  let expandedId = null;
  let currentEvents = [];

  document.addEventListener('DOMContentLoaded', async () => {
    const ok = await Shell.init('Threats');
    if (!ok) return;

    wireControls();
    SocketManager.on('new_threat', () => loadThreats());
    await loadThreats();
  });

  function buildQueryParams(includePaging) {
    const params = new URLSearchParams();
    const search = (document.getElementById('filter-search').value || '').trim();
    const severity = document.getElementById('filter-severity').value;
    const attack = document.getElementById('filter-attack').value;
    const date = document.getElementById('filter-date').value;

    if (search) params.set('search', search);
    if (severity && severity !== 'ACTIONABLE') params.set('severity', severity);
    if (attack) params.set('attack_type', attack);
    if (date) params.set('date', date);
    if (includePaging) {
      params.set('limit', String(LIMIT));
      params.set('offset', String(offset));
    }
    return params;
  }

  function wireControls() {
    const reloadFromStart = () => {
      offset = 0;
      loadThreats();
    };

    document.getElementById('filter-search').addEventListener('input', Utils.debounce(reloadFromStart, 250));
    document.getElementById('filter-severity').addEventListener('change', reloadFromStart);
    document.getElementById('filter-attack').addEventListener('change', reloadFromStart);
    document.getElementById('filter-date').addEventListener('change', reloadFromStart);

    document.getElementById('clear-filters-btn').addEventListener('click', () => {
      document.getElementById('filter-search').value = '';
      document.getElementById('filter-severity').value = 'ACTIONABLE';
      document.getElementById('filter-attack').value = '';
      document.getElementById('filter-date').value = '';
      reloadFromStart();
    });

    document.getElementById('prev-btn').addEventListener('click', () => {
      offset = Math.max(0, offset - LIMIT);
      loadThreats();
    });

    document.getElementById('next-btn').addEventListener('click', () => {
      if (offset + LIMIT < total) {
        offset += LIMIT;
        loadThreats();
      }
    });

    document.getElementById('export-csv-btn').addEventListener('click', () => exportFiltered('csv'));
    document.getElementById('export-json-btn').addEventListener('click', () => exportFiltered('json'));

    const clearThreatsBtn = document.getElementById('clear-threats-btn');
    if (clearThreatsBtn) {
      if (!Shell.isAdmin()) clearThreatsBtn.hidden = true;
      clearThreatsBtn.addEventListener('click', async () => {
        if (!window.confirm('Clear all stored threats and start fresh?')) return;
        clearThreatsBtn.disabled = true;
        try {
          await api.post('/reset-data', {});
          expandedId = null;
          offset = 0;
          Utils.showToast('All threats cleared — fresh start ready.', 'success');
          await loadThreats();
          Shell.updateNavCounts(0, 0);
        } catch (err) {
          Utils.showToast(err.message || 'Failed to clear threats.', 'error');
        } finally {
          clearThreatsBtn.disabled = false;
        }
      });
    }

    document.getElementById('threats-tbody').addEventListener('click', async (ev) => {
      const toggleBtn = ev.target.closest('[data-toggle-id]');
      if (toggleBtn) {
        const id = toggleBtn.dataset.toggleId;
        expandedId = expandedId === id ? null : id;
        renderTable();
        return;
      }

      const blockBtn = ev.target.closest('[data-block-ip]');
      if (blockBtn) {
        const ip = blockBtn.dataset.blockIp;
        const reason = blockBtn.dataset.blockReason || 'Manual';
        blockBtn.disabled = true;
        try {
          await api.post('/block', { ip, reason, duration: 120 });
          Utils.showToast(`Blocked ${ip} for 120s.`, 'success');
          await loadThreats();
        } catch (err) {
          Utils.showToast(err.message || `Failed to block ${ip}.`, 'error');
          blockBtn.disabled = false;
        }
      }
    });
  }

  async function exportFiltered(fmt) {
    const params = buildQueryParams(false);
    params.set('format', fmt);
    try {
      await api.download(`/export?${params.toString()}`, `packetsense-threats.${fmt}`);
      Utils.showToast('Export downloaded.', 'success');
    } catch (err) {
      Utils.showToast(err.message || 'Export failed.', 'error');
    }
  }

  async function loadThreats() {
    const tbody = document.getElementById('threats-tbody');
    try {
      const res = await api.get(`/detections?${buildQueryParams(true).toString()}`);
      const d = res.data || {};
      const severity = document.getElementById('filter-severity').value;
      const rawEvents = d.events || [];
      if (severity === 'ACTIONABLE') {
        currentEvents = rawEvents.filter((e) => e.severity === 'High' || e.severity === 'Critical');
        total = currentEvents.length;
      } else {
        currentEvents = rawEvents;
        total = Number(d.total || 0);
      }

      document.getElementById('threats-summary').textContent = `${total.toLocaleString()} event(s)`;
      const pageNum = Math.floor(offset / LIMIT) + 1;
      const totalPages = Math.max(1, Math.ceil(total / LIMIT));
      document.getElementById('page-info').textContent = `Page ${pageNum} of ${totalPages}`;
      document.getElementById('prev-btn').disabled = offset <= 0;
      document.getElementById('next-btn').disabled = offset + LIMIT >= total;

      renderTable();
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="8" class="empty-state">${Utils.escHtml(err.message || 'Failed to load detections.')}</td></tr>`;
    }
  }

  function renderTable() {
    const tbody = document.getElementById('threats-tbody');
    if (!currentEvents.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-state">No detection events match the current filters.</td></tr>';
      return;
    }
    const canEdit = Shell.canMutate();
    const rows = [];

    for (const e of currentEvents) {
      const isExpanded = expandedId === e.event_id;
      const mitre = [e.mitre_tactic, e.mitre_technique].filter(Boolean).join(' · ') || '—';
      const status = e.blocked
        ? '<span class="badge badge-critical">Blocked</span>'
        : '<span class="badge badge-muted">Monitored</span>';
      const eid = Utils.escHtml(e.event_id);

      rows.push(`
        <tr>
          <td class="mono">${Utils.escHtml(Utils.formatDateTime(e.timestamp))}</td>
          <td><strong>${Utils.escHtml(e.attack_type)}</strong></td>
          <td class="mono">${Utils.escHtml(e.source_ip)}</td>
          <td>${Utils.severityBadge(e.severity)}</td>
          <td class="mono">${Number(e.confidence || 0)}%</td>
          <td>${Utils.escHtml(mitre)}</td>
          <td>${status}</td>
          <td>
            <div class="toolbar-group" style="gap:6px;">
              <button type="button" class="btn btn-sm" data-toggle-id="${eid}">${isExpanded ? 'Hide' : 'Details'}</button>
              <a class="btn btn-sm" href="/timeline.html?event_id=${encodeURIComponent(e.event_id)}">Timeline</a>
              ${!e.blocked && canEdit ? `<button type="button" class="btn btn-sm btn-danger" data-block-ip="${Utils.escHtml(e.source_ip)}" data-block-reason="${Utils.escHtml(e.attack_type)}">Block</button>` : ''}
            </div>
          </td>
        </tr>
      `);

      if (isExpanded) {
        rows.push(`
          <tr>
            <td colspan="8" style="background: var(--bg-elevated); padding: 16px 18px;">
              <div style="display:flex; flex-direction:column; gap:10px;">
                <div><strong>Rule:</strong> <span class="mono">${Utils.escHtml(e.rule_name)}</span> &nbsp;|&nbsp; <strong>Protocol:</strong> <span class="mono">${Utils.escHtml(e.protocol || '—')}</span> &nbsp;|&nbsp; <strong>Destination:</strong> <span class="mono">${Utils.escHtml(e.destination_ip || '—')}${e.destination_port ? ':' + e.destination_port : ''}</span></div>
                <div><strong>Explanation:</strong> ${Utils.escHtml(e.explanation || '—')}</div>
                <div><strong>Recommendation:</strong> ${Utils.escHtml(e.recommendation || '—')}</div>
                <pre class="evidence-pre">${Utils.escHtml(JSON.stringify(e.evidence || {}, null, 2))}</pre>
              </div>
            </td>
          </tr>
        `);
      }
    }

    tbody.innerHTML = rows.join('');
  }
})();
