/* PacketSense IDPS — Real-Time SOC Dashboard Controller */

(function () {
  'use strict';

  let isMonitoring = false;
  let recentEvents = [];

  document.addEventListener('DOMContentLoaded', async () => {
    const ok = await Shell.init('Overview');
    if (!ok) return;

    Charts.initTrafficChart('traffic-chart');
    Charts.initSeverityChart('severity-chart');

    wireControls();
    wireSocketEvents();

    await Promise.all([
      loadInterfaces(),
      loadStatus(),
      loadDashboard(),
      loadLanDevices(),
    ]);

    setInterval(loadStatus, 5000);
  });

  function wireControls() {
    const toggleBtn = document.getElementById('monitor-toggle-btn');
    if (toggleBtn) {
      if (!Shell.canMutate()) {
        toggleBtn.disabled = true;
        toggleBtn.title = 'Admin or analyst role required';
      }
      toggleBtn.addEventListener('click', toggleMonitoring);
    }

    const refreshBtn = document.getElementById('refresh-btn');
    if (refreshBtn) {
      refreshBtn.addEventListener('click', () => {
        loadStatus();
        loadDashboard();
      });
    }

    const dismissErr = document.getElementById('dismiss-capture-error');
    if (dismissErr) {
      dismissErr.addEventListener('click', () => {
        const banner = document.getElementById('capture-error-banner');
        if (banner) banner.hidden = true;
      });
    }

    const lanRefresh = document.getElementById('lan-refresh-btn');
    if (lanRefresh) {
      if (!Shell.canMutate()) lanRefresh.disabled = true;
      lanRefresh.addEventListener('click', refreshLanDevices);
    }

    const exportMap = [
      ['export-json-btn', '/export?format=json', 'packetsense-events.json'],
      ['export-csv-btn', '/export?format=csv', 'packetsense-events.csv'],
      ['export-md-btn', '/export?format=markdown', 'packetsense-events.md'],
    ];
    for (const [id, path, fallback] of exportMap) {
      const btn = document.getElementById(id);
      if (btn) {
        btn.addEventListener('click', async () => {
          const dd = btn.closest('details.dropdown');
          if (dd) dd.open = false;
          try {
            await api.download(path, fallback);
            Utils.showToast('Export downloaded.', 'success');
          } catch (err) {
            Utils.showToast(err.message || 'Export failed.', 'error');
          }
        });
      }
    }

    const tbody = document.getElementById('threats-tbody');
    if (tbody) {
      tbody.addEventListener('click', (ev) => {
        if (ev.target.closest('a')) return;
        const btn = ev.target.closest('[data-evidence-id]');
        const row = ev.target.closest('tr[data-event-id]');
        const eventId = (btn && btn.dataset.evidenceId) || (row && row.dataset.eventId);
        if (eventId) openEvidenceModal(eventId);
      });
    }

    const blocksTbody = document.getElementById('active-blocks-tbody');
    if (blocksTbody) {
      blocksTbody.addEventListener('click', async (ev) => {
        const btn = ev.target.closest('[data-unblock-ip]');
        if (!btn) return;
        const ip = btn.dataset.unblockIp;
        btn.disabled = true;
        try {
          await api.post('/unblock', { ip });
          Utils.showToast(`Unblocked ${ip}`, 'success');
          await loadDashboard();
        } catch (err) {
          Utils.showToast(err.message || `Failed to unblock ${ip}`, 'error');
          btn.disabled = false;
        }
      });
    }

    const modal = document.getElementById('evidence-modal');
    const closeBtn = document.getElementById('close-evidence-modal');
    if (closeBtn && modal) {
      closeBtn.addEventListener('click', () => modal.classList.remove('open'));
      modal.addEventListener('click', (ev) => {
        if (ev.target === modal) modal.classList.remove('open');
      });
      document.addEventListener('keydown', (ev) => {
        if (ev.key === 'Escape') modal.classList.remove('open');
      });
    }
  }

  function wireSocketEvents() {
    SocketManager.on('live_stats', (data) => {
      if (!data) return;
      setText('kpi-packets', Number(data.packets_processed || 0).toLocaleString());
      setText('kpi-pps', `${Number(data.packets_per_second || 0).toFixed(1)} pkt/s`);
      setText('kpi-alerts', Number(data.alerts_today || 0).toLocaleString());
      setText('kpi-blocked', Number(data.blocked_ips ?? data.active_threats ?? 0).toLocaleString());
      if (data.blocked_today !== undefined) {
        setText('kpi-blocked-today', Number(data.blocked_today).toLocaleString());
      }
      if (data.health_score !== undefined) renderHealthScore(data.health_score);
      Charts.pushTrafficPoint(data.packets_per_second || 0);
    });

    SocketManager.on('monitoring_status', (data) => {
      updateMonitorButton(Boolean(data && data.active), (data && data.interface) || '');
    });

    SocketManager.on('monitoring_error', (data) => {
      updateMonitorButton(false, '');
      showCaptureError((data && data.error) || 'Packet capture failed.');
    });

    SocketManager.on('new_threat', (ev) => {
      if (!ev) return;
      recentEvents = [ev, ...recentEvents.filter((e) => e.event_id !== ev.event_id)].slice(0, 20);
      renderThreatsTable(recentEvents);
      Utils.showToast(
        `${ev.severity}: ${ev.attack_type} from ${ev.source_ip}`,
        ev.severity === 'Critical' ? 'error' : 'warning'
      );
      loadDashboard();
    });

    SocketManager.on('ip_blocked', () => loadDashboard());
    SocketManager.on('ip_unblocked', () => loadDashboard());
  }

  async function loadInterfaces() {
    const select = document.getElementById('iface-select');
    if (!select) return;
    try {
      const res = await api.get('/interfaces');
      const list = (res.data && res.data.interfaces) || [];
      if (!list.length) {
        select.innerHTML = '<option value="">No interfaces detected</option>';
        return;
      }
      select.innerHTML = list
        .map((i) => {
          const name = typeof i === 'string' ? i : i.name;
          const up = typeof i === 'object' && i.is_up ? ' (UP)' : '';
          return `<option value="${Utils.escHtml(name)}">${Utils.escHtml(name)}${up}</option>`;
        })
        .join('');
      const preferred = list.find(
        (i) =>
          typeof i === 'object' &&
          i.is_up &&
          !i.name.toLowerCase().includes('loopback') &&
          i.name.toLowerCase() !== 'lo'
      );
      if (preferred) select.value = preferred.name;
    } catch {
      select.innerHTML = '<option value="">Unable to load interfaces</option>';
    }
  }

  async function loadStatus() {
    try {
      const res = await api.get('/status');
      const d = res.data || {};
      updateMonitorButton(Boolean(d.monitoring), d.interface || '');
      setText('sys-cpu', d.cpu_percent !== null && d.cpu_percent !== undefined ? `${d.cpu_percent}%` : '—');
      setText('sys-mem', d.memory_percent !== null && d.memory_percent !== undefined ? `${d.memory_percent}%` : '—');
      setText('sys-uptime', d.uptime || '—');
      setText('sys-engine', d.detection_engine_running ? 'Running' : 'Stopped');
      setText('sys-firewall', d.firewall_available ? 'Active' : 'Read-only (run as Admin)');

      const engDot = document.getElementById('dot-engine');
      if (engDot) engDot.className = d.detection_engine_running ? 'health-dot ok' : 'health-dot warn';
      const fwDot = document.getElementById('dot-firewall');
      if (fwDot) fwDot.className = d.firewall_available ? 'health-dot ok' : 'health-dot warn';
    } catch {
      // Ignore transient failures
    }
  }

  async function loadDashboard() {
    try {
      const res = await api.get('/dashboard');
      const d = res.data || {};

      updateMonitorButton(Boolean(d.monitoring), d.interface || '');
      setText('kpi-packets', Number(d.packets || 0).toLocaleString());
      setText('kpi-pps', `${Number(d.traffic_rate || 0).toFixed(1)} pkt/s`);
      setText('kpi-alerts', Number(d.alerts_today || 0).toLocaleString());
      setText('kpi-alerts-total', `${Number(d.alerts || 0).toLocaleString()} total · View all`);
      setText('kpi-blocked', Number(d.blocked_ips || 0).toLocaleString());
      setText('kpi-blocked-today', Number(d.blocked_today || 0).toLocaleString());
      setText('kpi-top-attack', d.top_attack ? `Top: ${d.top_attack}` : 'No alerts recorded');
      renderHealthScore(d.health_score);
      Shell.updateNavCounts(d.alerts_today, d.blocked_ips);

      Charts.updateSeverityCounts(d.severity_counts || { Low: 0, Medium: 0, High: 0, Critical: 0 });

      recentEvents = d.recent_events || [];
      renderThreatsTable(recentEvents);
      renderMitreList(d.mitre_tactic_counts || {});
      renderTopIps(d.top_source_ips || []);
      renderActiveBlocks(d.active_blocks || []);
    } catch (err) {
      Utils.showToast(err.message || 'Failed to load dashboard data.', 'error');
    }
  }

  async function toggleMonitoring() {
    const btn = document.getElementById('monitor-toggle-btn');
    const select = document.getElementById('iface-select');
    const banner = document.getElementById('capture-error-banner');
    if (banner) banner.hidden = true;

    btn.disabled = true;
    try {
      if (isMonitoring) {
        await api.post('/monitor/stop', {});
        updateMonitorButton(false, '');
        Utils.showToast('Packet capture stopped.', 'info');
      } else {
        const iface = (select && select.value) || '';
        if (!iface) {
          Utils.showToast('Select a network interface first.', 'warning');
          return;
        }
        const res = await api.post('/monitor/start', { interface: iface });
        const activeIface = (res.data && res.data.interface) || iface;
        updateMonitorButton(true, activeIface);
        Utils.showToast(`Live capture started on ${activeIface}.`, 'success');
      }
    } catch (err) {
      showCaptureError(err.message || 'Failed to change capture state.');
      Utils.showToast(err.message || 'Failed to change capture state.', 'error');
    } finally {
      btn.disabled = !Shell.canMutate();
    }
  }

  function updateMonitorButton(active, iface) {
    isMonitoring = active;
    Shell.updateMonitoringBadge(active, iface);
    const btn = document.getElementById('monitor-toggle-btn');
    const select = document.getElementById('iface-select');
    if (btn) {
      btn.textContent = active ? 'Stop Capture' : 'Start Capture';
      btn.className = active ? 'btn btn-danger' : 'btn btn-primary';
      btn.disabled = !Shell.canMutate();
    }
    if (select) {
      select.disabled = active;
      if (active && iface) select.value = iface;
    }
  }

  function showCaptureError(msg) {
    const banner = document.getElementById('capture-error-banner');
    const text = document.getElementById('capture-error-text');
    if (banner && text) {
      text.textContent = msg;
      banner.hidden = false;
    }
  }

  function renderHealthScore(score) {
    const el = document.getElementById('kpi-health');
    if (!el) return;
    if (score === null || score === undefined || score < 0) {
      el.textContent = '—';
      el.style.color = '';
      return;
    }
    el.textContent = `${score}/100`;
    if (score >= 80) el.style.color = 'var(--status-ok)';
    else if (score >= 50) el.style.color = 'var(--status-warn)';
    else el.style.color = 'var(--sev-critical)';
  }

  function renderThreatsTable(events) {
    const tbody = document.getElementById('threats-tbody');
    if (!tbody) return;
    const actionable = (events || []).filter((e) => e.severity === 'High' || e.severity === 'Critical');
    if (!actionable.length) {
      tbody.innerHTML =
        '<tr><td colspan="8" class="empty-state">All clear — no High or Critical threats detected yet.</td></tr>';
      return;
    }
    tbody.innerHTML = actionable
      .map((e) => {
        const mitre = [e.mitre_tactic, e.mitre_technique].filter(Boolean).join(' · ') || '—';
        const status = e.blocked
          ? '<span class="badge badge-critical">Blocked</span>'
          : '<span class="badge badge-muted">Monitored</span>';
        const eid = Utils.escHtml(e.event_id);
        return `
          <tr class="clickable-row" data-event-id="${eid}">
            <td class="mono">${Utils.escHtml(Utils.formatTime(e.timestamp))}</td>
            <td><strong>${Utils.escHtml(e.attack_type)}</strong></td>
            <td class="mono">${Utils.escHtml(e.source_ip)}</td>
            <td>${Utils.severityBadge(e.severity)}</td>
            <td class="mono">${Number(e.confidence || 0)}%</td>
            <td>${Utils.escHtml(mitre)}</td>
            <td>${status}</td>
            <td>
              <div class="toolbar-group" style="gap:6px;">
                <button type="button" class="btn btn-sm" data-evidence-id="${eid}">Evidence</button>
                <a class="btn btn-sm" href="/timeline.html?event_id=${encodeURIComponent(e.event_id)}">Timeline</a>
              </div>
            </td>
          </tr>
        `;
      })
      .join('');
  }

  function renderMitreList(counts) {
    const container = document.getElementById('mitre-list');
    if (!container) return;
    const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
    if (!entries.length) {
      container.innerHTML = '<p class="empty-state">No MITRE ATT&amp;CK tactics recorded yet.</p>';
      return;
    }
    const maxVal = entries[0][1] || 1;
    container.innerHTML = `<div class="metric-list">${entries
      .map(([tactic, count]) => {
        const pct = Math.round((count / maxVal) * 100);
        return `
          <div class="metric-row">
            <div class="metric-row-head">
              <span>${Utils.escHtml(tactic)}</span>
              <strong class="mono">${count}</strong>
            </div>
            <div class="metric-bar"><div class="metric-bar-fill" style="width:${pct}%"></div></div>
          </div>
        `;
      })
      .join('')}</div>`;
  }

  function renderTopIps(ips) {
    const container = document.getElementById('top-ips-list');
    if (!container) return;
    if (!ips.length) {
      container.innerHTML = '<p class="empty-state">No attacker source IPs recorded yet.</p>';
      return;
    }
    const maxVal = ips[0].count || 1;
    container.innerHTML = `<div class="metric-list">${ips
      .map((item) => {
        const pct = Math.round((item.count / maxVal) * 100);
        return `
          <div class="metric-row">
            <div class="metric-row-head">
              <span class="mono">${Utils.escHtml(item.ip)}</span>
              <strong class="mono">${item.count} alerts</strong>
            </div>
            <div class="metric-bar"><div class="metric-bar-fill" style="width:${pct}%"></div></div>
          </div>
        `;
      })
      .join('')}</div>`;
  }

  function renderActiveBlocks(blocks) {
    const tbody = document.getElementById('active-blocks-tbody');
    if (!tbody) return;
    if (!blocks.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-state">No active firewall blocks.</td></tr>';
      return;
    }
    const canEdit = Shell.canMutate();
    tbody.innerHTML = blocks
      .slice(0, 8)
      .map(
        (b) => `
        <tr>
          <td class="mono"><strong>${Utils.escHtml(b.ip_address)}</strong></td>
          <td>${Utils.escHtml(b.reason || 'Manual')}</td>
          <td class="mono">${Utils.escHtml(Utils.formatTime(b.expires_at))}</td>
          <td>
            <button type="button" class="btn btn-sm btn-danger" data-unblock-ip="${Utils.escHtml(b.ip_address)}" ${canEdit ? '' : 'disabled'}>Unblock</button>
          </td>
        </tr>
      `
      )
      .join('');
  }

  async function loadLanDevices() {
    const tbody = document.getElementById('lan-devices-tbody');
    if (!tbody) return;
    try {
      const res = await api.get('/lan-devices');
      renderLanDevices((res.data && res.data.devices) || []);
    } catch {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-state">LAN scan unavailable.</td></tr>';
    }
  }

  async function refreshLanDevices() {
    const btn = document.getElementById('lan-refresh-btn');
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Scanning...';
    }
    try {
      const res = await api.post('/lan-devices/refresh', {});
      renderLanDevices((res.data && res.data.devices) || []);
      Utils.showToast('LAN device table updated.', 'success');
    } catch (err) {
      Utils.showToast(err.message || 'LAN scan failed.', 'error');
    } finally {
      if (btn) {
        btn.disabled = !Shell.canMutate();
        btn.textContent = 'Scan LAN';
      }
    }
  }

  function renderLanDevices(devices) {
    const tbody = document.getElementById('lan-devices-tbody');
    if (!tbody) return;
    if (!devices.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-state">No unicast LAN hosts discovered in ARP table.</td></tr>';
      return;
    }
    tbody.innerHTML = devices
      .slice(0, 10)
      .map((d) => {
        const label = [d.vendor, d.hostname].filter(Boolean).join(' · ') || '—';
        return `
          <tr>
            <td class="mono">${Utils.escHtml(d.ip)}</td>
            <td class="mono">${Utils.escHtml(d.mac || '—')}</td>
            <td>${Utils.escHtml(label)}</td>
            <td><span class="badge badge-ok">${Utils.escHtml(d.status || 'up')}</span></td>
          </tr>
        `;
      })
      .join('');
  }

  async function openEvidenceModal(eventId) {
    const modal = document.getElementById('evidence-modal');
    const body = document.getElementById('evidence-modal-body');
    const title = document.getElementById('evidence-modal-title');
    if (!modal || !body) return;

    body.innerHTML = '<p class="empty-state">Loading evidence...</p>';
    modal.classList.add('open');

    try {
      const res = await api.get(`/evidence/${encodeURIComponent(eventId)}`);
      const d = res.data || {};
      if (title) title.textContent = `${d.attack_name || 'Detection'} — ${d.source_ip || ''}`;

      const mitre = [d.mitre_tactic, d.mitre_technique].filter(Boolean).join(' · ') || '—';
      body.innerHTML = `
        <div class="meta-grid">
          <div class="meta-cell">
            <div class="meta-cell-label">Severity</div>
            <div class="meta-cell-value">${Utils.severityBadge(d.severity)}</div>
          </div>
          <div class="meta-cell">
            <div class="meta-cell-label">Confidence</div>
            <div class="meta-cell-value mono">${Number(d.confidence_score || 0)}%</div>
          </div>
          <div class="meta-cell">
            <div class="meta-cell-label">Action Taken</div>
            <div class="meta-cell-value">${d.blocked ? '<span class="badge badge-critical">Blocked</span>' : '<span class="badge badge-muted">Monitored</span>'}</div>
          </div>
          <div class="meta-cell">
            <div class="meta-cell-label">Rule Triggered</div>
            <div class="meta-cell-value mono">${Utils.escHtml(d.rule_triggered || '—')}</div>
          </div>
          <div class="meta-cell">
            <div class="meta-cell-label">MITRE ATT&amp;CK</div>
            <div class="meta-cell-value">${Utils.escHtml(mitre)}</div>
          </div>
        </div>
        <div>
          <div class="kpi-label" style="margin-bottom:6px;">What Happened (Plain English)</div>
          <div class="callout-box">${Utils.escHtml(d.plain_english_text || 'No explanation available.')}</div>
        </div>
        <div>
          <div class="kpi-label" style="margin-bottom:6px;">Recommended Action</div>
          <div class="callout-box action">${Utils.escHtml(d.recommendation || 'Review source host activity.')}</div>
        </div>
        <div>
          <div class="kpi-label" style="margin-bottom:6px;">Technical Evidence</div>
          <pre class="evidence-pre">${Utils.escHtml(JSON.stringify(d.evidence || {}, null, 2))}</pre>
        </div>
        <div style="display:flex; justify-content:flex-end; gap:8px;">
          <a class="btn btn-sm btn-primary" href="/timeline.html?event_id=${encodeURIComponent(eventId)}">Open Incident Timeline</a>
        </div>
      `;
    } catch (err) {
      body.innerHTML = `<div class="alert-banner error">${Utils.escHtml(err.message || 'Failed to load evidence.')}</div>`;
    }
  }

  function setText(id, val) {
    const el = document.getElementById(id);
    if (el) el.textContent = String(val);
  }
})();
