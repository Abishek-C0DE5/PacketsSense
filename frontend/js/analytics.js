/* PacketSense IDPS — Analytics Page Controller (Real Aggregations Only) */

(function () {
  'use strict';

  let currentPeriod = 'daily';
  let volumeChart = null;
  let attackChart = null;
  let severityChart = null;
  let lastData = null;

  const PERIOD_LABELS = {
    hourly: 'Hourly event counts (last 24 hours)',
    daily: 'Daily event counts (last 7 days)',
    weekly: 'Weekly event counts (last 4 weeks)',
  };

  document.addEventListener('DOMContentLoaded', async () => {
    const ok = await Shell.init('Analytics');
    if (!ok) return;

    document.querySelectorAll('[data-period]').forEach((btn) => {
      btn.addEventListener('click', () => {
        currentPeriod = btn.dataset.period;
        document.querySelectorAll('[data-period]').forEach((b) => {
          b.className = b.dataset.period === currentPeriod ? 'btn btn-sm btn-primary' : 'btn btn-sm';
        });
        loadAnalytics();
      });
    });

    document.getElementById('refresh-analytics-btn').addEventListener('click', loadAnalytics);
    window.addEventListener('packetsense:themechange', () => {
      if (lastData) renderCharts(lastData);
    });
    SocketManager.on('new_threat', () => loadAnalytics());

    await loadAnalytics();
  });

  function colors() {
    const cs = getComputedStyle(document.documentElement);
    return {
      text: cs.getPropertyValue('--text-secondary').trim() || '#9ca3af',
      grid: cs.getPropertyValue('--border-subtle').trim() || '#1f2937',
      accent: cs.getPropertyValue('--accent').trim() || '#3b82f6',
      low: cs.getPropertyValue('--sev-low').trim() || '#3b82f6',
      medium: cs.getPropertyValue('--sev-medium').trim() || '#eab308',
      high: cs.getPropertyValue('--sev-high').trim() || '#f97316',
      critical: cs.getPropertyValue('--sev-critical').trim() || '#ef4444',
    };
  }

  async function loadAnalytics() {
    try {
      const res = await api.get(`/analytics?period=${encodeURIComponent(currentPeriod)}`);
      const d = res.data || {};
      lastData = d;

      document.getElementById('an-period-label').textContent = PERIOD_LABELS[currentPeriod] || '';
      document.getElementById('an-total').textContent = Number(d.total_events || 0).toLocaleString();
      document.getElementById('an-blocked').textContent = Number(d.blocked_count || 0).toLocaleString();
      document.getElementById('an-detected').textContent = Number(d.detected_count || 0).toLocaleString();

      renderCharts(d);
      renderTables(d);
    } catch (err) {
      Utils.showToast(err.message || 'Failed to load analytics.', 'error');
    }
  }

  function renderCharts(d) {
    if (typeof Chart === 'undefined') return;
    const c = colors();
    const buckets = d.buckets || [];

    // 1. Volume over time
    if (volumeChart) volumeChart.destroy();
    volumeChart = new Chart(document.getElementById('volume-chart'), {
      type: 'bar',
      data: {
        labels: buckets.map((b) => b.bucket),
        datasets: [
          {
            label: 'Detections',
            data: buckets.map((b) => b.count),
            backgroundColor: c.accent,
            borderRadius: 4,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: c.text, maxRotation: 45, font: { size: 11 } }, grid: { color: c.grid } },
          y: { beginAtZero: true, ticks: { precision: 0, color: c.text }, grid: { color: c.grid } },
        },
      },
    });

    // 2. Attack type breakdown aggregated across buckets
    const attackTotals = {};
    for (const b of buckets) {
      for (const [atk, cnt] of Object.entries(b.breakdown || {})) {
        attackTotals[atk] = (attackTotals[atk] || 0) + cnt;
      }
    }
    const atkEntries = Object.entries(attackTotals).sort((a, b) => b[1] - a[1]);

    if (attackChart) attackChart.destroy();
    attackChart = new Chart(document.getElementById('attack-type-chart'), {
      type: 'bar',
      data: {
        labels: atkEntries.length ? atkEntries.map((x) => x[0]) : ['No events'],
        datasets: [
          {
            label: 'Events',
            data: atkEntries.length ? atkEntries.map((x) => x[1]) : [0],
            backgroundColor: c.accent,
            borderRadius: 4,
          },
        ],
      },
      options: {
        indexAxis: 'y',
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { beginAtZero: true, ticks: { precision: 0, color: c.text }, grid: { color: c.grid } },
          y: { ticks: { color: c.text }, grid: { color: c.grid } },
        },
      },
    });

    // 3. Severity distribution
    const sev = d.severity_counts || {};
    if (severityChart) severityChart.destroy();
    severityChart = new Chart(document.getElementById('severity-bar-chart'), {
      type: 'doughnut',
      data: {
        labels: ['Low', 'Medium', 'High', 'Critical'],
        datasets: [
          {
            data: [sev.Low || 0, sev.Medium || 0, sev.High || 0, sev.Critical || 0],
            backgroundColor: [c.low, c.medium, c.high, c.critical],
            borderWidth: 0,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '64%',
        plugins: {
          legend: { position: 'bottom', labels: { color: c.text, boxWidth: 12 } },
        },
      },
    });
  }

  function renderTables(d) {
    const ipBody = document.getElementById('top-ips-tbody');
    const ips = d.top_ips || [];
    ipBody.innerHTML = ips.length
      ? ips
          .map(
            (r) => `
          <tr>
            <td class="mono">${Utils.escHtml(r.source_ip)}</td>
            <td class="mono"><strong>${Number(r.count || 0)}</strong></td>
          </tr>
        `
          )
          .join('')
      : '<tr><td colspan="2" class="empty-state">No source IPs in selected period.</td></tr>';

    const protoBody = document.getElementById('protocol-tbody');
    const protos = Object.entries(d.protocol_counts || {}).sort((a, b) => b[1] - a[1]);
    protoBody.innerHTML = protos.length
      ? protos
          .map(
            ([p, cnt]) => `
          <tr>
            <td class="mono">${Utils.escHtml(p)}</td>
            <td class="mono"><strong>${cnt}</strong></td>
          </tr>
        `
          )
          .join('')
      : '<tr><td colspan="2" class="empty-state">No protocol data in selected period.</td></tr>';
  }
})();
