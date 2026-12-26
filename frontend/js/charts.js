/* PacketSense IDPS — Chart.js Components for Dashboard */

(function (global) {
  'use strict';

  const MAX_POINTS = 60;
  let trafficChart = null;
  let severityChart = null;

  function themeColors() {
    const cs = getComputedStyle(document.documentElement);
    return {
      text: cs.getPropertyValue('--text-secondary').trim() || '#9ca3af',
      grid: cs.getPropertyValue('--border-subtle').trim() || '#1f2937',
      accent: cs.getPropertyValue('--accent').trim() || '#3b82f6',
      accentFill: cs.getPropertyValue('--accent-soft').trim() || 'rgba(59,130,246,0.14)',
      low: cs.getPropertyValue('--sev-low').trim() || '#3b82f6',
      medium: cs.getPropertyValue('--sev-medium').trim() || '#eab308',
      high: cs.getPropertyValue('--sev-high').trim() || '#f97316',
      critical: cs.getPropertyValue('--sev-critical').trim() || '#ef4444',
    };
  }

  function initTrafficChart(canvasId) {
    const ctx = document.getElementById(canvasId);
    if (!ctx || typeof Chart === 'undefined') return null;
    if (trafficChart) trafficChart.destroy();

    const c = themeColors();
    trafficChart = new Chart(ctx, {
      type: 'line',
      data: {
        labels: [],
        datasets: [
          {
            label: 'Packets / sec',
            data: [],
            borderColor: c.accent,
            backgroundColor: c.accentFill,
            borderWidth: 2,
            fill: true,
            tension: 0.25,
            pointRadius: 0,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        animation: false,
        plugins: {
          legend: { display: false },
        },
        scales: {
          x: {
            ticks: { color: c.text, maxTicksLimit: 8, font: { size: 11 } },
            grid: { color: c.grid },
          },
          y: {
            beginAtZero: true,
            ticks: { color: c.text, font: { size: 11 } },
            grid: { color: c.grid },
          },
        },
      },
    });
    return trafficChart;
  }

  function pushTrafficPoint(pps, label) {
    if (!trafficChart) return;
    const lbl = label || new Date().toLocaleTimeString([], { hour12: false });
    trafficChart.data.labels.push(lbl);
    trafficChart.data.datasets[0].data.push(Number(pps) || 0);
    if (trafficChart.data.labels.length > MAX_POINTS) {
      trafficChart.data.labels.shift();
      trafficChart.data.datasets[0].data.shift();
    }
    trafficChart.update('none');
  }

  function initSeverityChart(canvasId) {
    const ctx = document.getElementById(canvasId);
    if (!ctx || typeof Chart === 'undefined') return null;
    if (severityChart) severityChart.destroy();

    const c = themeColors();
    severityChart = new Chart(ctx, {
      type: 'doughnut',
      data: {
        labels: ['Low', 'Medium', 'High', 'Critical'],
        datasets: [
          {
            data: [0, 0, 0, 0],
            backgroundColor: [c.low, c.medium, c.high, c.critical],
            borderWidth: 0,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '66%',
        plugins: {
          legend: {
            position: 'bottom',
            labels: { color: c.text, boxWidth: 12, padding: 14, font: { size: 12 } },
          },
        },
      },
    });
    return severityChart;
  }

  function updateSeverityCounts(counts) {
    if (!severityChart || !counts) return;
    severityChart.data.datasets[0].data = [
      Number(counts.Low || 0),
      Number(counts.Medium || 0),
      Number(counts.High || 0),
      Number(counts.Critical || 0),
    ];
    severityChart.update('none');
  }

  function refreshTheme() {
    const c = themeColors();
    if (trafficChart) {
      trafficChart.data.datasets[0].borderColor = c.accent;
      trafficChart.data.datasets[0].backgroundColor = c.accentFill;
      trafficChart.options.scales.x.ticks.color = c.text;
      trafficChart.options.scales.x.grid.color = c.grid;
      trafficChart.options.scales.y.ticks.color = c.text;
      trafficChart.options.scales.y.grid.color = c.grid;
      trafficChart.update('none');
    }
    if (severityChart) {
      severityChart.data.datasets[0].backgroundColor = [c.low, c.medium, c.high, c.critical];
      severityChart.options.plugins.legend.labels.color = c.text;
      severityChart.update('none');
    }
  }

  window.addEventListener('packetsense:themechange', refreshTheme);

  global.Charts = {
    initTrafficChart,
    pushTrafficPoint,
    initSeverityChart,
    updateSeverityCounts,
  };
})(window);
