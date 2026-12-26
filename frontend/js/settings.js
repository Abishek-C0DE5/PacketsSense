/* PacketSense IDPS — Settings Page Controller */

(function () {
  'use strict';

  const RULE_LABELS = [
    ['syn_flood', 'SYN Flood'],
    ['port_scan', 'Port Scan'],
    ['sql_injection', 'SQL Injection'],
    ['brute_force', 'Brute Force'],
    ['arp_spoof', 'ARP Spoofing'],
    ['icmp_flood', 'ICMP Flood'],
    ['slow_http', 'Slow HTTP'],
    ['dns_tunnel', 'DNS Tunneling'],
  ];

  const INT_FIELDS = [
    ['s-block-duration', 'block_duration', 1, 3600],
    ['s-refresh', 'dashboard_refresh_interval', 1, 60],
    ['s-syn-threshold', 'syn_flood_threshold', 1, null],
    ['s-syn-window', 'syn_flood_window', 1, 60],
    ['s-scan-threshold', 'port_scan_threshold', 1, null],
    ['s-scan-window', 'port_scan_window', 1, 60],
    ['s-bf-threshold', 'brute_force_threshold', 1, null],
    ['s-bf-window', 'brute_force_window', 1, 300],
    ['s-icmp-threshold', 'icmp_flood_threshold', 1, null],
    ['s-icmp-window', 'icmp_flood_window', 1, 60],
    ['s-slow-threshold', 'slow_http_threshold', 1, null],
    ['s-slow-window', 'slow_http_window', 1, 60],
    ['s-dns-window', 'dns_tunnel_window', 5, 300],
    ['s-dns-label', 'dns_tunnel_label_max_len', 10, 253],
    ['s-dns-txt', 'dns_tunnel_txt_rate_threshold', 1, 1000],
  ];

  document.addEventListener('DOMContentLoaded', async () => {
    const ok = await Shell.init('Settings');
    if (!ok) return;

    if (!Shell.canMutate()) {
      document.getElementById('save-settings-btn').disabled = true;
    }
    if (!Shell.isAdmin()) {
      document.getElementById('backup-download-btn').disabled = true;
      document.getElementById('reset-data-btn').disabled = true;
    }

    document.getElementById('settings-form').addEventListener('submit', handleSave);
    document.getElementById('backup-download-btn').addEventListener('click', handleBackup);
    document.getElementById('reset-data-btn').addEventListener('click', handleReset);

    await loadSettings();
  });

  async function loadSettings() {
    try {
      const res = await api.get('/settings');
      const d = res.data || {};

      document.getElementById('s-interface').value = d.network_interface || '';
      for (const [id, key] of INT_FIELDS) {
        const el = document.getElementById(id);
        if (el && d[key] !== undefined && d[key] !== null) el.value = d[key];
      }
      const entEl = document.getElementById('s-dns-entropy');
      if (entEl) entEl.value = d.dns_tunnel_entropy_threshold ?? 3.5;

      const enabledMap = d.rules_enabled || {};
      const canEdit = Shell.canMutate();
      document.getElementById('rules-toggles-grid').innerHTML = RULE_LABELS.map(([key, label]) => `
        <div style="display:flex; align-items:center; justify-content:space-between; padding:10px 12px; border:1px solid var(--border-subtle); border-radius:var(--radius-md); background:var(--bg-elevated);">
          <span style="font-weight:500;">${Utils.escHtml(label)}</span>
          <label class="switch">
            <input type="checkbox" data-rule-toggle="${key}" ${enabledMap[key] !== false ? 'checked' : ''} ${canEdit ? '' : 'disabled'}>
            <span class="switch-slider"></span>
          </label>
        </div>
      `).join('');
    } catch (err) {
      Utils.showToast(err.message || 'Failed to load settings.', 'error');
    }
  }

  async function handleSave(ev) {
    ev.preventDefault();
    const payload = {
      network_interface: (document.getElementById('s-interface').value || '').trim(),
      rules_enabled: {},
    };

    for (const [id, key, minVal, maxVal] of INT_FIELDS) {
      const raw = document.getElementById(id).value;
      const num = parseInt(raw, 10);
      if (!Number.isInteger(num) || num < minVal || (maxVal !== null && num > maxVal)) {
        Utils.showToast(`Invalid value for ${key} (expected ${minVal}${maxVal !== null ? '–' + maxVal : '+'}).`, 'warning');
        document.getElementById(id).focus();
        return;
      }
      payload[key] = num;
    }

    const entropy = parseFloat(document.getElementById('s-dns-entropy').value);
    if (Number.isNaN(entropy) || entropy < 1.0 || entropy > 8.0) {
      Utils.showToast('DNS Entropy Threshold must be between 1.0 and 8.0.', 'warning');
      return;
    }
    payload.dns_tunnel_entropy_threshold = entropy;

    document.querySelectorAll('[data-rule-toggle]').forEach((input) => {
      payload.rules_enabled[input.dataset.ruleToggle] = input.checked;
    });

    const btn = document.getElementById('save-settings-btn');
    btn.disabled = true;
    btn.textContent = 'Saving...';
    try {
      await api.put('/settings', payload);
      Utils.showToast('Settings saved and applied live.', 'success');
    } catch (err) {
      Utils.showToast(err.message || 'Failed to save settings.', 'error');
    } finally {
      btn.disabled = !Shell.canMutate();
      btn.textContent = 'Save Settings';
    }
  }

  async function handleBackup() {
    try {
      await api.download('/settings/backup', 'packetsense-backup.zip');
      Utils.showToast('Backup archive downloaded.', 'success');
    } catch (err) {
      Utils.showToast(err.message || 'Backup failed.', 'error');
    }
  }

  async function handleReset() {
    if (!window.confirm('Remove all active firewall blocks and delete all stored detection events?')) {
      return;
    }
    const btn = document.getElementById('reset-data-btn');
    btn.disabled = true;
    try {
      const res = await api.post('/reset-data', {});
      Utils.showToast(res.message || 'Stored events and blocks cleared.', 'success');
    } catch (err) {
      Utils.showToast(err.message || 'Reset failed.', 'error');
    } finally {
      btn.disabled = !Shell.isAdmin();
    }
  }
})();
