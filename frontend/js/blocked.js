/* PacketSense IDPS — Blocked IPs Page Controller */

(function () {
  'use strict';

  let activeBlocks = [];
  let countdownTimer = null;

  document.addEventListener('DOMContentLoaded', async () => {
    const ok = await Shell.init('Blocked IPs');
    if (!ok) return;

    const form = document.getElementById('block-form');
    const submitBtn = document.getElementById('block-submit-btn');
    if (!Shell.canMutate()) {
      submitBtn.disabled = true;
      submitBtn.title = 'Admin or analyst role required';
    }

    form.addEventListener('submit', handleManualBlock);
    document.getElementById('blocked-tbody').addEventListener('click', handleTableClick);

    SocketManager.on('ip_blocked', () => loadBlocked());
    SocketManager.on('ip_unblocked', () => loadBlocked());

    await loadBlocked();
    countdownTimer = setInterval(tickCountdowns, 1000);
  });

  async function handleManualBlock(ev) {
    ev.preventDefault();
    const ip = (document.getElementById('block-ip').value || '').trim();
    const reason = (document.getElementById('block-reason').value || 'Manual').trim();
    const duration = parseInt(document.getElementById('block-duration').value, 10);

    if (!ip) {
      Utils.showToast('Enter an IP address to block.', 'warning');
      return;
    }
    if (!Number.isInteger(duration) || duration < 1 || duration > 3600) {
      Utils.showToast('Duration must be between 1 and 3600 seconds.', 'warning');
      return;
    }

    const btn = document.getElementById('block-submit-btn');
    btn.disabled = true;
    try {
      await api.post('/block', { ip, reason, duration });
      Utils.showToast(`Blocked ${ip} for ${duration}s.`, 'success');
      document.getElementById('block-ip').value = '';
      await loadBlocked();
    } catch (err) {
      Utils.showToast(err.message || `Failed to block ${ip}.`, 'error');
    } finally {
      btn.disabled = !Shell.canMutate();
    }
  }

  async function handleTableClick(ev) {
    const btn = ev.target.closest('[data-unblock-ip]');
    if (!btn) return;
    const ip = btn.dataset.unblockIp;
    btn.disabled = true;
    try {
      await api.post('/unblock', { ip });
      Utils.showToast(`Unblocked ${ip}.`, 'success');
      await loadBlocked();
    } catch (err) {
      Utils.showToast(err.message || `Failed to unblock ${ip}.`, 'error');
      btn.disabled = false;
    }
  }

  async function loadBlocked() {
    const tbody = document.getElementById('blocked-tbody');
    try {
      const res = await api.get('/blocked');
      activeBlocks = (res.data && res.data.blocked) || [];
      document.getElementById('blocked-count').textContent = `${activeBlocks.length} active`;
      renderTable();
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">${Utils.escHtml(err.message || 'Failed to load blocked IPs.')}</td></tr>`;
    }
  }

  function renderTable() {
    const tbody = document.getElementById('blocked-tbody');
    if (!activeBlocks.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No active firewall blocks.</td></tr>';
      return;
    }
    const canEdit = Shell.canMutate();
    tbody.innerHTML = activeBlocks
      .map((b, idx) => `
        <tr>
          <td class="mono"><strong>${Utils.escHtml(b.ip_address)}</strong></td>
          <td>${Utils.escHtml(b.reason || 'Manual')}</td>
          <td class="mono">${Utils.escHtml(Utils.formatDateTime(b.blocked_at))}</td>
          <td class="mono" data-countdown-idx="${idx}">${Utils.escHtml(Utils.formatCountdown(b.expires_in))}</td>
          <td>${Utils.escHtml(b.operator_id || 'system')}</td>
          <td>
            <button type="button" class="btn btn-sm btn-danger" data-unblock-ip="${Utils.escHtml(b.ip_address)}" ${canEdit ? '' : 'disabled'}>Unblock</button>
          </td>
        </tr>
      `)
      .join('');
  }

  function tickCountdowns() {
    let needsReload = false;
    activeBlocks.forEach((b, idx) => {
      if (typeof b.expires_in === 'number' && b.expires_in > 0) {
        b.expires_in -= 1;
        if (b.expires_in === 0) needsReload = true;
      }
      const cell = document.querySelector(`[data-countdown-idx="${idx}"]`);
      if (cell) cell.textContent = Utils.formatCountdown(b.expires_in);
    });
    if (needsReload) {
      setTimeout(loadBlocked, 1500);
    }
  }
})();
