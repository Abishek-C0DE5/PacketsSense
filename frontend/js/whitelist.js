/* PacketSense IDPS — Whitelist Page Controller */

(function () {
  'use strict';

  document.addEventListener('DOMContentLoaded', async () => {
    const ok = await Shell.init('Whitelist');
    if (!ok) return;

    const btn = document.getElementById('wl-submit-btn');
    if (!Shell.canMutate()) {
      btn.disabled = true;
      btn.title = 'Admin or analyst role required';
    }

    document.getElementById('whitelist-form').addEventListener('submit', handleAdd);
    document.getElementById('wl-tbody').addEventListener('click', handleRemove);
    await loadWhitelist();
  });

  async function handleAdd(ev) {
    ev.preventDefault();
    const ip = (document.getElementById('wl-ip').value || '').trim();
    const description = (document.getElementById('wl-desc').value || '').trim();
    if (!ip) {
      Utils.showToast('Enter an IP address.', 'warning');
      return;
    }

    const btn = document.getElementById('wl-submit-btn');
    btn.disabled = true;
    try {
      await api.post('/whitelist', { ip, description });
      Utils.showToast(`Added ${ip} to whitelist.`, 'success');
      document.getElementById('wl-ip').value = '';
      document.getElementById('wl-desc').value = '';
      await loadWhitelist();
    } catch (err) {
      Utils.showToast(err.message || `Failed to whitelist ${ip}.`, 'error');
    } finally {
      btn.disabled = !Shell.canMutate();
    }
  }

  async function handleRemove(ev) {
    const btn = ev.target.closest('[data-remove-ip]');
    if (!btn) return;
    const ip = btn.dataset.removeIp;
    btn.disabled = true;
    try {
      await api.delete(`/whitelist/${encodeURIComponent(ip)}`);
      Utils.showToast(`Removed ${ip} from whitelist.`, 'success');
      await loadWhitelist();
    } catch (err) {
      Utils.showToast(err.message || `Failed to remove ${ip}.`, 'error');
      btn.disabled = false;
    }
  }

  async function loadWhitelist() {
    const tbody = document.getElementById('wl-tbody');
    try {
      const res = await api.get('/whitelist');
      const entries = (res.data && res.data.whitelist) || [];
      document.getElementById('wl-count').textContent = `${entries.length} entr${entries.length === 1 ? 'y' : 'ies'}`;

      if (!entries.length) {
        tbody.innerHTML = '<tr><td colspan="4" class="empty-state">Whitelist is empty.</td></tr>';
        return;
      }

      const canEdit = Shell.canMutate();
      tbody.innerHTML = entries
        .map((e) => `
          <tr>
            <td class="mono"><strong>${Utils.escHtml(e.ip_address)}</strong></td>
            <td>${Utils.escHtml(e.description || '—')}</td>
            <td class="mono">${Utils.escHtml(Utils.formatDateTime(e.created_at))}</td>
            <td>
              <button type="button" class="btn btn-sm btn-danger" data-remove-ip="${Utils.escHtml(e.ip_address)}" ${canEdit ? '' : 'disabled'}>Remove</button>
            </td>
          </tr>
        `)
        .join('');
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-state">${Utils.escHtml(err.message || 'Failed to load whitelist.')}</td></tr>`;
    }
  }
})();
