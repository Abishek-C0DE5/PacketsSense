/* PacketSense IDPS — Live Detection Rules Controller */

(function () {
  'use strict';

  let rulesList = [];

  document.addEventListener('DOMContentLoaded', async () => {
    const ok = await Shell.init('Detection Rules');
    if (!ok) return;

    document.getElementById('rules-tbody').addEventListener('change', handleToggle);
    SocketManager.on('new_threat', () => loadRules());
    await loadRules();
  });

  async function loadRules() {
    const tbody = document.getElementById('rules-tbody');
    try {
      const res = await api.get('/statistics/rules');
      rulesList = (res.data && res.data.rules) || [];

      const enabledCount = rulesList.filter((r) => r.enabled).length;
      const totalHits = rulesList.reduce((acc, r) => acc + Number(r.count || 0), 0);
      document.getElementById('rules-total').textContent = String(rulesList.length);
      document.getElementById('rules-enabled-count').textContent = String(enabledCount);
      document.getElementById('rules-hits-total').textContent = totalHits.toLocaleString();

      if (!rulesList.length) {
        tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No rules loaded.</td></tr>';
        return;
      }

      const canEdit = Shell.canMutate();
      tbody.innerHTML = rulesList
        .map((r) => {
          const thresholdStr = r.window_seconds
            ? `${r.threshold} / ${r.window_seconds}s`
            : `${r.threshold} (instant)`;
          const mitre = [r.mitre_tactic, r.mitre_technique].filter(Boolean).join(' · ') || '—';
          return `
            <tr>
              <td class="mono"><strong>${Utils.escHtml(r.rule_name)}</strong></td>
              <td>
                <div><strong>${Utils.escHtml(r.attack_type)}</strong></div>
                <div class="form-hint">${Utils.escHtml(r.description || '')}</div>
              </td>
              <td class="mono">${Utils.escHtml(r.protocol || '—')}</td>
              <td class="mono">${Utils.escHtml(thresholdStr)}</td>
              <td>${Utils.escHtml(mitre)}</td>
              <td class="mono"><strong>${Number(r.count || 0).toLocaleString()}</strong></td>
              <td>
                <label class="switch" aria-label="Toggle ${Utils.escHtml(r.attack_type)}">
                  <input type="checkbox" data-rule-key="${Utils.escHtml(r.config_key)}" ${r.enabled ? 'checked' : ''} ${canEdit ? '' : 'disabled'}>
                  <span class="switch-slider"></span>
                </label>
              </td>
            </tr>
          `;
        })
        .join('');
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="7" class="empty-state">${Utils.escHtml(err.message || 'Failed to load rules.')}</td></tr>`;
    }
  }

  async function handleToggle(ev) {
    const input = ev.target.closest('input[data-rule-key]');
    if (!input) return;

    const key = input.dataset.ruleKey;
    const enabled = input.checked;
    input.disabled = true;

    try {
      await api.put('/settings', { rules_enabled: { [key]: enabled } });
      Utils.showToast(`Rule ${key} ${enabled ? 'enabled' : 'disabled'} and reloaded.`, 'success');
      await loadRules();
    } catch (err) {
      input.checked = !enabled;
      Utils.showToast(err.message || 'Failed to update rule state.', 'error');
    } finally {
      input.disabled = !Shell.canMutate();
    }
  }
})();
