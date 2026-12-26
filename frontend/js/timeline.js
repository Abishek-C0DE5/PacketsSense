/* PacketSense IDPS — Authenticated Incident Timeline Controller */

(function () {
  'use strict';

  document.addEventListener('DOMContentLoaded', async () => {
    const ok = await Shell.init('Incident Timeline');
    if (!ok) return;

    const params = new URLSearchParams(window.location.search);
    const initialId = (params.get('event_id') || '').trim();

    const picker = document.getElementById('event-picker');
    picker.addEventListener('change', () => {
      const id = picker.value;
      if (id) {
        const url = new URL(window.location.href);
        url.searchParams.set('event_id', id);
        window.history.replaceState({}, '', url.toString());
        loadTimeline(id);
      }
    });

    await populatePicker(initialId);
  });

  async function populatePicker(selectedId) {
    const picker = document.getElementById('event-picker');
    try {
      const res = await api.get('/detections?limit=50&offset=0');
      const events = (res.data && res.data.events) || [];

      if (!events.length && !selectedId) {
        picker.innerHTML = '<option value="">No detection events stored yet</option>';
        document.getElementById('tl-body').innerHTML =
          '<p class="empty-state">No detection events available. Events appear here once threats are detected.</p>';
        return;
      }

      const options = events.map((e) => {
        const label = `${Utils.formatDateTime(e.timestamp)} — ${e.attack_type} (${e.source_ip}, ${e.severity})`;
        return `<option value="${Utils.escHtml(e.event_id)}">${Utils.escHtml(label)}</option>`;
      });

      if (selectedId && !events.some((e) => e.event_id === selectedId)) {
        options.unshift(`<option value="${Utils.escHtml(selectedId)}">Event ${Utils.escHtml(selectedId)}</option>`);
      }

      picker.innerHTML = options.join('');
      const targetId = selectedId || events[0].event_id;
      picker.value = targetId;
      await loadTimeline(targetId);
    } catch (err) {
      picker.innerHTML = '<option value="">Failed to load events</option>';
      document.getElementById('tl-body').innerHTML =
        `<div class="alert-banner error">${Utils.escHtml(err.message || 'Unable to load events.')}</div>`;
    }
  }

  async function loadTimeline(eventId) {
    const body = document.getElementById('tl-body');
    const evCard = document.getElementById('tl-evidence-card');
    body.innerHTML = '<p class="empty-state">Loading timeline...</p>';
    evCard.hidden = true;

    try {
      const res = await api.get(`/timeline/${encodeURIComponent(eventId)}`);
      const d = res.data || {};
      const steps = d.timeline || [];
      const ev = d.event || null;

      if (ev) {
        document.getElementById('tl-heading').textContent = `${ev.attack_type} — ${ev.source_ip}`;
        document.getElementById('tl-subheading').textContent = `Event ID: ${ev.event_id} · Rule: ${ev.rule_name}`;
        const mitre = [ev.mitre_tactic, ev.mitre_technique].filter(Boolean).join(' · ');
        document.getElementById('tl-badges').innerHTML = `
          ${Utils.severityBadge(ev.severity)}
          <span class="badge badge-muted">Confidence ${Number(ev.confidence || 0)}%</span>
          ${mitre ? `<span class="badge badge-muted">${Utils.escHtml(mitre)}</span>` : ''}
        `;

        evCard.hidden = false;
        document.getElementById('tl-evidence-body').innerHTML = `
          <div style="display:flex; flex-direction:column; gap:12px;">
            <div>
              <div class="kpi-label" style="margin-bottom:4px;">Recommended Action</div>
              <p>${Utils.escHtml(ev.recommendation || 'Review the incident evidence.')}</p>
            </div>
            <div>
              <div class="kpi-label" style="margin-bottom:4px;">Captured Evidence</div>
              <pre class="evidence-pre">${Utils.escHtml(JSON.stringify(ev.evidence || {}, null, 2))}</pre>
            </div>
          </div>
        `;
      }

      if (!steps.length) {
        body.innerHTML = '<p class="empty-state">No timeline steps recorded for this event.</p>';
        return;
      }

      body.innerHTML = `<div class="timeline-list">${steps
        .map((step) => {
          const st = step.status === 'completed' ? 'completed' : 'skipped';
          const badgeCls = st === 'completed' ? 'badge-ok' : 'badge-muted';
          return `
            <div class="timeline-step ${st}">
              <div class="timeline-marker"></div>
              <div class="timeline-step-title">
                <span>${Utils.escHtml(step.step_name)}</span>
                <span class="badge ${badgeCls}">${Utils.escHtml(step.status)}</span>
                ${step.timestamp ? `<span class="timeline-step-time">${Utils.escHtml(Utils.formatDateTime(step.timestamp))}</span>` : ''}
              </div>
              <div class="timeline-step-desc">${Utils.escHtml(step.description || '')}</div>
            </div>
          `;
        })
        .join('')}</div>`;
    } catch (err) {
      body.innerHTML = `<div class="alert-banner error">${Utils.escHtml(err.message || 'Timeline not found.')}</div>`;
    }
  }
})();
