/* PacketSense IDPS — Login Page Controller */

(function () {
  'use strict';

  // If already signed in, go straight to the dashboard
  if (api.getToken()) {
    window.location.href = '/';
    return;
  }

  const form = document.getElementById('login-form');
  const usernameEl = document.getElementById('username');
  const passwordEl = document.getElementById('password');
  const mfaGroup = document.getElementById('mfa-group');
  const totpEl = document.getElementById('totp-code');
  const errorBox = document.getElementById('login-error');
  const submitBtn = document.getElementById('login-btn');

  function showError(msg) {
    if (!errorBox) return;
    errorBox.textContent = msg;
    errorBox.hidden = false;
  }

  function clearError() {
    if (!errorBox) return;
    errorBox.textContent = '';
    errorBox.hidden = true;
  }

  if (!form) return;

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    clearError();

    const username = (usernameEl.value || '').trim();
    const password = passwordEl.value || '';
    const totpCode = totpEl && !mfaGroup.hidden ? (totpEl.value || '').trim() : undefined;

    if (!username || !password) {
      showError('Username and password are required.');
      return;
    }

    submitBtn.disabled = true;
    submitBtn.textContent = 'Signing in...';

    try {
      const payload = { username, password };
      if (totpCode) payload.totp_code = totpCode;

      const res = await fetch('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });

      const body = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (body.error_code === 'MFA_REQUIRED' && mfaGroup) {
          mfaGroup.hidden = false;
          if (totpEl) totpEl.focus();
          showError('Enter your 6-digit authenticator code.');
          return;
        }
        showError(body.error || body.message || 'Invalid username or password.');
        return;
      }

      const data = body.data || {};
      api.setSession({
        access_token: data.access_token,
        refresh_token: data.refresh_token,
        username: data.username || username,
        role: data.role || 'viewer',
      });

      window.location.href = '/';
    } catch (err) {
      showError(err.message || 'Unable to reach PacketSense server.');
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = 'Sign In';
    }
  });
})();
