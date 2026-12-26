/* PacketSense IDPS — Authenticated REST API Client */

(function (global) {
  'use strict';

  const API_BASE = '/api/v1';
  const LOGIN_PATH = '/login.html';

  let _refreshPromise = null;

  function getToken() {
    return localStorage.getItem('ng_access_token') || '';
  }

  function getRefreshToken() {
    return localStorage.getItem('ng_refresh_token') || '';
  }

  function setSession({ access_token, refresh_token, username, role }) {
    if (access_token) localStorage.setItem('ng_access_token', access_token);
    if (refresh_token) localStorage.setItem('ng_refresh_token', refresh_token);
    if (username) localStorage.setItem('ng_username', username);
    if (role) localStorage.setItem('ng_role', role);
  }

  function clearSession() {
    localStorage.removeItem('ng_access_token');
    localStorage.removeItem('ng_refresh_token');
    localStorage.removeItem('ng_username');
    localStorage.removeItem('ng_role');
  }

  function redirectToLogin() {
    clearSession();
    if (!window.location.pathname.endsWith(LOGIN_PATH)) {
      window.location.href = LOGIN_PATH;
    }
  }

  async function tryRefreshToken() {
    const refreshToken = getRefreshToken();
    if (!refreshToken) return false;

    if (!_refreshPromise) {
      _refreshPromise = (async () => {
        try {
          const res = await fetch(`${API_BASE}/auth/refresh`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ refresh_token: refreshToken }),
          });
          if (!res.ok) return false;
          const body = await res.json();
          const newToken = body && body.data && body.data.access_token;
          if (!newToken) return false;
          setSession({
            access_token: newToken,
            username: body.data.username,
            role: body.data.role,
          });
          return true;
        } catch {
          return false;
        } finally {
          _refreshPromise = null;
        }
      })();
    }
    return _refreshPromise;
  }

  async function apiRequest(path, options = {}, _retried = false) {
    const url = path.startsWith('/api/') ? path : `${API_BASE}${path}`;
    const token = getToken();

    const headers = Object.assign(
      {},
      options.body instanceof FormData ? {} : { 'Content-Type': 'application/json' },
      token ? { Authorization: `Bearer ${token}` } : {},
      options.headers || {}
    );

    const fetchOpts = Object.assign({}, options, { headers });
    const res = await fetch(url, fetchOpts);

    if (res.status === 401 && !path.startsWith('/auth/')) {
      if (!_retried && (await tryRefreshToken())) {
        return apiRequest(path, options, true);
      }
      redirectToLogin();
      throw new Error('Session expired. Please sign in again.');
    }

    if (res.status === 204) {
      return { success: true, data: null };
    }

    let json = null;
    const text = await res.text();
    if (text) {
      try {
        json = JSON.parse(text);
      } catch {
        throw new Error(`Unexpected response from ${path} (HTTP ${res.status})`);
      }
    }

    if (!res.ok) {
      const msg = (json && (json.error || json.message)) || `Request failed (HTTP ${res.status})`;
      const err = new Error(msg);
      err.status = res.status;
      err.errorCode = json && json.error_code;
      throw err;
    }

    return json || { success: true, data: null };
  }

  async function download(path, fallbackFilename = 'download') {
    const url = path.startsWith('/api/') ? path : `${API_BASE}${path}`;
    const makeHeaders = () => {
      const t = getToken();
      return t ? { Authorization: `Bearer ${t}` } : {};
    };

    let res = await fetch(url, { headers: makeHeaders() });
    if (res.status === 401 && (await tryRefreshToken())) {
      res = await fetch(url, { headers: makeHeaders() });
    }
    if (res.status === 401) {
      redirectToLogin();
      throw new Error('Session expired.');
    }
    if (!res.ok) {
      let msg = `Download failed (HTTP ${res.status})`;
      try {
        const j = await res.json();
        msg = j.error || j.message || msg;
      } catch {}
      throw new Error(msg);
    }

    const disp = res.headers.get('Content-Disposition') || '';
    const match = disp.match(/filename="?([^"]+)"?/i);
    const filename = (match && match[1]) || fallbackFilename;

    const blob = await res.blob();
    const blobUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = blobUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(blobUrl);
  }

  async function logout() {
    const refreshToken = getRefreshToken();
    try {
      await apiRequest('/auth/logout', {
        method: 'POST',
        body: JSON.stringify({ refresh_token: refreshToken }),
      });
    } catch {
      // Clear local session regardless of server response
    }
    redirectToLogin();
  }

  const api = {
    request: apiRequest,
    get: (path) => apiRequest(path, { method: 'GET' }),
    post: (path, body) =>
      apiRequest(path, {
        method: 'POST',
        body: body instanceof FormData ? body : JSON.stringify(body || {}),
      }),
    put: (path, body) =>
      apiRequest(path, {
        method: 'PUT',
        body: JSON.stringify(body || {}),
      }),
    delete: (path) => apiRequest(path, { method: 'DELETE' }),
    download,
    logout,
    getToken,
    getRefreshToken,
    setSession,
    clearSession,
    redirectToLogin,
  };

  global.api = api;
  global.apiRequest = apiRequest;
})(window);
