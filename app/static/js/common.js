// Shared utilities used by every page
(function () {
  window.$ = (sel, root) => (root || document).querySelector(sel);
  window.$$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  window.toast = function (msg, type) {
    const t = document.getElementById('toast');
    if (!t) return;
    t.className = 'toast ' + (type || 'ok') + ' show';
    t.textContent = msg;
    clearTimeout(window._toastTimer);
    window._toastTimer = setTimeout(() => t.classList.remove('show'), 2400);
  };

  window.api = async function (path, options) {
    options = options || {};
    options.headers = Object.assign(
      { 'Content-Type': 'application/json' },
      options.headers || {}
    );
    options.credentials = 'include';
    const res = await fetch(path, options);
    let body = null;
    try { body = await res.json(); } catch (e) { body = null; }
    if (!res.ok) {
      const err = new Error((body && body.detail) || res.statusText || 'Request failed');
      err.status = res.status;
      err.body = body;
      throw err;
    }
    return body;
  };

  window.formatDate = function (s) {
    if (!s) return '-';
    try {
      const d = new Date(s.replace(' ', 'T') + 'Z');
      return d.toLocaleString('ar-EG', { hour12: false });
    } catch (e) { return s; }
  };

  // Refresh ML engine indicator in sidebar
  async function refreshEngineState() {
    const dot = document.getElementById('mlDot');
    const lbl = document.getElementById('mlState');
    if (!dot || !lbl) return;
    try {
      const s = await api('/api/stats');
      dot.className = 'dot ' + (s.ml_active ? 'on' : 'off');
      lbl.textContent = s.ml_active ? `AI Engine (${s.model_version})` : 'Rule Engine';
    } catch (e) {
      dot.className = 'dot off';
      lbl.textContent = 'Engine offline';
    }
  }

  // Logout
  document.addEventListener('click', async (e) => {
    const link = e.target.closest('#logoutLink');
    if (!link) return;
    e.preventDefault();
    try {
      await api('/api/auth/logout', { method: 'POST' });
      toast('تم تسجيل الخروج', 'ok');
      setTimeout(() => location.href = '/', 600);
    } catch (err) {
      toast('فشل تسجيل الخروج', 'err');
    }
  });

  document.addEventListener('DOMContentLoaded', refreshEngineState);
})();
