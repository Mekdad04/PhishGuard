// Dashboard page logic
(function () {
  const RESULT_COLORS = { Safe: '#22c55e', Suspicious: '#eab308', Phishing: '#ef4444' };

  async function loadAlerts() {
    const feed = document.getElementById('alertsFeed');
    const counter = document.getElementById('alertsCount');
    try {
      const rows = await api('/api/alerts?status=new');
      counter.textContent = `${rows.length} جديد`;
      if (!rows.length) {
        feed.innerHTML = '<div class="muted">لا توجد تنبيهات جديدة</div>';
        return;
      }
      feed.innerHTML = rows.map(r => {
        const sev = r.risk_score >= 90 ? '' : 'medium';
        return `
          <div class="alert-item">
            <div class="alert-rail ${sev}"></div>
            <div>
              <div class="alert-msg">${escapeHtml(r.message)}</div>
              <div class="alert-meta">${formatDate(r.created_at)} · ${r.label}</div>
            </div>
            <div class="alert-score">${r.risk_score}</div>
          </div>`;
      }).join('');
    } catch (err) {
      if (err.status === 401 || err.status === 403) {
        feed.innerHTML = '<div class="muted">سجّل الدخول لعرض التنبيهات</div>';
        counter.textContent = '-';
      } else {
        feed.innerHTML = '<div class="muted">تعذّر تحميل التنبيهات</div>';
      }
    }
  }

  async function loadRecent() {
    const tbody = document.querySelector('#recentTable tbody');
    try {
      const rows = await api('/api/history?limit=50');
      if (!rows.length) { tbody.innerHTML = '<tr><td colspan="7" class="muted">لا توجد بيانات</td></tr>'; return; }
      tbody.innerHTML = rows.map(r => `
        <tr>
          <td>${r.id}</td>
          <td>${labelType(r.input_type)}</td>
          <td><span class="badge ${badgeFor(r.label)}">${labelAr(r.label)}</span></td>
          <td>${Math.round((r.confidence || 0) * 100)}%</td>
          <td><span class="mono">${r.risk_score || 0}</span></td>
          <td>${Math.round((r.response_time || 0) * 1000)} ms</td>
          <td>${formatDate(r.created_at)}</td>
        </tr>`).join('');
    } catch (err) {
      tbody.innerHTML = '<tr><td colspan="7" class="muted">تعذّر تحميل السجل</td></tr>';
    }
  }

  function badgeFor(l) { return l === 'Safe' ? 'badge-safe' : l === 'Suspicious' ? 'badge-suspicious' : 'badge-phishing'; }
  function labelAr(l) { return l === 'Safe' ? 'Safe' : l === 'Suspicious' ? 'Suspicious' : 'Phishing'; }
  function labelType(t) { return t === 'email' ? '📧 بريد' : t === 'url' ? '🔗 رابط' : '📦 مجمّع'; }
  function escapeHtml(s) { return String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

  function buildPie() {
    const ctx = document.getElementById('distChart');
    if (!ctx || !window.Chart) return;
    const data = {
      labels: ['Safe', 'Suspicious', 'Phishing'],
      datasets: [{
        data: [
          parseInt(document.getElementById('kpiSafe').textContent) || 0,
          parseInt(document.getElementById('kpiSuspicious').textContent) || 0,
          parseInt(document.getElementById('kpiPhishing').textContent) || 0,
        ],
        backgroundColor: [RESULT_COLORS.Safe, RESULT_COLORS.Suspicious, RESULT_COLORS.Phishing],
        borderColor: 'rgba(255,255,255,.05)', borderWidth: 2,
      }],
    };
    new Chart(ctx, {
      type: 'doughnut', data,
      options: {
        responsive: true, maintainAspectRatio: false, cutout: '62%',
        plugins: { legend: { labels: { color: '#cbd5e1' } } },
      },
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    loadAlerts();
    loadRecent();
    setTimeout(buildPie, 50);
  });
})();
