// Metrics page with charts
(function () {
  const COLORS = { Safe: '#22c55e', Suspicious: '#eab308', Phishing: '#ef4444' };
  const STATUS_AR = { new: 'جديد', seen: 'تمت مشاهدته', resolved: 'تمت معالجته' };

  async function load() {
    let data;
    try {
      data = await api('/api/metrics');
    } catch (err) {
      if (err.status === 401 || err.status === 403) {
        toast('سجّل الدخول كمحلل/مدير لعرض المقاييس', 'warn');
        document.querySelector('.content').innerHTML = '<div class="card card-pad muted">يجب تسجيل الدخول بصلاحيات analyst أو admin</div>';
        return;
      }
      toast('فشل تحميل المقاييس', 'err');
      return;
    }
    const s = data.stats;
    document.getElementById('mTotal').textContent = s.total;
    document.getElementById('mPhish').textContent = s.phishing;
    document.getElementById('mSusp').textContent = s.suspicious;
    document.getElementById('mSafe').textContent = s.safe;

    drawLine(data.timeline);
    drawPie(s);
    drawAlerts(data.alerts_by_status || {});
  }

  function drawLine(series) {
    const ctx = document.getElementById('lineChart');
    if (!ctx || !window.Chart) return;
    const labels = series.map(s => s.day);
    const ds = (key, color) => ({
      label: key, data: series.map(s => s[key] || 0),
      borderColor: color, backgroundColor: color + '33', tension: .35, fill: true, pointRadius: 3,
    });
    new Chart(ctx, {
      type: 'line',
      data: { labels, datasets: [ds('Safe', COLORS.Safe), ds('Suspicious', COLORS.Suspicious), ds('Phishing', COLORS.Phishing)] },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { labels: { color: '#cbd5e1' } } },
        scales: {
          x: { ticks: { color: '#94a3b8' }, grid: { color: 'rgba(99,102,241,.08)' } },
          y: { ticks: { color: '#94a3b8' }, grid: { color: 'rgba(99,102,241,.08)' }, beginAtZero: true },
        },
      },
    });
  }

  function drawPie(s) {
    const ctx = document.getElementById('pieChart');
    if (!ctx || !window.Chart) return;
    new Chart(ctx, {
      type: 'pie',
      data: {
        labels: ['Safe', 'Suspicious', 'Phishing'],
        datasets: [{
          data: [s.safe, s.suspicious, s.phishing],
          backgroundColor: [COLORS.Safe, COLORS.Suspicious, COLORS.Phishing],
          borderColor: 'rgba(255,255,255,.05)', borderWidth: 2,
        }],
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        plugins: { legend: { labels: { color: '#cbd5e1' } } },
      },
    });
  }

  function drawAlerts(map) {
    const root = document.getElementById('alertStatus');
    const keys = ['new', 'seen', 'resolved'];
    root.innerHTML = keys.map(k => `
      <div class="kpi info">
        <div class="kpi-label">${STATUS_AR[k] || k}</div>
        <div class="kpi-value">${map[k] || 0}</div>
      </div>`).join('');
  }

  document.addEventListener('DOMContentLoaded', load);
})();
