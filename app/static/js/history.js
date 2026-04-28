// History page: filters, search, CSV export
(function () {
  let state = { rows: [], filtered: [] };

  function badgeFor(l) { return l === 'Safe' ? 'badge-safe' : l === 'Suspicious' ? 'badge-suspicious' : 'badge-phishing'; }
  function labelAr(l) { return l === 'Safe' ? 'Safe' : l === 'Suspicious' ? 'Suspicious' : 'Phishing'; }
  function labelType(t) { return t === 'email' ? '📧 بريد' : t === 'url' ? '🔗 رابط' : '📦 مجمّع'; }
  function escapeHtml(s) { return String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }

  async function load() {
    const limit = parseInt(document.getElementById('limitFilter').value) || 200;
    const tbody = document.querySelector('#historyTable tbody');
    tbody.innerHTML = '<tr><td colspan="8" class="muted">تحميل...</td></tr>';
    try {
      state.rows = await api(`/api/history?limit=${limit}`);
      apply();
    } catch (err) {
      tbody.innerHTML = '<tr><td colspan="8" class="muted">تعذّر التحميل</td></tr>';
    }
  }

  function apply() {
    const q = (document.getElementById('searchInput').value || '').toLowerCase();
    const t = document.getElementById('typeFilter').value;
    const r = document.getElementById('resultFilter').value;
    state.filtered = state.rows.filter(row => {
      if (t && row.input_type !== t) return false;
      if (r && row.label !== r) return false;
      if (q) {
        const hay = `${row.email_preview || ''} ${row.url_preview || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    render();
  }

  function render() {
    const tbody = document.querySelector('#historyTable tbody');
    if (!state.filtered.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="muted">لا توجد سجلات مطابقة</td></tr>';
      return;
    }
    tbody.innerHTML = state.filtered.map(row => `
      <tr>
        <td>${row.id}</td>
        <td>${labelType(row.input_type)}</td>
        <td><span class="badge ${badgeFor(row.label)}">${labelAr(row.label)}</span></td>
        <td>${Math.round((row.confidence || 0) * 100)}%</td>
        <td class="mono">${row.risk_score || 0}</td>
        <td class="muted" style="font-size:.78rem">${escapeHtml(row.email_preview || row.url_preview || '')}</td>
        <td>${Math.round((row.response_time || 0) * 1000)} ms</td>
        <td>${formatDate(row.created_at)}</td>
      </tr>`).join('');
  }

  function exportCsv() {
    if (!state.filtered.length) { toast('لا توجد بيانات للتصدير', 'warn'); return; }
    const header = ['id', 'input_type', 'label', 'confidence', 'risk_score', 'preview', 'response_time', 'created_at'];
    const rows = state.filtered.map(r => [
      r.id, r.input_type, r.label, r.confidence, r.risk_score,
      (r.email_preview || r.url_preview || '').replace(/[\n,]/g, ' '),
      r.response_time, r.created_at,
    ]);
    const csv = [header.join(','), ...rows.map(r => r.join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `phishguard_history_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('searchInput').addEventListener('input', apply);
    document.getElementById('typeFilter').addEventListener('change', apply);
    document.getElementById('resultFilter').addEventListener('change', apply);
    document.getElementById('limitFilter').addEventListener('change', load);
    document.getElementById('exportCsvBtn').addEventListener('click', exportCsv);
    load();
  });
})();
