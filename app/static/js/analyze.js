// Analyzer page logic
(function () {
  const els = {
    email: $('#emailText'),
    url: $('#urlText'),
    btn: $('#analyzeBtn'),
    btnLabel: $('#analyzeLabel'),
    clear: $('#clearBtn'),
    demo: $('#demoBtn'),
    copy: $('#copyBtn'),
    scanCard: $('#scanCard'),
    badge: $('#resultBadge'),
    ring: $('#riskRing'),
    riskValue: $('#riskValue'),
    bar: $('#confBar'),
    conf: $('#confValue'),
    time: $('#timeValue'),
    version: $('#versionValue'),
    reasons: $('#reasonsList'),
    summary: $('#summaryBox'),
    engineLabel: $('#engineLabel'),
  };

  const RING_COLORS = {
    Safe: 'var(--success)',
    Suspicious: 'var(--warning)',
    Phishing: 'var(--danger)',
  };

  const BADGE_CLASSES = {
    Safe: 'badge badge-safe',
    Suspicious: 'badge badge-suspicious',
    Phishing: 'badge badge-phishing',
  };

  const BAR_CLASSES = {
    Safe: 'bar-fill bar-safe',
    Suspicious: 'bar-fill bar-suspicious',
    Phishing: 'bar-fill bar-phishing',
  };

  function setScanning(on) {
    if (!els.scanCard) return;
    els.scanCard.classList.toggle('scanning', !!on);
    els.btn.disabled = !!on;
    els.btnLabel.innerHTML = on
      ? '<span class="spinner"></span> جارٍ التحليل...'
      : '⚡ تحليل الآن';
  }

  function applyResult(res) {
    const label = res.label;
    const color = RING_COLORS[label] || 'var(--accent)';
    const conf = Math.round((res.confidence || 0) * 1000) / 10;
    const risk = res.risk_score || 0;

    els.badge.className = BADGE_CLASSES[label] || 'badge';
    els.badge.textContent = res.label_ar || label;

    els.ring.style.background = `conic-gradient(${color} ${risk}%, var(--bg-1) 0)`;
    els.riskValue.textContent = risk;

    els.bar.className = BAR_CLASSES[label] || 'bar-fill';
    els.bar.style.width = conf + '%';
    els.conf.textContent = conf + '%';

    els.time.textContent = Math.round((res.response_time || 0) * 1000) + ' ms';
    els.version.textContent = res.model_version || '-';

    const reasons = res.reasons || [];
    els.reasons.innerHTML = reasons.length
      ? reasons.map(r => `<li>${escapeHtml(r)}</li>`).join('')
      : '<li class="muted">لا توجد مؤشرات قوية.</li>';

    els.summary.textContent = res.explanation || res.summary || '';
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, ch => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    }[ch]));
  }

  async function analyze() {
    const text = (els.email.value || '').trim();
    const url = (els.url.value || '').trim();
    if (!text && !url) {
      toast('أدخل نص بريد أو رابط', 'err');
      return;
    }
    setScanning(true);
    try {
      const res = await api('/api/analyze', {
        method: 'POST',
        body: JSON.stringify({ text: text || null, url: url || null }),
      });
      applyResult(res);
      toast('تم التحليل بنجاح', 'ok');
    } catch (err) {
      const msg = (err && err.body && err.body.detail) || err.message || 'فشل التحليل';
      toast(msg, 'err');
    } finally {
      setScanning(false);
    }
  }

  // Bindings
  els.btn.addEventListener('click', analyze);
  els.clear.addEventListener('click', () => {
    els.email.value = ''; els.url.value = '';
    els.summary.textContent = 'ادخل البيانات ثم اضغط "تحليل الآن"';
    els.reasons.innerHTML = '<li class="muted">سيتم عرض الأسباب التفصيلية بعد التحليل.</li>';
    els.badge.className = 'badge badge-idle';
    els.badge.textContent = 'جاهز للتحليل';
    els.bar.style.width = '0%';
    els.conf.textContent = '0%';
    els.riskValue.textContent = '0';
    els.ring.style.background = 'conic-gradient(var(--dim) 0%, var(--bg-1) 0)';
    els.time.textContent = '- ms';
    els.version.textContent = '-';
  });
  els.demo.addEventListener('click', () => {
    els.email.value = 'Urgent! Your account has been compromised. Verify your password now: http://secure-bank-update.example.com/login';
    els.url.value = 'http://secure-bank-update.example.com/login';
  });
  els.copy.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(els.summary.textContent || '');
      toast('تم النسخ', 'ok');
    } catch (e) { toast('تعذّر النسخ', 'err'); }
  });

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') analyze();
  });
})();
