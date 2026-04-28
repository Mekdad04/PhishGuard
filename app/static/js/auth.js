// Login + register pages
(function () {
  const loginForm = document.getElementById('loginForm');
  const registerForm = document.getElementById('registerForm');

  if (loginForm) {
    loginForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const email = document.getElementById('email').value.trim();
      const password = document.getElementById('password').value;
      const btn = document.getElementById('loginBtn');
      const lbl = document.getElementById('loginLabel');
      btn.disabled = true; lbl.innerHTML = '<span class="spinner"></span> تسجيل الدخول...';
      try {
        await api('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({ email, password }),
        });
        toast('تم الدخول بنجاح', 'ok');
        setTimeout(() => location.href = '/dashboard', 500);
      } catch (err) {
        const msg = (err.body && err.body.detail) || 'فشل تسجيل الدخول';
        toast(msg, 'err');
      } finally {
        btn.disabled = false; lbl.textContent = 'تسجيل الدخول';
      }
    });
  }

  if (registerForm) {
    registerForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const email = document.getElementById('email').value.trim();
      const password = document.getElementById('password').value;
      const btn = document.getElementById('registerBtn');
      const lbl = document.getElementById('registerLabel');
      btn.disabled = true; lbl.innerHTML = '<span class="spinner"></span> إنشاء...';
      try {
        await api('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({ email, password }),
        });
        toast('تم إنشاء الحساب', 'ok');
        setTimeout(() => location.href = '/dashboard', 500);
      } catch (err) {
        const msg = (err.body && err.body.detail) || 'فشل التسجيل';
        toast(msg, 'err');
      } finally {
        btn.disabled = false; lbl.textContent = 'إنشاء الحساب';
      }
    });
  }
})();
