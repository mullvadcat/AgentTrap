const csrfMeta = document.querySelector('meta[name="csrf-token"]');
const csrfToken = csrfMeta ? csrfMeta.getAttribute('content') || '' : '';
const lang = (document.documentElement.lang || 'en').startsWith('zh') ? 'zh-CN' : 'en';

if (lang === 'zh-CN') {
  document.getElementById('loginTitle').textContent = 'AgentTrap 控制台';
  document.getElementById('loginSub').textContent = '请输入一次性运维访问令牌';
  document.getElementById('tokenLabel').textContent = '访问令牌';
  document.getElementById('submitBtn').textContent = '登录';
}

document.getElementById('loginForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const errorEl = document.getElementById('errorMsg');
  errorEl.textContent = '';
  const token = document.getElementById('tokenInput').value;

  try {
    const res = await fetch('/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify({ token }),
    });
    if (res.ok) {
      window.location.href = '/';
      return;
    }
    if (res.status === 429) {
      errorEl.textContent = lang === 'zh-CN' ? '失败次数过多，请稍后再试。' : 'Too many attempts. Locked temporarily.';
    } else {
      errorEl.textContent = lang === 'zh-CN' ? '令牌无效或校验失败。' : 'Invalid token or CSRF check failed.';
    }
  } catch {
    errorEl.textContent = lang === 'zh-CN' ? '请求失败。' : 'Network error.';
  }
});
