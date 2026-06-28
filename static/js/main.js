function getTheme() {
    return localStorage.getItem('theme') || 'dark';
}

function setTheme(theme) {
    localStorage.setItem('theme', theme);
    document.body.className = theme === 'light' ? 'light' : '';
    updateThemeIcon();
}

function toggleTheme() {
    setTheme(getTheme() === 'dark' ? 'light' : 'dark');
}

function updateThemeIcon() {
    const btn = document.querySelector('.theme-toggle');
    if (!btn) return;
    const isDark = getTheme() === 'dark';
    btn.innerHTML = isDark
        ? '<svg width="16" height="16"><use href="#icon-sun"/></svg>'
        : '<svg width="16" height="16"><use href="#icon-moon"/></svg>';
}

function copyToClipboard(text) {
    navigator.clipboard.writeText(text).then(() => {
        showToast('Copied to clipboard');
    }).catch(() => {
        const el = document.createElement('textarea');
        el.value = text;
        document.body.appendChild(el);
        el.select();
        document.execCommand('copy');
        document.body.removeChild(el);
        showToast('Copied to clipboard');
    });
}

function showToast(msg) {
    const t = document.createElement('div');
    t.textContent = msg;
    const isLight = getTheme() === 'light';
    Object.assign(t.style, {
        position: 'fixed',
        bottom: '20px',
        right: '20px',
        background: isLight ? '#ffffff' : '#18181b',
        color: isLight ? '#111827' : '#fafafa',
        border: `1px solid ${isLight ? '#e5e7eb' : '#27272a'}`,
        padding: '8px 14px',
        borderRadius: '8px',
        fontSize: '13px',
        fontFamily: 'Inter, sans-serif',
        zIndex: '9999',
        boxShadow: isLight ? '0 4px 12px rgba(0,0,0,0.1)' : '0 4px 12px rgba(0,0,0,0.4)',
        animation: 'fadeIn 0.2s ease'
    });
    document.body.appendChild(t);
    setTimeout(() => {
        t.style.opacity = '0';
        t.style.transition = 'opacity 0.2s';
        setTimeout(() => t.remove(), 200);
    }, 2000);
}

function openModal(id) {
    document.getElementById(id).classList.add('active');
}

function closeModal(id) {
    document.getElementById(id).classList.remove('active');
}

function confirmAction(msg, cb) {
    if (confirm(msg)) cb();
}

document.addEventListener('DOMContentLoaded', () => {
    setTheme(getTheme());

    document.querySelectorAll('.modal-bg').forEach(m => {
        m.addEventListener('click', e => {
            if (e.target === m) m.classList.remove('active');
        });
    });

    document.querySelectorAll('.alert').forEach(a => {
        setTimeout(() => {
            a.style.opacity = '0';
            a.style.transition = 'opacity 0.3s';
            setTimeout(() => a.remove(), 300);
        }, 4000);
    });

    document.querySelectorAll('form').forEach(f => {
        f.addEventListener('submit', function() {
            const b = this.querySelector('button[type="submit"]');
            if (b && !b.dataset.noDisable) {
                b.disabled = true;
                b.style.opacity = '0.6';
            }
        });
    });
});
