'use strict';

const $ = (id) => document.getElementById(id);
const TE = new TextEncoder();
const THEME = {
  background: '#0f1115', foreground: '#d7dce3', cursor: '#6ea8fe', cursorAccent: '#0f1115',
  selectionBackground: '#2f4a7a',
  black: '#1b1e24', red: '#ff6b6b', green: '#3ecf8e', yellow: '#e5c07b',
  blue: '#61afef', magenta: '#c678dd', cyan: '#56b6c2', white: '#d7dce3',
  brightBlack: '#5c6370', brightRed: '#ff8787', brightGreen: '#5fe0a5', brightYellow: '#f0d197',
  brightBlue: '#7cc0ff', brightMagenta: '#d99aec', brightCyan: '#7ad0db', brightWhite: '#ffffff',
};

const state = {
  user: '', fontSize: 14, tabs: new Map(), active: null, seq: 0, view: 'term',
  sftp: null, sftpError: '', unloading: false,
};

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function fmtSize(n) {
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' K';
  if (n < 1024 ** 3) return (n / 1024 / 1024).toFixed(1) + ' M';
  return (n / 1024 ** 3).toFixed(2) + ' G';
}

async function api(path, opts = {}) {
  const init = { method: opts.method || 'GET', headers: {}, credentials: 'same-origin' };
  if (opts.body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(opts.body);
  }
  const r = await fetch(path, init);
  if (r.status === 401) {
    showLogin();
    throw new Error('需要登录');
  }
  let j = null;
  try { j = await r.json(); } catch (e) { /* 非 JSON */ }
  if (!r.ok) throw new Error((j && j.error) || ('HTTP ' + r.status));
  return j || {};
}

// ---- 登录 -----------------------------------------------------------------

function showLogin() {
  $('login').classList.remove('hidden');
  $('app').classList.add('hidden');
  setTimeout(() => {
    if ($('login-user').value.trim()) $('login-pw').focus();
    else $('login-user').focus();
  }, 50);
}

$('login-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  $('login-err').textContent = '';
  const username = $('login-user').value.trim();
  const password = $('login-pw').value;
  if (!username || !password) {
    $('login-err').textContent = '请输入用户名和密码';
    return;
  }
  try {
    const r = await api('/api/login', { method: 'POST', body: { username, password } });
    $('login-pw').value = '';
    state.user = (r && r.username) || username;
    try { localStorage.setItem('okwsh_user', username); } catch (e) { /* ignore */ }
    enterApp();
  } catch (e) {
    $('login-err').textContent = e.message;
  }
});

async function enterApp() {
  $('login').classList.add('hidden');
  $('app').classList.remove('hidden');
  $('st-user').textContent = state.user ? state.user + '@本机' : '';
  setView(state.view);
  await loadSessions();
  updateStatus();
}

async function boot() {
  try { $('login-user').value = localStorage.getItem('okwsh_user') || ''; } catch (e) { /* ignore */ }
  try {
    const info = await api('/api/info');
    if (info && info.user) {
      state.user = info.user;
      enterApp();
    } else {
      showLogin();
    }
  } catch (e) {
    showLogin();
  }
}

$('btn-logout').addEventListener('click', async () => {
  try { await fetch('/api/logout', { method: 'POST', credentials: 'same-origin' }); } catch (e) { /* ignore */ }
  location.reload();
});

// ---- 主视图标签（命令行 / 文件管理） ---------------------------------------

function setView(view) {
  if (view !== 'files') view = 'term';
  state.view = view;
  $('app').classList.toggle('view-files', view === 'files');
  document.querySelectorAll('.view-tab').forEach((b) => {
    b.classList.toggle('active', b.dataset.view === view);
  });
  $('workspace').classList.toggle('active', view === 'term');
  $('files-view').classList.toggle('active', view === 'files');
  if (view === 'files') {
    loadSftp(state.sftp ? state.sftp.path : '');
  } else {
    requestAnimationFrame(() => {
      const t = state.tabs.get(state.active);
      if (t) { try { t.fit.fit(); t.term.focus(); } catch (e) { /* ignore */ } }
    });
  }
  updateModeButton();
}

document.querySelectorAll('.view-tab').forEach((b) => {
  b.addEventListener('click', () => setView(b.dataset.view));
});

// ---- 终端会话（服务端持久化，浏览器重开后重新挂接） ------------------------

// 虚拟显示器分辨率由浏览器决定：取图形区域的可视尺寸 × 设备像素比
function guiSize() {
  const el = $('terminals');
  const r = el ? el.getBoundingClientRect() : { width: 0, height: 0 };
  const dpr = window.devicePixelRatio || 1;
  const cw = r.width > 0 ? r.width : window.innerWidth;
  const ch = r.height > 0 ? r.height : window.innerHeight;
  const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, Math.round(v)));
  return { w: clamp(cw * dpr, 320, 3840), h: clamp(ch * dpr, 240, 2160) };
}

function createTabShell(name) {
  const tabId = 't' + Math.random().toString(36).slice(2, 8);
  const wrap = document.createElement('div');
  wrap.className = 'term-wrap';
  wrap.id = 'term-' + tabId;
  $('terminals').appendChild(wrap);
  const guiWrap = document.createElement('div');
  guiWrap.className = 'gui-wrap';
  guiWrap.id = 'gui-' + tabId;
  guiWrap.innerHTML = '<div class="gui-hint">虚拟显示器：在终端里运行图形程序（如 xmessage），画面会显示在这里</div>';
  $('terminals').appendChild(guiWrap);

  const term = new Terminal({
    fontSize: state.fontSize,
    cursorBlink: true,
    scrollback: 8000,
    theme: THEME,
    macOptionIsMeta: true,
    fontFamily: "'JetBrains Mono','DejaVu Sans Mono',Menlo,Consolas,'Courier New',monospace",
  });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(wrap);

  const tab = {
    id: tabId, name, term, fit, ws: null, el: wrap, guiEl: guiWrap,
    sid: null, status: 'connecting', err: '', mode: 'term',
    gui: false, display: '', rfb: null,
    reconnectTimer: null, manualClose: false, exited: false, failed: false,
  };
  state.tabs.set(tabId, tab);

  term.onData((d) => {
    if (tab.ws && tab.ws.readyState === WebSocket.OPEN) tab.ws.send(TE.encode(d));
  });
  term.onResize(({ cols, rows }) => {
    if (tab.ws && tab.ws.readyState === WebSocket.OPEN) {
      tab.ws.send(JSON.stringify({ type: 'resize', cols, rows }));
    }
    if (state.active === tabId) updateStatus();
  });
  bindContextMenu(tab);
  return tab;
}

function findTabBySid(sid) {
  for (const t of state.tabs.values()) {
    if (t.sid === sid) return t;
  }
  return null;
}

async function loadSessions() {
  let list = [];
  try {
    const r = await api('/api/sessions');
    list = r.sessions || [];
  } catch (e) {
    if (e.message !== '需要登录') {
      $('welcome').classList.remove('hidden');
    }
    return;
  }
  let firstId = null;
  for (const s of list) {
    if (findTabBySid(s.sid)) continue;
    const tab = createTabShell(s.name || '会话');
    tab.sid = s.sid;
    tab.name = s.name || tab.name;
    tab.gui = !!s.gui;
    tab.display = s.display || '';
    tab.status = 'connecting';
    if (!firstId) firstId = tab.id;
    renderTabs();
    attachTerminal(tab, s.sid);
  }
  if (!state.active && firstId) {
    showTab(firstId);
  } else if (!state.tabs.size) {
    $('welcome').classList.remove('hidden');
    renderTabs();
    updateStatus();
  }
}

function attachTerminal(tab, sid) {
  if (tab.reconnectTimer) { clearTimeout(tab.reconnectTimer); tab.reconnectTimer = null; }
  if (tab.ws) {
    const old = tab.ws;
    tab.ws = null;
    old.onmessage = null;
    old.onerror = null;
    old.onclose = null;
    try { old.close(); } catch (e) { /* ignore */ }
  }

  let cols = tab.term.cols || 80, rows = tab.term.rows || 24;
  if (state.view === 'term' && state.active === tab.id) {
    try { tab.fit.fit(); } catch (e) { /* ignore */ }
    cols = tab.term.cols || cols;
    rows = tab.term.rows || rows;
  }
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const gs = guiSize();
  let url = proto + '//' + location.host + '/ws/terminal?cols=' + cols + '&rows=' + rows
    + '&gw=' + gs.w + '&gh=' + gs.h;
  if (sid) url += '&sid=' + encodeURIComponent(sid);

  let ws;
  try { ws = new WebSocket(url); }
  catch (e) {
    tab.status = 'error';
    tab.err = 'WebSocket 无法建立';
    tab.failed = true;
    updateStatus();
    return;
  }
  ws.binaryType = 'arraybuffer';
  tab.ws = ws;
  tab.status = 'connecting';
  tab.err = '';
  tab.exited = false;
  tab.failed = false;
  updateStatus();
  renderTabs();

  ws.onmessage = (ev) => {
    if (tab.ws !== ws) return;
    if (typeof ev.data === 'string') {
      let j;
      try { j = JSON.parse(ev.data); } catch (e) { return; }
      if (j.type === 'connected') {
        tab.sid = j.sid;
        tab.name = j.name || tab.name;
        tab.status = 'connected';
        tab.err = '';
        tab.exited = false;
        tab.failed = false;
        tab.gui = !!j.gui;
        tab.display = j.display || '';
        if (!tab.gui) tab.mode = 'term';
        updateStatus();
        updateModeButton();
        renderTabs();
        if (state.active === tab.id && state.view === 'term') {
          requestAnimationFrame(() => {
            try { tab.fit.fit(); } catch (e) { /* ignore */ }
          });
        }
      } else if (j.type === 'error') {
        tab.status = 'error';
        tab.err = j.message || '打开会话失败';
        tab.failed = true;
        tab.term.writeln('\r\n\x1b[31m' + tab.err + '\x1b[0m');
        updateStatus();
        renderTabs();
      } else if (j.type === 'exit') {
        tab.status = 'closed';
        tab.exited = true;
        tab.term.writeln('\r\n\x1b[33m[会话已结束]\x1b[0m');
        updateStatus();
        renderTabs();
      }
    } else {
      tab.term.write(new Uint8Array(ev.data));
    }
  };

  ws.onclose = () => {
    if (tab.ws !== ws) return;
    tab.ws = null;
    if (tab.manualClose || tab.exited || tab.failed || state.unloading) return;
    if (tab.sid) {
      tab.status = 'connecting';
      tab.err = '连接断开，正在重连…';
      updateStatus();
      renderTabs();
      tab.reconnectTimer = setTimeout(() => {
        tab.reconnectTimer = null;
        if (tab.manualClose || state.tabs.get(tab.id) !== tab) return;
        if (state.view === 'term' && state.active === tab.id) {
          try { tab.fit.fit(); } catch (e) { /* ignore */ }
        }
        attachTerminal(tab, tab.sid);
      }, 1500);
    } else {
      tab.status = 'error';
      tab.err = '连接已断开';
      tab.failed = true;
      updateStatus();
      renderTabs();
    }
  };
  ws.onerror = () => {
    if (tab.ws === ws && tab.status === 'connecting') tab.err = '连接出错';
  };
}

function connectLocal() {
  if (state.view !== 'term') setView('term');
  const tab = createTabShell('新会话…');
  showTab(tab.id);
  attachTerminal(tab, null);
}

function showTab(tabId) {
  state.active = tabId;
  for (const [id, t] of state.tabs) {
    t.el.classList.toggle('active', id === tabId && t.mode === 'term');
    t.guiEl.classList.toggle('active', id === tabId && t.mode === 'gui');
  }
  $('welcome').classList.toggle('hidden', state.tabs.size > 0);
  renderTabs();
  updateStatus();
  updateModeButton();
  const tab = state.tabs.get(tabId);
  if (tab && state.view === 'term') {
    requestAnimationFrame(() => {
      try { tab.fit.fit(); } catch (e) { /* ignore */ }
      tab.term.focus();
    });
  }
}

function closeTab(tabId) {
  const tab = state.tabs.get(tabId);
  if (!tab) return;
  tab.manualClose = true;
  if (tab.reconnectTimer) {
    clearTimeout(tab.reconnectTimer);
    tab.reconnectTimer = null;
  }
  const sid = tab.sid;
  if (tab.ws) {
    const old = tab.ws;
    tab.ws = null;
    old.onmessage = null;
    old.onerror = null;
    old.onclose = null;
    try { old.close(); } catch (e) { /* ignore */ }
  }
  stopRfb(tab);
  try { tab.term.dispose(); } catch (e) { /* ignore */ }
  tab.el.remove();
  tab.guiEl.remove();
  state.tabs.delete(tabId);
  if (sid) {
    api('/api/sessions/close', { method: 'POST', body: { sid } }).catch(() => {});
  }
  if (state.active === tabId) {
    const next = state.tabs.keys().next().value || null;
    state.active = next;
    if (next) showTab(next);
    else {
      $('welcome').classList.remove('hidden');
      renderTabs();
      updateStatus();
      updateModeButton();
    }
  } else {
    renderTabs();
  }
}

// ---- 图形视图（虚拟 X11 显示器，noVNC） ------------------------------------

function stopRfb(tab) {
  if (!tab.rfb) return;
  try { tab.rfb.disconnect(); } catch (e) { /* ignore */ }
  try { tab.rfb = null; } catch (e) { /* ignore */ }
  tab.guiEl.querySelectorAll('canvas').forEach((c) => c.remove());
}

function startRfb(tab) {
  if (!tab.sid || !tab.gui) return;
  if (!window.RFB) {
    alert('noVNC 资源未加载');
    return;
  }
  stopRfb(tab);
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const url = proto + '//' + location.host + '/ws/vnc?sid=' + encodeURIComponent(tab.sid);
  try {
    const rfb = new window.RFB(tab.guiEl, url, {
      scaleViewport: true,
      resizeSession: false,
      viewOnly: false,
      focusOnClick: true,
      clipViewport: true,
      qualityLevel: 6,
      compressionLevel: 6,
    });
    tab.rfb = rfb;
    rfb.addEventListener('disconnect', () => { if (tab.rfb === rfb) tab.rfb = null; });
  } catch (e) {
    alert('图形视图启动失败: ' + e.message);
  }
}

function updateModeButton() {
  const btn = $('btn-mode');
  const t = state.tabs.get(state.active);
  if (!t || !t.gui) { btn.classList.add('hidden'); return; }
  btn.classList.remove('hidden');
  if (t.mode === 'gui') {
    btn.textContent = '终端';
    btn.classList.add('gui-on');
    btn.title = '返回终端（虚拟显示器 DISPLAY=' + (t.display || '') + '）';
  } else {
    btn.textContent = '图形';
    btn.classList.remove('gui-on');
    btn.title = '查看虚拟显示器（DISPLAY=' + (t.display || '') + '）';
  }
}

$('btn-mode').addEventListener('click', () => {
  const t = state.tabs.get(state.active);
  if (!t || !t.gui) return;
  if (t.mode === 'term') {
    t.mode = 'gui';
    t.el.classList.remove('active');
    t.guiEl.classList.add('active');
    startRfb(t);
  } else {
    t.mode = 'term';
    t.guiEl.classList.remove('active');
    t.el.classList.add('active');
    stopRfb(t);
    requestAnimationFrame(() => { try { t.fit.fit(); t.term.focus(); } catch (e) { /* ignore */ } });
  }
  updateModeButton();
});

function renderTabs() {
  const box = $('tabs');
  box.innerHTML = '';
  for (const [id, t] of state.tabs) {
    const d = document.createElement('div');
    let cls = 'tab' + (id === state.active ? ' active' : '');
    if (t.status === 'connecting') cls += ' pending';
    if (t.status === 'error' || t.status === 'closed') cls += ' dead';
    d.className = cls;
    d.innerHTML = '<span class="name">' + esc(t.name) + '</span><span class="x" title="关闭会话">×</span>';
    d.addEventListener('click', (ev) => {
      if (ev.target.closest('.x')) { closeTab(id); return; }
      showTab(id);
    });
    box.appendChild(d);
  }
}

function updateStatus() {
  const t = state.tabs.get(state.active);
  const c = $('st-conn');
  if (!t) {
    c.innerHTML = '<span class="dot"></span>未连接';
    $('st-size').textContent = '';
    return;
  }
  let cls = 'err', label = '已退出';
  if (t.status === 'connected') { cls = 'ok'; label = '已连接'; }
  else if (t.status === 'connecting') { cls = 'wait'; label = '连接中…'; }
  else if (t.status === 'error') { label = '失败: ' + (t.err || ''); }
  else if (t.status === 'closed') { label = '已结束'; }
  c.innerHTML = '<span class="dot ' + cls + '"></span>' + esc(t.name) + ' · ' + esc(label);
  $('st-size').textContent = t.term.cols + '×' + t.term.rows;
}

// ---- 右键：有选区复制，无选区粘贴（Xshell 习惯） ----------------------------

async function copyText(s) {
  try {
    if (navigator.clipboard && window.isSecureContext) { await navigator.clipboard.writeText(s); return true; }
  } catch (e) { /* 走降级 */ }
  const ta = document.createElement('textarea');
  ta.value = s;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
  ta.remove();
  return ok;
}

async function readClipboard() {
  try {
    if (navigator.clipboard && window.isSecureContext) return await navigator.clipboard.readText();
  } catch (e) { /* ignore */ }
  return '';
}

function bindContextMenu(tab) {
  tab.el.addEventListener('contextmenu', async (ev) => {
    ev.preventDefault();
    const term = tab.term;
    if (term.hasSelection()) {
      const ok = await copyText(term.getSelection());
      if (ok) term.clearSelection();
    } else {
      const s = await readClipboard();
      if (s && tab.ws && tab.ws.readyState === WebSocket.OPEN) tab.ws.send(TE.encode(s));
    }
  });
}

// ---- 本机文件面板（与终端会话解耦，按登录用户访问家目录） --------------------

async function loadSftp(path) {
  const q = path || (state.sftp ? state.sftp.path : '');
  try {
    const j = await api('/api/sftp/list?path=' + encodeURIComponent(q || '.'));
    state.sftp = { path: j.path, parent: j.parent, home: j.home, items: j.items };
    state.sftpError = '';
  } catch (e) {
    state.sftpError = e.message;
  }
  if (state.view === 'files') renderSftp();
}

function joinPath(dir, name) {
  return (dir.replace(/\/+$/, '') || '') + '/' + name;
}

function parentOf(p) {
  const parts = p.split('/');
  parts.pop();
  return parts.join('/') || '/';
}

function renderSftp() {
  const ul = $('sftp-list');
  ul.innerHTML = '';
  $('sftp-path').textContent = state.sftp ? (state.sftp.path || '/') : '';
  $('sftp-path').title = state.sftp && state.sftp.home ? ('家目录 ' + state.sftp.home) : '';
  if (state.sftpError) {
    const d = document.createElement('li');
    d.className = 'empty-tip';
    d.textContent = state.sftpError;
    ul.appendChild(d);
    return;
  }
  if (!state.sftp) {
    const d = document.createElement('li');
    d.className = 'empty-tip';
    d.textContent = '正在加载…';
    ul.appendChild(d);
    return;
  }
  if (!state.sftp.items.length) {
    const d = document.createElement('li');
    d.className = 'empty-tip';
    d.textContent = '空目录';
    ul.appendChild(d);
    return;
  }
  const isTouch = window.matchMedia && window.matchMedia('(hover: none)').matches;
  for (const f of state.sftp.items) {
    const full = joinPath(state.sftp.path, f.name);
    const dl = '/api/sftp/download?path=' + encodeURIComponent(full);
    const li = document.createElement('li');
    li.className = f.is_dir ? 'dir' : '';
    li.innerHTML =
      '<span class="ico">' + (f.is_dir ? '📁' : '📄') + '</span>' +
      '<span class="fname" title="' + esc(f.name) + '">' + esc(f.name) + '</span>' +
      '<span class="fsize">' + (f.is_dir ? '' : fmtSize(f.size)) + '</span>' +
      '<span class="facts">' +
      (f.is_dir ? '' : '<a title="下载" href="' + dl + '">⬇</a>') +
      '<button data-act="ren" title="重命名">✎</button>' +
      '<button data-act="del" title="删除">🗑</button></span>';
    if (f.is_dir) {
      li.addEventListener('click', (ev) => {
        if (ev.target.closest('button') || ev.target.closest('.facts')) return;
        loadSftp(full);
      });
    } else {
      li.addEventListener('dblclick', (ev) => {
        if (ev.target.closest('button') || ev.target.closest('.facts')) return;
        window.location.href = dl;
      });
      if (isTouch) {
        li.addEventListener('click', (ev) => {
          if (ev.target.closest('button') || ev.target.closest('.facts')) return;
          window.location.href = dl;
        });
      }
    }
    li.querySelectorAll('button').forEach((b) => b.addEventListener('click', async (ev) => {
      ev.stopPropagation();
      if (b.dataset.act === 'ren') {
        const nn = prompt('新名称', f.name);
        if (!nn || nn === f.name) return;
        try {
          await api('/api/sftp/rename', { method: 'POST', body: { old: full, new: joinPath(parentOf(full), nn) } });
          loadSftp(state.sftp.path);
        } catch (e) { alert('重命名失败: ' + e.message); }
      } else if (b.dataset.act === 'del') {
        const tip = '删除 ' + f.name + ' ？' + (f.is_dir ? '\n（目录会连同里面全部内容一起删除）' : '');
        if (!confirm(tip)) return;
        try {
          await api('/api/sftp/remove', { method: 'POST', body: { path: full } });
          loadSftp(state.sftp.path);
        } catch (e) { alert('删除失败: ' + e.message); }
      }
    }));
    ul.appendChild(li);
  }
}

$('btn-sftp-up').addEventListener('click', () => {
  if (state.sftp) loadSftp(state.sftp.parent || '/');
});
$('btn-sftp-refresh').addEventListener('click', () => {
  loadSftp(state.sftp ? state.sftp.path : '');
});
$('btn-sftp-mkdir').addEventListener('click', async () => {
  if (!state.sftp) return;
  const nn = prompt('新目录名称');
  if (!nn) return;
  try {
    await api('/api/sftp/mkdir', { method: 'POST', body: { path: joinPath(state.sftp.path, nn) } });
    loadSftp(state.sftp.path);
  } catch (e) { alert('新建目录失败: ' + e.message); }
});
$('btn-sftp-upload').addEventListener('click', () => {
  if (!state.sftp) return;
  $('file-input').click();
});
$('file-input').addEventListener('change', async (ev) => {
  const files = Array.from(ev.target.files || []);
  ev.target.value = '';
  if (!state.sftp || !files.length) return;
  for (const f of files) {
    try {
      const fd = new FormData();
      fd.append('file', f, f.name);
      const r = await fetch('/api/sftp/upload?path=' + encodeURIComponent(state.sftp.path), { method: 'POST', body: fd });
      let j = {};
      try { j = await r.json(); } catch (e) { /* ignore */ }
      if (r.status === 401) { showLogin(); return; }
      if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
    } catch (e) { alert('上传 ' + f.name + ' 失败: ' + e.message); }
  }
  loadSftp(state.sftp.path);
});

// ---- 工具栏 / 字号 / 新会话 -------------------------------------------------

$('btn-new').addEventListener('click', () => connectLocal());
$('btn-welcome-new').addEventListener('click', () => connectLocal());

function setFont(delta) {
  state.fontSize = Math.min(28, Math.max(10, state.fontSize + delta));
  for (const t of state.tabs.values()) t.term.options.fontSize = state.fontSize;
  const a = state.tabs.get(state.active);
  if (a && state.view === 'term') requestAnimationFrame(() => { try { a.fit.fit(); } catch (e) { /* ignore */ } });
  updateStatus();
}
$('font-inc').addEventListener('click', () => setFont(1));
$('font-dec').addEventListener('click', () => setFont(-1));

window.addEventListener('resize', () => {
  const t = state.tabs.get(state.active);
  if (t && state.view === 'term') { try { t.fit.fit(); } catch (e) { /* ignore */ } }
});

window.addEventListener('keydown', (ev) => {
  if (ev.ctrlKey && ev.shiftKey && (ev.key === 'T' || ev.key === 't')) { ev.preventDefault(); connectLocal(); }
  if (ev.ctrlKey && (ev.key === '=' || ev.key === '+')) { ev.preventDefault(); setFont(1); }
  if (ev.ctrlKey && ev.key === '-') { ev.preventDefault(); setFont(-1); }
});

window.addEventListener('pagehide', () => {
  state.unloading = true;
  for (const t of state.tabs.values()) {
    if (t.reconnectTimer) { clearTimeout(t.reconnectTimer); t.reconnectTimer = null; }
  }
});
window.addEventListener('pageshow', () => { state.unloading = false; });

boot();
