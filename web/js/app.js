'use strict';

const $ = id => document.getElementById(id);
const esc = value => String(value).replace(/[&<>'"]/g, c =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' })[c]);

async function request(url, method = 'GET', body) {
  const response = await fetch(url, {
    method, cache: 'no-store',
    headers: body && { 'Content-Type': 'application/json' },
    body: body && JSON.stringify(body)
  });
  if (!response.ok) {
    if (response.status === 500) throw new Error('无法写入配置文件，请检查目录权限。');
    if (response.status === 400) throw new Error('输入无效，请检查后重试。');
    throw new Error(`请求失败（HTTP ${response.status}）。`);
  }
  return response.json();
}

let view, timer, paused = false, statusRequest = 0;
let processes = [], whitelist = new Set(), editingList = false, listRevision = 0;
let filter = 'all', sortBy = 'connections', ascending = false;
const expanded = new Set();

function navigate() {
  const hash = location.hash.slice(1);
  view = ['processes', 'settings'].includes(hash) ? hash : 'status';
  for (const link of document.querySelectorAll('nav a')) {
    const name = link.hash.slice(1);
    $('view-' + name).hidden = name !== view;
    if (name === view) {
      link.setAttribute('aria-current', 'page');
      document.title = link.textContent + ' · GoPass';
    } else link.removeAttribute('aria-current');
  }
  if (view === 'settings' && !settingsDirty) loadSettings();
  window.scrollTo(0, 0);
  refreshStatus();
}

async function refreshStatus() {
  clearTimeout(timer);
  const id = ++statusRequest;
  if (document.hidden) return;
  const revision = listRevision;
  try {
    const data = await request('/api/status');
    if (id !== statusRequest) return;
    $('version').textContent = data.version || '';
    $('sys-pid').textContent = 'PID ' + data.pid;
    $('cfg-tproxy-port').textContent = data.tproxy_port;
    $('cfg-listen-addr').textContent = data.listen_addr;
    const running = data.status === 'running' && data.interceptor === 'running';
    $('engine-status').className = running ? 'running' : 'offline';
    $('engine-status').textContent = running ? '运行中' : data.interceptor === 'error' ? '拦截异常' : '已停止';
    $('status-error').hidden = running;
    $('status-error-text').textContent = data.interceptor_msg || '代理未启动，请检查 GoPass 控制台。';
    $('updated').textContent = '更新于 ' + new Date().toLocaleTimeString('zh-CN', { hour12: false });

    processes = data.processes || [];
    const keys = new Set(processes.map(rowKey));
    for (const key of expanded) if (!keys.has(key)) expanded.delete(key);
    $('all-connections').textContent = data.proxy_connections + data.direct_connections;
    $('all-programs').textContent = new Set(processes.map(p => p.pid)).size + ' 个进程';
    for (const mode of ['proxy', 'direct']) {
      $(mode + '-connections').textContent = data[mode + '_connections'];
      $(mode + '-programs').textContent = data[mode + '_programs'] + ' 个进程';
    }
    // 轮询可能在白名单写入前发起、写入后才返回。
    if (!editingList && revision === listRevision) setWhitelist(data.process_whitelist);
    renderStatuses();
  } catch {
    if (id !== statusRequest) return;
    $('engine-status').className = 'offline';
    $('engine-status').textContent = '未连接';
    $('status-error').hidden = false;
    $('status-error-text').textContent = '无法更新状态，请确认 GoPass 正在运行。';
    if (!$('updated').textContent) {
      $('status-empty').textContent = '连接信息暂时不可用';
      $('process-empty').textContent = '白名单暂时不可用';
    }
  } finally {
    if (id === statusRequest && view === 'status' && !paused && !document.hidden) {
      timer = setTimeout(refreshStatus, 3000);
    }
  }
}

$('retry-status').addEventListener('click', refreshStatus);
$('poll-toggle').addEventListener('click', () => {
  paused = !paused;
  $('poll-toggle').querySelector('use').setAttribute('href', paused ? '#play' : '#pause');
  $('poll-toggle').querySelector('span').textContent = paused ? '恢复刷新' : '暂停刷新';
  if (paused) {
    clearTimeout(timer);
    statusRequest++;
  } else refreshStatus();
});

for (const button of document.querySelectorAll('[data-filter]')) {
  button.addEventListener('click', () => {
    filter = button.dataset.filter;
    renderStatuses();
  });
}
$('status-search').addEventListener('input', renderStatuses);
for (const button of document.querySelectorAll('[data-sort]')) {
  button.addEventListener('click', () => {
    const key = button.dataset.sort;
    ascending = key === sortBy ? !ascending : key !== 'connections';
    sortBy = key;
    renderStatuses();
  });
}

function compareRows(a, b) {
  const diff = sortBy === 'process'
    ? a.process.localeCompare(b.process, 'zh-CN')
    : a[sortBy] - b[sortBy];
  return (ascending ? diff : -diff) || a.pid - b.pid || a.status.localeCompare(b.status);
}

function listButton(name) {
  const added = whitelist.has(name.toLowerCase());
  return `<button data-process="${esc(name)}" class="${added ? 'remove' : 'add'}"
    ${editingList ? 'disabled' : ''}>${added ? '移出白名单' : '加入白名单'}</button>`;
}

function rowKey(row) {
  return Number(row.pid) + '-' + (row.status === 'proxy' ? 'proxy' : 'direct');
}

function statusRow(row, term) {
  const key = rowKey(row);
  const open = expanded.has(key);
  const targets = row.targets || [];
  const first = targets.find(t => t.includes(term)) || targets[0] || '–';
  const toggle = targets.length > 1
    ? `<button class="more" data-targets="${key}" aria-expanded="${open}" aria-label="${open ? '收起' : '展开'}目标地址">${open ? '收起' : '+' + (targets.length - 1)}</button>`
    : '';
  return `<tr id="row-${key}">
    <td><strong>${esc(row.process)}</strong></td>
    <td class="pid">${esc(row.pid)}</td>
    <td><span class="state ${row.status === 'proxy' ? 'proxy' : 'direct'}">${row.status === 'proxy' ? '代理' : '直连'}</span></td>
    <td class="count">${esc(row.connections)}</td>
    <td class="targets"><code>${open ? targets.map(esc).join('<br>') : esc(first)}</code>${toggle}</td>
    <td>${listButton(row.process)}</td>
  </tr>`;
}

let lastRows;
function renderStatuses() {
  for (const button of document.querySelectorAll('[data-filter]')) {
    button.setAttribute('aria-pressed', button.dataset.filter === filter);
  }
  for (const button of document.querySelectorAll('[data-sort]')) {
    const order = ascending ? 'ascending' : 'descending';
    button.parentElement.setAttribute('aria-sort', button.dataset.sort === sortBy ? order : 'none');
  }

  const term = $('status-search').value.trim().toLowerCase();
  const rows = processes.filter(p => (filter === 'all' || p.status === filter) &&
    (!term || p.process.toLowerCase().includes(term) || String(p.pid).includes(term) ||
      p.targets?.some(t => t.includes(term))));
  const html = rows.sort(compareRows).map(p => statusRow(p, term)).join('');
  if (html !== lastRows) {
    const body = $('process-status-list');
    const focus = document.activeElement;
    const row = focus.closest('#process-status-list tr');
    body.innerHTML = html;
    lastRows = html;
    if (row) $(row.id)?.querySelector(focus.matches('.more') ? '.more' : '[data-process]')?.focus({ preventScroll: true });
  }
  $('status-empty').hidden = rows.length > 0;
  $('status-empty').textContent = term ? '没有匹配的连接，请更换关键词或筛选条件。'
    : filter === 'all' ? '当前没有活动的 IPv4 TCP 连接。'
    : filter === 'proxy' ? '当前没有代理连接。加入白名单后，请让程序重新建立连接。' : '当前没有直连连接。';
}

$('process-status-list').addEventListener('click', event => {
  const key = event.target.closest('[data-targets]')?.dataset.targets;
  if (!key) return;
  if (expanded.has(key)) expanded.delete(key);
  else expanded.add(key);
  renderStatuses();
});

let noticeTimer, undoChange;
$('undo').addEventListener('click', () => undoChange?.());
function notify(message, undo) {
  clearTimeout(noticeTimer);
  $('notice').querySelector('span').textContent = message;
  $('undo').hidden = !undo;
  undoChange = undo;
  $('notice').hidden = false;
  noticeTimer = setTimeout(() => { $('notice').hidden = true; }, 6500);
}
$('dismiss').addEventListener('click', () => { $('notice').hidden = true; });

function setWhitelist(list) {
  whitelist = new Set((list || []).map(p => p.trim().toLowerCase()).filter(Boolean));
  $('whitelist-count').textContent = whitelist.size;
  $('process-empty').hidden = whitelist.size !== 0;
  $('process-empty').textContent = '白名单为空，当前不会代理新连接。';
  if (view === 'processes') {
    $('process-list').innerHTML = [...whitelist].sort().map(name =>
      `<div class="process-item"><strong>${esc(name)}</strong>${listButton(name)}</div>`).join('');
  }
}

async function changeProcess(name, add) {
  if (editingList) return false;
  editingList = true;
  $('notice').hidden = true;
  $('process-error').hidden = true;
  const controls = '#add-form button, #process-input, [data-process]';
  document.querySelectorAll(controls).forEach(el => { el.disabled = true; });
  try {
    const data = await request('/api/process-whitelist', add ? 'POST' : 'DELETE', { process: name });
    listRevision++;
    setWhitelist(data.processes);
    notify(name + (add ? ' 已加入白名单，仅对新连接生效。' : ' 已移出白名单，仅对新连接生效。'),
      () => changeProcess(name, !add));
    return true;
  } catch (error) {
    notify('白名单更新失败。' + error.message);
    return false;
  } finally {
    editingList = false;
    document.querySelectorAll(controls).forEach(el => { el.disabled = false; });
    renderStatuses();
  }
}

document.addEventListener('click', event => {
  const name = event.target.closest('[data-process]')?.dataset.process;
  if (name) changeProcess(name, !whitelist.has(name.toLowerCase()));
});

$('browse').addEventListener('click', () => $('process-file').click());
$('process-file').addEventListener('change', event => {
  const file = event.target.files[0];
  if (file) {
    $('process-input').value = file.name;
    $('process-error').hidden = true;
    $('add-process-btn').focus();
  }
  event.target.value = '';
});
$('process-input').addEventListener('input', () => { $('process-error').hidden = true; });
$('add-form').addEventListener('submit', async event => {
  event.preventDefault();
  const input = $('process-input');
  const name = input.value.trim().replace(/^"(.*)"$/, '$1').split(/[\\/]/).pop().trim();
  if (!name || /[<>:"|?*]/.test(name) || name.endsWith('.') || whitelist.has(name.toLowerCase())) {
    $('process-error').textContent = whitelist.has(name.toLowerCase())
      ? name + ' 已在白名单中。' : '请输入有效的程序文件名，例如 chrome.exe。';
    $('process-error').hidden = false;
    input.select();
    return;
  }
  if (await changeProcess(name, true)) input.value = '';
  input.focus();
});

const settingsForm = $('settings-form');
const fields = settingsForm.querySelector('fieldset');
let settingsDirty = false, saving = false, loading = false;

async function loadSettings() {
  if (loading || saving) return;
  loading = true;
  fields.disabled = true;
  $('settings-error').hidden = true;
  $('settings-save-msg').textContent = '正在加载…';
  try {
    const data = await request('/api/upstream');
    $('upstream-type').value = data.type;
    $('upstream-addr').value = data.address;
    $('upstream-port').value = data.port;
    const buffers = $('relay-buffer-size');
    buffers.value = String(data.buffer_size);
    if (!buffers.value) {
      // 保留手动配置的非预设大小，避免仅改代理时意外重置。
      buffers.add(new Option(data.buffer_size + ' 字节', data.buffer_size, false, true));
    }
    fields.disabled = false;
    $('settings-save-msg').textContent = '';
    $('save-settings-btn').disabled = true;
  } catch {
    $('settings-save-msg').textContent = '';
    $('settings-error').querySelector('span').textContent = '读取设置失败，请确认 GoPass 正在运行。';
    $('settings-error').hidden = false;
  } finally {
    loading = false;
  }
}
$('retry-settings').addEventListener('click', loadSettings);
settingsForm.addEventListener('input', () => {
  settingsDirty = true;
  $('settings-save-msg').textContent = '有未保存的更改';
  $('settings-error').hidden = true;
  $('save-settings-btn').disabled = false;
});

function splitAddress() {
  const input = $('upstream-addr');
  const value = input.value.trim();
  const parts = value.match(/^(?:(socks5|http):\/\/)?(\[[\da-f:.]+\]|[^\s:/@?#]+)(?::(\d+))?\/?$/i);
  if (!parts) return;
  if (parts[1]) $('upstream-type').value = parts[1].toLowerCase();
  input.value = parts[2].replace(/^\[|\]$/g, '');
  if (parts[3]) $('upstream-port').value = parts[3];
}
$('upstream-addr').addEventListener('change', splitAddress);
settingsForm.addEventListener('submit', async event => {
  event.preventDefault();
  if (saving || !settingsDirty) return;
  splitAddress();
  if (!settingsForm.reportValidity()) return;
  const data = {
    type: $('upstream-type').value, address: $('upstream-addr').value.trim(),
    port: Number($('upstream-port').value), buffer_size: Number($('relay-buffer-size').value)
  };
  saving = true;
  fields.disabled = true;
  $('settings-save-msg').textContent = '保存中…';
  $('settings-error').hidden = true;
  try {
    await request('/api/upstream', 'POST', data);
    settingsDirty = false;
    $('save-settings-btn').disabled = true;
    $('settings-save-msg').textContent = '已保存，新连接将使用此设置。';
  } catch (error) {
    $('settings-save-msg').textContent = '';
    $('settings-error').querySelector('span').textContent = '保存失败。' + error.message;
    $('settings-error').hidden = false;
  } finally {
    saving = false;
    fields.disabled = false;
  }
});

window.addEventListener('hashchange', navigate);
document.addEventListener('visibilitychange', () => {
  if ((view === 'status' && !paused) || !$('updated').textContent) refreshStatus();
});
navigate();
