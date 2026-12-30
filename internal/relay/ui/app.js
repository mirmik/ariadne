'use strict';
const byId = id => document.getElementById(id);
const svgNS = 'http://www.w3.org/2000/svg';
const threads = document.querySelector('.threads');
for (let i = 0; i < 21; i++) {
  const path = document.createElementNS(svgNS, 'path');
  path.setAttribute('d', `M${235+i*8} -15 C${405+i*4} 64 ${212+i*10} ${116+i*6} 500 ${193+i*7}`);
  threads.append(path);
}
function element(tag, cls, text) {
  const el = document.createElement(tag);
  el.className = cls;
  if (text !== undefined) el.textContent = text;
  return el;
}
function icon(name) {
  const svg = document.createElementNS(svgNS, 'svg');
  const use = document.createElementNS(svgNS, 'use');
  use.setAttribute('href', '#' + name);
  svg.setAttribute('aria-hidden', 'true');
  svg.append(use);
  return svg;
}
let toast;
function notify(text) {
  clearTimeout(toast);
  byId('notice').textContent = text;
  byId('notice').hidden = false;
  toast = setTimeout(() => byId('notice').hidden = true, 4000);
}
async function copy(value) {
  try {
    await navigator.clipboard.writeText(value);
    notify('Скопировано');
  } catch {
    window.prompt('Скопируйте текст вручную', value);
  }
}
let code = '', until = 0, endpoints = [], selected = 0;
let online = false, generating = false, refreshing = false;
function command() {
  const target = endpoints[selected];
  if (!target) return;
  byId('command').replaceChildren(
    './ariadne-connector ',
    element('span', 'arg', '--relay ' + target.address), ' ',
    element('span', 'arg', '--pairing-code ' + (code || 'XXXXXXXX'))
  );
  byId('copyCommand').disabled = !code || !online || generating;
  byId('hint').textContent = code ? 'Запустите на новом устройстве. Для повторного входа уберите --pairing-code и сам код.' :
    'Создайте код, чтобы подставить его в команду.';
}
function drawCode() {
  const digits = byId('digits');
  digits.classList.toggle('empty', !code);
  digits.replaceChildren(...(code || '––––––––').match(/.{4}/g).map(group => element('span', '', group)));
  byId('copyCode').hidden = !code;
  byId('copyCode').disabled = generating || !online;
  byId('generate').disabled = generating || !online;
  byId('generate').querySelector('span').textContent = generating ? 'Создаём…' : code ? 'Новый код' : 'Создать код';
  command();
}
function tick() {
  if (!code) return;
  const seconds = Math.ceil((until - Date.now()) / 1000);
  if (seconds <= 0) {
    code = activeExpiry = ownExpiry = '';
    byId('timer').textContent = 'Срок действия истёк';
    drawCode();
    return;
  }
  byId('timer').textContent = 'Осталось ' + Math.floor(seconds/60) + ':' + String(seconds%60).padStart(2,'0') + ' · Попыток: ' + attempts;
}
byId('generate').onclick = async () => {
  tick();
  if (generating || !online || (activeExpiry && !confirm('Создать новый код? Предыдущий перестанет действовать.'))) return;
  generating = true;
  revision++;
  code = '';
  byId('timer').textContent = 'Запрашиваем код у сервера…';
  drawCode();
  try {
    const res = await fetch('api/pair', {method:'POST', headers:{'X-Ariadne-Action':'pair'}, redirect:'error'});
    if (!res.ok) throw Error();
    const data = await res.json();
    const ttl = Date.parse(data.expires_at) - Date.parse(res.headers.get('Date'));
    if (!/^\d{8}$/.test(data.code) || !(ttl > 0)) throw Error();
    code = data.code;
    until = Date.now() + ttl;
    ownExpiry = activeExpiry = data.expires_at;
    attempts = data.remaining_attempts;
    tick();
  } catch {
    byId('timer').textContent = 'Не удалось получить код. Повторите запрос.';
  } finally {
    generating = false;
    revision++;
    drawCode();
    refresh();
  }
};
byId('copyCode').onclick = () => { tick(); if (code) copy(code); };
byId('copyCommand').onclick = () => {
  tick();
  if (code) copy(byId('command').textContent.replace(/\s+/g,' '));
};
function networks(items) {
  if (JSON.stringify(items) === JSON.stringify(endpoints)) return;
  endpoints = items;
  selected = 0;
  byId('networks').replaceChildren(...items.map((item, index) => {
    const b = element('button','',item.name);
    b.setAttribute('aria-pressed',String(index === selected));
    b.onclick = () => {
      selected = index;
      for (const other of byId('networks').children) other.setAttribute('aria-pressed',String(other===b));
      command();
    };
    return b;
  }));
}
function device(n) {
  const row = element('div','device');
  const badge = element('div','icon');
  badge.append(icon(n.platform.startsWith('android/') ? 'phone' : 'computer'));
  const identity = element('div','identity');
  const name = element('div','name',n.alias || 'Без имени');
  if (!n.claimed) name.append(element('small','','Имя не подтверждено'));
  const id = element('div','id');
  const button = element('button','copyID');
  button.title = 'Скопировать ID';
  button.setAttribute('aria-label', button.title);
  button.append(icon('copy'));
  button.onclick = () => copy(n.id);
  id.append(element('span','',n.id),button);
  identity.append(name,id);
  const platform = element('div','meta',n.platform);
  platform.append(element('small','',n.version || 'Версия неизвестна'));
  const connected = element('div','meta',new Date(n.connected).toLocaleString('ru-RU',{dateStyle:'short',timeStyle:'short'}));
  connected.append(element('small','','Время подключения'));
  row.append(badge,identity,platform,connected);
  return row;
}
let lastList, activeExpiry = '', ownExpiry = '', attempts = 0, revision = 0;
async function refresh() {
  if (refreshing) return;
  const started = revision;
  refreshing = true;
  byId('refresh').disabled = true;
  const health = byId('health');
  try {
    const res = await fetch('api/status',{cache:'no-store',redirect:'error',signal:AbortSignal.timeout(9000)});
    if (!res.ok) throw Error();
    const data = await res.json();
    networks(data.endpoints);
    if (!generating && started === revision) {
      const wasActive = activeExpiry;
      activeExpiry = data.remaining_attempts ? data.expires_at : '';
      if (code && ownExpiry === activeExpiry) {
        attempts = data.remaining_attempts;
        until = Date.now() + Date.parse(activeExpiry) - Date.parse(data.now);
        tick();
      } else if (activeExpiry || wasActive || code) {
        code = ownExpiry = '';
        byId('timer').textContent = activeExpiry ?
          'Уже выдан код. Новый заменит его.' : 'Код больше не действует';
      }
    }
    if (JSON.stringify(data.nodes)!==lastList) {
      const rows = data.nodes.map(device);
      byId('count').textContent = rows.length;
      byId('list').replaceChildren(...(rows.length ? rows : [element('div','emptyList','Нет подключённых устройств')]));
      lastList = JSON.stringify(data.nodes);
    }
    byId('updated').textContent = 'Обновлено в ' + new Date().toLocaleTimeString('ru-RU');
    health.textContent = 'Сервер доступен';
    health.className = 'ok';
    online = true;
  } catch {
    online = false;
    lastList = undefined;
    health.textContent = 'Нет связи';
    health.className = 'off';
    byId('updated').textContent = 'Повторить';
    byId('count').textContent = '—';
    byId('list').replaceChildren(element('div','emptyList','Сервер недоступен. Проверьте подключение и обновите список.'));
  } finally {
    refreshing = false;
    byId('refresh').disabled = false;
    drawCode();
  }
}
byId('refresh').onclick = refresh;
window.addEventListener('pagehide', () => {
  code = '';
  byId('timer').textContent = 'Для первого подключения к серверу';
  drawCode();
});
document.addEventListener('visibilitychange', () => { if (!document.hidden) {tick(); refresh();} });
setInterval(tick, 1000);
let checks = 0;
setInterval(() => { if (!document.hidden && (++checks % 5 === 0 || activeExpiry)) refresh(); }, 3000);
drawCode();
refresh();
