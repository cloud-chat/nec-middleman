'use strict';
// Small admin web page on the middleman (start of the status page).
//   http://<server>:8090/?token=...                      list of NEC phones
//   http://<server>:8090/status?token=...                same, as JSON
//   http://<server>:8090/reboot?ip=192.168.1.50&token=...   reboot one NEC phone
//   http://<server>:8090/log?token=...                   live log in the browser (add &full=1 for full SIP messages)
const http = require('http');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

function localDay(d = new Date()) { return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 10); }
function esc(s) { return String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c])); }

function startAdmin(mm, cfg, rules, logDir) {
  if (!cfg || cfg.enabled === false) return null;
  const port = cfg.port || 8090;
  const token = cfg.token || '';
  const srv = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://x');
    const send = (code, type, body) => { res.writeHead(code, { 'Content-Type': type, 'Cache-Control': 'no-store' }); res.end(body); };
    if (token && u.searchParams.get('token') !== token) return send(403, 'text/plain', 'Forbidden - add ?token=... (see config.json "admin")');
    const t = token ? `&token=${encodeURIComponent(token)}` : '';
    if (u.pathname === '/log/tail') {
      // JSON: lines added to today's log since byte position pos (pos=-1: the last ~200 lines)
      const day = localDay();
      const file = path.join(logDir || 'logs', `sip-${day}.log`);
      const full = u.searchParams.get('full') === '1';
      let pos = +u.searchParams.get('pos');
      if (u.searchParams.get('day') !== day) pos = -1;
      let size = 0; try { size = fs.statSync(file).size; } catch { return send(200, 'application/json', JSON.stringify({ day, pos: 0, lines: [], note: 'no log yet today' })); }
      if (!(pos >= 0) || pos > size) pos = Math.max(0, size - (full ? 400000 : 150000));
      const want = Math.min(size - pos, 2000000);
      const buf = Buffer.alloc(want);
      const fd = fs.openSync(file, 'r'); try { fs.readSync(fd, buf, 0, want, pos); } finally { fs.closeSync(fd); }
      let text = buf.toString('utf8');
      const cut = text.lastIndexOf('\n');
      text = cut >= 0 ? text.slice(0, cut + 1) : '';
      const startedMid = u.searchParams.get('pos') === null || u.searchParams.get('pos') === '-1' || u.searchParams.get('day') !== day;
      let lines = text.split('\n').slice(startedMid && pos > 0 ? 1 : 0, -1);   // a mid-file start may cut the first line
      if (!full) lines = lines.filter(l => !l.startsWith('    |'));
      if (startedMid) lines = lines.slice(-(full ? 2000 : 200));
      return send(200, 'application/json', JSON.stringify({ day, pos: pos + Buffer.byteLength(text, 'utf8'), lines }));
    }
    if (u.pathname === '/log') {
      const full = u.searchParams.get('full') === '1';
      return send(200, 'text/html; charset=utf-8', `<!doctype html><meta name=viewport content="width=device-width"><title>NEC middleman log</title>
<style>body{margin:0;font:13px system-ui,sans-serif;background:#111;color:#ddd}header{position:sticky;top:0;background:#223;padding:8px 12px;display:flex;gap:14px;align-items:center;flex-wrap:wrap}
header a{color:#9cf}#log{font:12px Consolas,Menlo,monospace;white-space:pre;padding:8px 12px}.w{color:#fd5}.e{color:#f77}.i{color:#8e8}.d{color:#888}
input{vertical-align:middle}</style>
<header><b>NEC middleman log</b><span id=st>connecting…</span>
<label><input type=checkbox id=pause> pause</label>
<label><input type=checkbox id=fl ${full ? 'checked' : ''} onchange="location.search='?full='+(this.checked?1:0)+'${t}'"> full SIP messages</label>
<input id=flt placeholder="filter (e.g. 192.168.1.50 or BYE)" size=30>
<a href="/?${t.slice(1)}">phones</a></header><div id=log></div>
<script>
const full=${full ? 1 : 0}, token=${JSON.stringify(token)};
let pos=-1, day='', lines=[], fails=0;
const L=document.getElementById('log'), st=document.getElementById('st'), flt=document.getElementById('flt'), pause=document.getElementById('pause');
const cls=l=>/ ERROR /.test(l)?'e':/ WARN /.test(l)?'w':/ INFO /.test(l)?'i':l.startsWith('    |')?'d':'';
const esc=s=>s.replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
function draw(){const f=flt.value.toLowerCase();const atEnd=innerHeight+scrollY>=document.body.scrollHeight-40;
 L.innerHTML=lines.filter(l=>!f||l.toLowerCase().includes(f)).map(l=>'<span class="'+cls(l)+'">'+esc(l)+'</span>').join('\n');
 if(atEnd)scrollTo(0,document.body.scrollHeight);}
flt.oninput=draw;
async function poll(){
 if(!pause.checked){try{
  const r=await fetch('/log/tail?pos='+pos+'&day='+day+'&full='+full+(token?'&token='+encodeURIComponent(token):''));
  const j=await r.json();
  if(j.day!==day&&day)lines.push('--- '+j.day+' ---');
  day=j.day;pos=j.pos;
  if(j.lines.length){lines=lines.concat(j.lines);if(lines.length>(full?6000:3000))lines=lines.slice(-(full?6000:3000));draw();}
  st.textContent='live - '+day+(j.note?' ('+j.note+')':'');fails=0;
 }catch(e){fails++;st.textContent='middleman not answering'+(fails>2?' - is it running?':'…');}}
 setTimeout(poll,1000);}
poll();
</script>`);
    }
    if (u.pathname === '/status') return send(200, 'application/json', JSON.stringify(mm.status(), null, 2));
    if (u.pathname === '/reboot') {
      const ip = u.searchParams.get('ip');
      if (!ip || !mm.flows.has(ip)) return send(404, 'text/plain', `Unknown NEC phone ${ip || ''}`);
      if (!rules.reboot) return send(400, 'text/plain', 'reboot rule is switched off');
      const r = await rules.reboot.reboot(ip, 'Admin page');
      return send(r.ok ? 200 : 500, 'text/plain', r.ok ? `Rebooting ${ip}` : `Failed: ${r.error}`);
    }
    if (u.pathname === '/keys' || u.pathname === '/keys/apply') {
      if (!rules.keys) return send(400, 'text/plain', 'keys rule is off - add "keys": { "entries": [...] } to config.json');
      const ip = u.searchParams.get('ip') || '';
      const apply = u.pathname === '/keys/apply';
      const r = await rules.keys.sync(ip, 'admin page', !apply);
      const tbl = (list, cols) => `<table><tr>${cols.map(c => `<th>${c[0]}</th>`).join('')}</tr>${(list || []).map(e => `<tr>${cols.map(c => `<td>${esc(e[c[1]])}</td>`).join('')}</tr>`).join('') || `<tr><td colspan=${cols.length}>none</td></tr>`}</table>`;
      const cur = (r.current || []).slice().sort((a, b) => (+a.speed || 999) - (+b.speed || 999));
      return send(200, 'text/html; charset=utf-8', `<!doctype html><meta name=viewport content="width=device-width"><title>Keys</title>
<style>body{font:14px system-ui,sans-serif;margin:16px}table{border-collapse:collapse;margin:6px 0 14px}td,th{border:1px solid #ccc;padding:5px 9px;text-align:left}
.b{display:inline-block;padding:6px 12px;border:1px solid #2a5;border-radius:4px;background:#e8f6ec;color:#000;text-decoration:none}.msg{padding:8px;margin:8px 0;background:${r.ok ? '#eef' : '#fee'}}</style>
<h2>Keys - phone ${esc(ip)}</h2><p><a href="/?${t.slice(1)}">&larr; phones</a></p>
<div class=msg>${r.ok ? (r.applied ? 'Saved - the standard keys are now on the phone.' : r.changes && r.changes.length ? 'Not saved yet - these changes are needed:' : 'The phone already has the standard keys. Nothing to do.') : 'Problem: ' + esc(r.error)}</div>
${r.changes && r.changes.length && !r.applied ? tbl(r.changes, [['Button', 'speed'], ['Name', 'name'], ['Number', 'number'], ['Entry', 'index'], ['What', 'note']]) +
  (r.dryRun ? `<p><a class=b href="/keys/apply?ip=${encodeURIComponent(ip)}${t}" onclick="return confirm('Save these keys on ${esc(ip)}?')">Save to phone</a></p>` : '') : ''}
<h3>On the phone now</h3>${tbl(cur, [['Button', 'speed'], ['Name', 'name'], ['Number', 'number'], ['Monitor', 'monitor'], ['Entry', 'index']])}
<p style="color:#666">Monitor: 0 none, 1 visual, 2 visual + softring. Standard keys come from "keys" in config.json.</p>`);
    }
    if (u.pathname === '/blf/blink') {
      if (!rules.blf) return send(400, 'text/plain', 'blf rule is switched off');
      const ip = u.searchParams.get('ip'), ext = u.searchParams.get('ext');
      const period = Math.max(300, Math.min(5000, +u.searchParams.get('ms') || 1000));
      rules.blf.blink(ip, ext, period, 10).then(r => mm.log.info(`BLF TEST: blink on ${ip} key ${ext} finished - ${r.ok ? r.status : r.error}`));
      res.writeHead(302, { Location: `/blf?ip=${encodeURIComponent(ip)}&ext=${encodeURIComponent(ext)}${t}&msg=${encodeURIComponent(`blinking for 10 s (${period} ms per on/off cycle) - watch the key`)}` });
      return res.end();
    }
    if (u.pathname === '/blf/send' || u.pathname === '/blf/restore') {
      if (!rules.blf) return send(400, 'text/plain', 'blf rule is switched off');
      const ip = u.searchParams.get('ip'), ext = u.searchParams.get('ext');
      const r = u.pathname === '/blf/restore' ? await rules.blf.restore(ip, ext)
        : await rules.blf.inject(ip, ext, u.searchParams.get('status') || 'inuse', u.searchParams.get('sub') || 'onthephone');
      res.writeHead(302, { Location: `/blf?ip=${encodeURIComponent(ip)}&ext=${encodeURIComponent(ext)}${t}&msg=${encodeURIComponent(r.ok ? 'sent - phone answered ' + r.status : 'FAILED: ' + (r.error || r.status))}` });
      return res.end();
    }
    if (u.pathname === '/blf') {
      if (!rules.blf) return send(400, 'text/plain', 'blf rule is switched off');
      const { PRESETS } = require('./rules/blf');
      const ip = u.searchParams.get('ip') || '';
      const sel = u.searchParams.get('ext') || '';
      const msg = u.searchParams.get('msg');
      const keys = rules.blf.list(ip);
      const btn = (ext, st, sub, note) => `<a class=b href="/blf/send?ip=${encodeURIComponent(ip)}&ext=${encodeURIComponent(ext)}&status=${st}&sub=${sub}${t}" title="${esc(note)}">${st} / ${sub}</a>`;
      const rows = keys.map(k => `<tr${k.ext === sel ? ' class=sel' : ''}><td><b>${esc(k.ext)}</b></td><td>${PRESETS.map(p => btn(k.ext, p[0], p[1], p[2])).join(' ')}` +
        ` <a class="b r" href="/blf/restore?ip=${encodeURIComponent(ip)}&ext=${encodeURIComponent(k.ext)}${t}">restore real state</a>` +
        `<br>Blink test (10 s): ` + [[400, 'fast'], [1000, 'normal'], [2000, 'slow']].map(([ms, n]) =>
          `<a class="b r" href="/blf/blink?ip=${encodeURIComponent(ip)}&ext=${encodeURIComponent(k.ext)}&ms=${ms}${t}">${n} (${ms} ms)</a>`).join(' ') +
        `<form action=/blf/send style="display:inline;margin-left:8px"><input type=hidden name=ip value="${esc(ip)}"><input type=hidden name=ext value="${esc(k.ext)}">${token ? `<input type=hidden name=token value="${esc(token)}">` : ''}` +
        `<input name=status placeholder=status size=8><input name=sub placeholder=substatus size=10><button>send</button></form></td></tr>`).join('');
      return send(200, 'text/html; charset=utf-8', `<!doctype html><meta name=viewport content="width=device-width"><title>BLF test</title>
<style>body{font:14px system-ui,sans-serif;margin:16px}table{border-collapse:collapse}td{border:1px solid #ccc;padding:6px 8px;vertical-align:top}
.b{display:inline-block;margin:2px;padding:4px 8px;border:1px solid #888;border-radius:4px;text-decoration:none;color:#000;background:#f4f4f4}.b.r{background:#e6f0ff}
tr.sel td{background:#fffbe0}.msg{padding:8px;background:#eef;margin:8px 0}</style>
<h2>BLF test - phone ${esc(ip)}</h2><p><a href="/?${t.slice(1)}">&larr; phones</a></p>
${msg ? `<div class=msg>${esc(sel)}: ${esc(msg)}</div>` : ''}
<p>Click a state and watch that key's LED on the phone. Note which ones <b>flash</b>. The Yeastar's next real update puts the key back (or use <i>restore</i>).</p>
<table>${rows || '<tr><td>No BLF subscriptions seen for this phone yet - reboot it so it subscribes through the middleman.</td></tr>'}</table>`);
    }
    if (u.pathname === '/') {
      const rows = mm.status().map(p => `<tr><td>${esc(p.ip)}</td><td>${esc(p.user)}</td><td>${esc(p.lastSeen && p.lastSeen.replace('T', ' ').slice(0, 19))}</td>` +
        `<td>${esc(p.upstreamSocket)}</td><td><a href="/reboot?ip=${encodeURIComponent(p.ip)}${t}" onclick="return confirm('Reboot ${esc(p.ip)}?')">Reboot</a>` +
        (rules.keys ? ` &middot; <a href="/keys?ip=${encodeURIComponent(p.ip)}${t}">Keys</a>` : '') +
        (rules.blf ? ` &middot; <a href="/blf?ip=${encodeURIComponent(p.ip)}${t}">BLF test</a>` : '') + `</td></tr>`).join('');
      return send(200, 'text/html; charset=utf-8', `<!doctype html><meta name=viewport content="width=device-width">
<title>NEC middleman</title><style>body{font:14px system-ui,sans-serif;margin:16px}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:6px 10px;text-align:left}</style>
<h2>NEC middleman</h2><p><a href="/log?${t.slice(1)}">Live log</a></p><p>Upstream ${esc(mm.cfg.upstreamHost)} &middot; listening ${esc(mm.adv)}:${esc(mm.cfg.listenPort)} &middot; rules: ${esc(mm.rules.map(r => r.name).join(', '))}</p>
<table><tr><th>Phone IP</th><th>Extension</th><th>Last seen (UTC)</th><th>Upstream socket</th><th></th></tr>${rows || '<tr><td colspan=5>No NEC phones yet</td></tr>'}</table>`);
    }
    send(404, 'text/plain', 'Not found');
  });
  srv.on('error', (e) => mm.log.error(`admin page: ${e.message}`));
  srv.listen(port, cfg.listenIp || '0.0.0.0', () => mm.log.info(`Admin page: http://${mm.adv}:${port}/${token ? '?token=' + token : ''}`));
  return srv;
}

module.exports = { startAdmin };
