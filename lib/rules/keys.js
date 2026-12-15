'use strict';
// KEYS rule - puts the school's standard keys (Park, later Lockdown) on every NEC phone.
//
// The Yeastar's NEC template has no key settings at all, so the keys can't come from provisioning.
// On the DT900 a BLF key is an entry in the phone's "Contact List" (web page index.cgi?config=c020000):
//   index (101, 102, ...), name, number, speed dial (= the button number), monitor (0 none, 1 visual, 2 visual+softring)
// The phone's own page saves one entry with a JSON POST to index.cgi:
//   {"name":"Park","contactNo":"6000","index":"101","speed":"3","monitor":"1","image":"/webcgi/userpic.gif","image_name":"101","session_id":"c6f6"}
// This rule logs in (same login as the reboot rule), reads the list, works out what is missing or different
// on the configured buttons, and saves only those entries. The phone's other keys are left alone, unless one
// sits on a button the school standard needs (then it is replaced, and the log says so).
//
// config.json:
//   "keys": { "enabled": true, "auto": false,
//             "entries": [ { "button": 3, "name": "Park", "number": "6000" } ] }
//   auto: true  -> check each phone ~30 s after it boots (re-registers from a new port); otherwise use the admin page
const http = require('http');
const sip = require('../sip');

const PAGE = 'c020000';

function request(method, url, body, timeoutMs = 6000) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const headers = body ? { 'Content-Type': 'application/json; charset=UTF-8', 'X-Requested-With': 'XMLHttpRequest',
                             'Content-Length': Buffer.byteLength(body), Accept: '*/*' } : {};
    const req = http.request({ method, hostname: u.hostname, port: u.port || 80, path: u.pathname + u.search, headers }, (res) => {
      let b = ''; res.setEncoding('utf8');
      res.on('data', c => { b += c; if (b.length > 500000) req.destroy(); });
      res.on('end', () => resolve({ status: res.statusCode, body: b }));
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

const unesc = (s) => String(s).replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&#39;/g, "'").replace(/&amp;/g, '&');

// read the Contact List page into [{index, name, number, speed, monitor}]
function parseContacts(html) {
  const out = [];
  const parts = html.split(/<input type="hidden" value="(\d+)" class="index">/);
  for (let i = 1; i < parts.length; i += 2) {
    const idx = parts[i], row = parts[i + 1];
    // attributes can hold '>' inside single quotes (onkeypress='... >= 48 ...'), so skip quoted parts
    const T = `(?:[^>'"]|'[^']*'|"[^"]*")*?`;
    const val = (cls) => { const m = new RegExp(`<input${T}class="${cls}"${T}value="([^"]*)"|<input${T}value="([^"]*)"${T}class="${cls}"`).exec(row); return m ? unesc(m[1] !== undefined ? m[1] : m[2]) : ''; };
    const mon = /dropdown-toggle monitor[^>]*value="(\d)"/.exec(row);
    out.push({ index: idx, name: val('name'), number: val('number'), speed: val('speedDial'), monitor: mon ? mon[1] : '0' });
  }
  return out;
}

// what has to change so each wanted entry is on its button
function plan(current, wanted) {
  const changes = [];
  const used = new Set(current.map(c => +c.index));
  const taken = new Set();
  for (const w of wanted) {
    const want = { name: String(w.name).slice(0, 24), number: String(w.number), speed: String(w.button), monitor: String(w.monitor == null ? 1 : w.monitor) };
    const same = (c) => c.name === want.name && c.number === want.number && c.speed === want.speed && c.monitor === want.monitor;
    let target = current.find(c => c.speed === want.speed && !taken.has(c.index));
    if (target && same(target)) { taken.add(target.index); continue; }
    if (!target) target = current.find(c => c.number === want.number && !taken.has(c.index) && !wanted.some(o => String(o.button) === c.speed));
    let index, note;
    if (target) {
      index = target.index;
      note = target.speed === want.speed ? (target.number === want.number ? 'update' : `replace "${target.name}" (${target.number})`) : `move from button ${target.speed}`;
    } else {
      let n = 101; while (used.has(n)) n++;
      index = String(n); used.add(n); note = 'add';
    }
    taken.add(index);
    changes.push(Object.assign({ index, note }, want));
  }
  return changes;
}

const body = (e, session) => JSON.stringify({ name: e.name, contactNo: e.number, index: e.index, speed: e.speed, monitor: e.monitor,
  image: '/webcgi/userpic.gif', image_name: e.index, session_id: session });

class KeysRule {
  constructor(mm, cfg = {}, reboot) {
    this.name = 'keys';
    this.mm = mm;
    this.cfg = Object.assign({ auto: false, entries: [] }, cfg);
    this.reboot = reboot;              // shares the phone login (passwords, default-password reset)
    this.ports = new Map();            // phone IP -> source port of its last REGISTER (a change = the phone rebooted)
    this.busy = new Set();
    this.last = new Map();             // phone IP -> result of the last check
  }

  // watch REGISTERs only to notice a phone boot (never consumes)
  phoneRequest(flow, m) {
    if (!this.cfg.auto || m.method !== 'REGISTER' || !m.rinfo) return false;
    const prev = this.ports.get(flow.ip);
    this.ports.set(flow.ip, m.rinfo.port);
    if (prev !== m.rinfo.port) setTimeout(() => this.sync(flow.ip, 'phone boot').catch(() => {}), this.cfg.delayMs || 30000);
    return false;
  }

  async session(ip) {
    if (!this.reboot) throw new Error('needs the reboot rule (phone admin password)');
    const c = this.reboot.creds(ip);
    if (!c.passwords.length) throw new Error('no phone admin password in config');
    const base = `http://${ip}${c.port === 80 ? '' : ':' + c.port}/index.cgi`;
    const s = await this.reboot.login(ip, base, c);
    if (!s) throw new Error('login failed');
    return { base, s };
  }

  async read(ip) {
    const { base, s } = await this.session(ip);
    const r = await request('GET', `${base}?session=${s}&config=${PAGE}`);
    if (r.status !== 200 || !/Contact List/i.test(r.body)) throw new Error(`could not read the Contact List page (HTTP ${r.status})`);
    return { base, s, current: parseContacts(r.body) };
  }

  // dryRun: only report what would change
  async sync(ip, who = 'admin page', dryRun = false) {
    if (this.busy.has(ip)) return { ok: false, error: 'already busy with this phone' };
    this.busy.add(ip);
    const log = this.mm.log;
    try {
      const { base, s, current } = await this.read(ip);
      const changes = plan(current, this.cfg.entries || []);
      if (!changes.length) { log.info(`KEYS: ${ip} already has the standard keys (${who})`); return this.done(ip, { ok: true, current, changes }); }
      if (dryRun) return this.done(ip, { ok: true, current, changes, dryRun: true });
      for (const c of changes) {
        const r = await request('POST', base, body(c, s));
        log.info(`KEYS: ${ip} button ${c.speed} -> "${c.name}" ${c.number} (${c.note}, entry ${c.index}) HTTP ${r.status}`);
        if (r.status !== 200) return this.done(ip, { ok: false, error: `phone answered HTTP ${r.status}`, current, changes });
      }
      const after = parseContacts((await request('GET', `${base}?session=${s}&config=${PAGE}`)).body);
      const left = plan(after, this.cfg.entries || []);
      if (left.length) { log.warn(`KEYS: ${ip} saved, but ${left.length} key(s) still differ - see the admin page`); return this.done(ip, { ok: false, error: 'saved but not all keys took', current: after, changes: left }); }
      log.info(`KEYS: ${ip} standard keys in place (${who})`);
      return this.done(ip, { ok: true, current: after, changes, applied: true });
    } catch (e) {
      log.warn(`KEYS: ${ip} ${e.message}`);
      return this.done(ip, { ok: false, error: e.message });
    } finally { this.busy.delete(ip); }
  }
  done(ip, r) { this.last.set(ip, Object.assign({ at: new Date().toISOString() }, r)); return r; }
}

module.exports = { KeysRule, parseContacts, plan };
