'use strict';
// LOCKDOWN rule - the NEC classroom phones' Lockdown and Duress keys, working with the school lockdown relay.
//
// Both keys are BLF keys on numbers nobody dials (default *8801 Lockdown, *8802 Duress). The middleman owns them:
//   * the phone's BLF subscription to those numbers is answered here (never reaches the Yeastar),
//     and the middleman sets the key light itself
//   * pressing either key never rings anything: the call attempt is declined straight away
//
// To the relay, every NEC phone looks like a Yealink classroom phone:
//   * the middleman registers it:  GET <relay>/register?mac=<phone MAC>&ip=<middleman>:<pushPort>/nec/<MAC>
//                                       &ext=<ext>&name=<display name>&pass=<pushPass>&key=<lockdown button>
//   * the relay pushes Yealink XML to https://<middleman>:<pushPort>/nec/<MAC>/servlet?push=xml
//     "Led:LINE5_RED=fastflash" -> the NEC Lockdown key flashes; "Led:LINE5_RED=off" -> off
//   * Duress key pressed -> GET <relay>/duress?mac=<MAC>  (Reception popup + beep); the key shows red for a few seconds
//
// config.json:
//   "lockdown": { "enabled": true, "relay": "http://127.0.0.1:8099",
//                 "lockdownNumber": "*8801", "duressNumber": "*8802", "lockdownButton": 5,
//                 "pushPort": 8443, "pushPass": "<random>", "blinkMs": 1000 }
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execFileSync } = require('child_process');
const sip = require('../sip');
const { xpidf } = require('./blf');

const hasTag = (v) => /;\s*tag=/i.test(v || '');
const userOf = (u) => { const p = sip.parseUri(sip.splitAddr(u || '').uri || u || ''); return p ? decodeURIComponent(p.user || '') : ''; };

function httpGet(url, timeoutMs = 4000) {
  return new Promise((resolve) => {
    const req = http.get(url, (res) => { let b = ''; res.on('data', c => b += c); res.on('end', () => resolve({ status: res.statusCode, body: b })); });
    req.setTimeout(timeoutMs, () => req.destroy(new Error('timeout')));
    req.on('error', (e) => resolve({ status: 0, body: e.message }));
  });
}

// self-signed certificate for the push listener (the relay talks HTTPS with -k, like to a Yealink)
function ensureCert(dir, log) {
  const key = path.join(dir, 'push-key.pem'), cert = path.join(dir, 'push-cert.pem');
  if (fs.existsSync(key) && fs.existsSync(cert)) return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '3650', '-subj', '/CN=nec-middleman',
      '-keyout', key, '-out', cert], { stdio: 'ignore' });
    fs.chmodSync(key, 0o600);
    return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
  } catch (e) {
    log.warn(`LOCKDOWN: could not make a certificate with openssl (${e.message}) - the relay cannot light the Lockdown keys`);
    return null;
  }
}

class LockdownRule {
  constructor(mm, cfg = {}) {
    this.name = 'lockdown';
    this.mm = mm;
    this.cfg = Object.assign({ relay: 'http://127.0.0.1:8099', lockdownNumber: '*8801', duressNumber: '*8802',
      lockdownButton: 5, pushPort: 8443, blinkMs: 1000, duressShowMs: 5000, reRegisterMin: 30 }, cfg);
    if (!this.cfg.pushPass) this.cfg.pushPass = crypto.createHash('sha256').update('nec-mm|' + (mm.cfg.stateFile || '')).digest('hex').slice(0, 16);
    this.subs = new Map();          // Call-ID -> { ip, num, from, to, contact, cseq, expiresAt }
    this.declined = new Set();      // Call-IDs of key presses we declined (their ACKs are ours too)
    this.lit = new Map();           // `${ip}|${num}` -> 'on' | 'blink' | 'off'
    this.blinkTimers = new Map();
    this.ids = new Map();           // relay id -> phone IP
    this.lastReg = new Map();       // phone IP -> time registered with the relay
  }

  isOurs(num) { return num === this.cfg.lockdownNumber || num === this.cfg.duressNumber; }
  idFor(ip) { const i = this.mm.phoneInfo(ip); const id = i.mac || ('NEC-' + ip.replace(/\./g, '-')); this.ids.set(id, ip); return id; }

  start(certDir) {
    const tls = ensureCert(certDir || '.', this.mm.log);
    if (!tls) return;
    this.server = https.createServer(tls, (req, res) => this.onPush(req, res));
    this.server.on('error', (e) => this.mm.log.error(`LOCKDOWN push listener: ${e.message}`));
    this.server.listen(this.cfg.pushPort, '0.0.0.0', () =>
      this.mm.log.info(`LOCKDOWN: relay ${this.cfg.relay}, Lockdown key ${this.cfg.lockdownNumber} (button ${this.cfg.lockdownButton}), Duress key ${this.cfg.duressNumber}, push listener https://${this.mm.adv}:${this.cfg.pushPort}`));
    this.reTimer = setInterval(() => { for (const ip of this.mm.flows.keys()) this.registerWithRelay(ip, 'refresh'); }, this.cfg.reRegisterMin * 60000);
    this.reTimer.unref && this.reTimer.unref();
  }
  stop() { try { this.server && this.server.close(); } catch {} clearInterval(this.reTimer); for (const t of this.blinkTimers.values()) clearInterval(t); }

  // ---------------- relay side ----------------
  async registerWithRelay(ip, why) {
    const info = this.mm.phoneInfo(ip), flow = this.mm.flows.get(ip);
    const ext = info.ext || (flow && flow.user) || '';
    const id = this.idFor(ip);
    const q = new URLSearchParams({ mac: id, ip: `${this.mm.adv}:${this.cfg.pushPort}/nec/${id}`, ext, pass: this.cfg.pushPass, key: String(this.cfg.lockdownButton) });
    if (info.name) q.set('name', info.name);
    const r = await httpGet(`${this.cfg.relay.replace(/\/+$/, '')}/register?${q}`);
    this.lastReg.set(ip, Date.now());
    if (r.status === 200) this.mm.log.info(`LOCKDOWN: ${ip} (${ext}${info.name ? ' ' + info.name : ''}) registered with the relay as ${id} (${why})`);
    else this.mm.log.warn(`LOCKDOWN: could not register ${ip} with the relay at ${this.cfg.relay} (${r.status || r.body})`);
  }

  phoneInfo(ip) { if (this.mm.flows.has(ip)) this.registerWithRelay(ip, 'provisioned'); }

  // relay -> phone: Yealink push XML
  onPush(req, res) {
    const m = /^\/nec\/([^/]+)\/servlet/.exec(req.url || '');
    if (!m) { res.writeHead(404); return res.end(); }
    const auth = req.headers.authorization || '';
    const want = 'Basic ' + Buffer.from(`admin:${this.cfg.pushPass}`).toString('base64');
    if (auth !== want) { res.writeHead(401, { 'WWW-Authenticate': 'Basic realm="nec-middleman"' }); return res.end(); }
    let body = '';
    req.on('data', c => { body += c; if (body.length > 100000) req.destroy(); });
    req.on('end', () => {
      const id = decodeURIComponent(m[1]), ip = this.ids.get(id) || this.findIp(id);
      res.writeHead(200, { 'Content-Type': 'text/xml' }); res.end('<YealinkIPPhoneExecute/>');
      if (!ip) return this.mm.log.warn(`LOCKDOWN: relay pushed to ${id}, which is not a phone here`);
      const leds = [...body.matchAll(/Led:LINE(\d+)_RED=([a-z]+)/gi)];
      for (const [, , val] of leds) {
        const on = val.toLowerCase() !== 'off';
        this.mm.log.info(`LOCKDOWN: relay -> ${ip} Lockdown key ${on ? 'FLASHING (lockdown on)' : 'off (cleared)'}`);
        this.setLight(ip, this.cfg.lockdownNumber, on ? 'blink' : 'off');
      }
      const title = /<Title>([^<]*)<\/Title>/.exec(body);
      if (title) this.mm.log.info(`LOCKDOWN: relay message for ${ip}: "${title[1]}" (the NEC has no screen pop-up - key light only)`);
    });
  }
  findIp(id) { for (const ip of this.mm.flows.keys()) if (this.idFor(ip) === id) return ip; return null; }

  async duress(ip) {
    const id = this.idFor(ip);
    this.mm.log.warn(`LOCKDOWN: DURESS pressed on ${ip} (${id}) - telling the relay`);
    const r = await httpGet(`${this.cfg.relay.replace(/\/+$/, '')}/duress?mac=${encodeURIComponent(id)}`);
    if (r.status === 200) { this.setLight(ip, this.cfg.duressNumber, 'on'); setTimeout(() => this.setLight(ip, this.cfg.duressNumber, 'off'), this.cfg.duressShowMs); }
    else {
      this.mm.log.error(`LOCKDOWN: DURESS from ${ip} NOT delivered - relay answered ${r.status || r.body}`);
      this.setLight(ip, this.cfg.duressNumber, 'blink'); setTimeout(() => this.setLight(ip, this.cfg.duressNumber, 'off'), this.cfg.duressShowMs);
    }
  }

  // ---------------- key lights ----------------
  setLight(ip, num, mode) {
    const k = `${ip}|${num}`;
    this.lit.set(k, mode);
    clearInterval(this.blinkTimers.get(k)); this.blinkTimers.delete(k);
    if (mode === 'blink') {
      let on = true;
      this.notifyAll(ip, num, true);
      this.blinkTimers.set(k, setInterval(() => { on = !on; this.notifyAll(ip, num, on); }, Math.max(150, this.cfg.blinkMs / 2)));
    } else this.notifyAll(ip, num, mode === 'on');
  }
  notifyAll(ip, num, red) { for (const [cid, s] of this.subs) if (s.ip === ip && s.num === num) this.notify(cid, s, red); }

  notify(cid, s, red, terminated) {
    const flow = this.mm.flows.get(s.ip);
    if (!flow) return;
    const left = Math.max(0, Math.round((s.expiresAt - Date.now()) / 1000));
    const m = { isResponse: false, method: 'NOTIFY', uri: s.contact, body: xpidf(s.num, `<${sip.splitAddr(s.to).uri}>`, red ? 'inuse' : 'open', red ? 'onthephone' : 'online'), headers: [
      { name: 'From', value: s.to }, { name: 'To', value: s.from }, { name: 'Call-ID', value: cid },
      { name: 'CSeq', value: `${s.cseq++} NOTIFY` }, { name: 'Max-Forwards', value: '70' },
      { name: 'Contact', value: `<sip:${s.num}@${this.mm.adv}:${this.mm.cfg.listenPort}>` },
      { name: 'Event', value: 'presence' },
      { name: 'Subscription-State', value: terminated ? 'terminated;reason=timeout' : `active;expires=${left}` },
      { name: 'Content-Type', value: 'application/xpidf+xml' } ] };
    this.mm.sendLocal(flow, m, false);
  }

  // ---------------- phone side ----------------
  phoneRequest(flow, m) {
    const method = m.method;
    const cid = sip.get(m, 'call-id');
    if (method === 'REGISTER') {
      const last = this.lastReg.get(flow.ip) || 0;
      if (Date.now() - last > this.cfg.reRegisterMin * 60000) setTimeout(() => this.registerWithRelay(flow.ip, 'phone registered'), 1000);
      return false;
    }
    if (method === 'ACK' && this.declined.has(cid)) return true;
    const num = userOf(m.uri) || userOf(sip.get(m, 'to'));
    if (method === 'SUBSCRIBE' && (this.isOurs(num) || this.subs.has(cid))) return this.subscribe(flow, m, cid, num), true;
    if (method === 'INVITE' && this.isOurs(num) && !hasTag(sip.get(m, 'to'))) {
      this.declined.add(cid); setTimeout(() => this.declined.delete(cid), 60000);
      this.mm.respondPhone(flow, m, 603, 'Decline', { toTag: crypto.randomBytes(4).toString('hex') });
      if (num === this.cfg.duressNumber) this.duress(flow.ip);
      else this.mm.log.info(`LOCKDOWN: ${flow.ip} pressed the Lockdown key (indicator only - nothing sent)`);
      return true;
    }
    if (method === 'CANCEL' && this.declined.has(cid)) { this.mm.respondPhone(flow, m, 200, 'OK'); return true; }
    return false;
  }

  subscribe(flow, m, cid, num) {
    const exp = parseInt(sip.get(m, 'expires') || '3600', 10);
    let s = this.subs.get(cid);
    if (!s && hasTag(sip.get(m, 'to'))) { this.mm.respondPhone(flow, m, 481, 'Subscription Does Not Exist'); return; }   // e.g. after a restart: phone subscribes again
    if (!s) {
      s = { ip: flow.ip, num, from: sip.get(m, 'from'), to: `${sip.get(m, 'to')};tag=${crypto.randomBytes(4).toString('hex')}`, cseq: 1 };
      this.subs.set(cid, s);
      this.mm.log.info(`LOCKDOWN: ${flow.ip} watches its ${num === this.cfg.duressNumber ? 'Duress' : 'Lockdown'} key (${num}) - answered by the middleman`);
    }
    const c = sip.get(m, 'contact');
    if (c) s.contact = sip.splitAddr(c).uri;
    if (!s.contact) s.contact = flow.contactUri;
    const grant = exp === 0 ? 0 : Math.min(exp, 600);
    s.expiresAt = Date.now() + grant * 1000;
    const toTag = /;\s*tag=([^;>\s]+)/.exec(s.to)[1];
    this.mm.respondPhone(flow, m, 200, 'OK', { toTag, headers: [{ name: 'Expires', value: String(grant) },
      { name: 'Contact', value: `<sip:${num}@${this.mm.adv}:${this.mm.cfg.listenPort}>` }] });
    const mode = this.lit.get(`${flow.ip}|${num}`) || 'off';
    if (grant === 0) { this.notify(cid, s, false, true); this.subs.delete(cid); return; }
    this.notify(cid, s, mode !== 'off');
  }
}

module.exports = { LockdownRule };
