'use strict';
// NEC middleman - step 1: transparent SIP proxy (UDP).
//
//   NEC phone  --(LAN, UDP 5080)-->  middleman  --(one UDP socket per phone)-->  upstream
//                                                                    (Yeastar RAS SBC, or the on-site proxy)
//
// What it does in this version (no NEC fixes yet - those become rules on top of this):
//  * Every phone gets its own upstream socket, kept by phone IP. After a phone reboots (new random
//    source port) the Yeastar still sees the SAME address, so old subscriptions are not left behind.
//  * Adds / removes its own Via so every response comes back through the middleman.
//  * Rewrites Contact headers both ways, so all in-dialog requests (BYE, re-INVITE, ACK, NOTIFY
//    refreshes) also go through the middleman, in both directions.
//  * Optional domain rewrite: if the phone's only "server" setting has to be the middleman's IP,
//    the middleman swaps that IP for the real SIP domain (e.g. xxx.ras.yeastar.com) and back.
//  * Leaves SDP / audio alone - media still flows phone <-> Yeastar directly.

const dgram = require('dgram');
const dns = require('dns').promises;
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const os = require('os');
const sip = require('./sip');

const BR = 'z9hG4bK-nec';        // prefix of every branch the middleman creates
const TOKEN = 'mm.';             // user-part prefix of Contacts the middleman hands to the phone
const MAX_TOKENS = 5000;

const BRL = BR + 'L';            // branch prefix of requests the middleman sends itself (Local)

const hash = (s, n = 16) => crypto.createHash('sha1').update(String(s)).digest('hex').slice(0, n);
const hasTag = (v) => /;\s*tag=/i.test(v || '');
const clone = (m) => ({ ...m, headers: m.headers.map(h => ({ ...h })) });
const cseqNum = (m) => parseInt((sip.get(m, 'cseq') || '0').trim(), 10) || 0;
const short = (callId) => String(callId).slice(0, 12);

function autoIp() {
  for (const list of Object.values(os.networkInterfaces()))
    for (const a of list || []) if (a.family === 'IPv4' && !a.internal) return a.address;
  return '127.0.0.1';
}

function bindSocket(port, ip) {
  return new Promise((resolve, reject) => {
    const s = dgram.createSocket('udp4');
    const onErr = (e) => { s.close(); reject(e); };
    s.once('error', onErr);
    s.bind(port || 0, ip, () => { s.removeListener('error', onErr); resolve(s); });
  });
}

function summary(m) {
  if (m.isResponse) return `${m.status} ${m.reason}  (${sip.get(m, 'cseq') || ''})`;
  const ev = sip.get(m, 'event');
  return `${m.method} ${m.uri}${ev ? '  [' + ev + ']' : ''}`;
}

class Middleman {
  constructor(cfg, log) {
    this.cfg = Object.assign({
      listenIp: '0.0.0.0', listenPort: 5080, advertiseIp: 'auto',
      upstreamHost: '', upstreamPort: 5060, resolveEverySec: 300,
      domainRewrite: { enabled: false, upstreamDomain: '' },
      stateFile: 'state.json',
    }, cfg);
    this.adv = this.cfg.advertiseIp === 'auto' ? autoIp() : this.cfg.advertiseIp;
    // onsite-proxy mode: the Yeastar onsite proxy is on this same machine
    this.sameHostAsUpstream = ['127.0.0.1', 'localhost', String(this.adv).toLowerCase()].includes(String(this.cfg.upstreamHost).toLowerCase());
    // calls that ended before they were answered (Call-ID -> time) - see the BYE check in onPhone
    this.unanswered = new Map();
    this.answered = new Map();
    // Domain rewrite is automatic per phone: a phone whose SIP domain is the middleman's IP gets it
    // swapped for the real domain (and back); a phone already using the real domain (outbound proxy
    // setup) is left alone. "enabled": false switches it off completely.
    const dr = this.cfg.domainRewrite || {};
    this.dr = dr.enabled === false ? null : String(dr.upstreamDomain || this.cfg.upstreamHost || '').toLowerCase() || null;
    this.log = log;
    this.flows = new Map();      // phone IP -> flow
    this.pending = new Map();    // phone IP -> Promise<flow> while its socket is being opened
    this.state = { flows: {}, tokens: {}, targets: {} };
    this.timers = [];
    this.rules = [];             // NEC fixes (lib/rules/*), each may handle a message before normal proxying
    this.dialogs = new Map();    // Call-ID -> what we know about that call (see track*)
    this.local = new Map();      // branch -> pending request the middleman sent itself
  }

  addRule(rule) { this.rules.push(rule); this.log.info(`Rule loaded: ${rule.name}`); }

  // ---------------- lifecycle ----------------
  async start() {
    if (!this.cfg.upstreamHost) throw new Error('upstreamHost is not set in config.json');
    this.loadState();
    await this.resolveUpstream();
    this.timers.push(setInterval(() => this.resolveUpstream().catch(() => {}), this.cfg.resolveEverySec * 1000));
    this.sock = await bindSocket(this.cfg.listenPort, this.cfg.listenIp);
    this.sock.on('message', (b, r) => this.onPhone(b, r).catch(e => this.log.error(`phone message: ${e.stack || e}`)));
    this.sock.on('error', (e) => this.log.error(`listen socket: ${e.message}`));
    this.log.info(`NEC middleman listening on ${this.cfg.listenIp}:${this.cfg.listenPort} (advertised as ${this.adv}:${this.cfg.listenPort})`);
    this.log.info(`Upstream: ${this.cfg.upstreamHost}:${this.cfg.upstreamPort} -> ${this.up.host}` +
                  (this.dr ? `   domain rewrite: automatic (phones using ${this.adv} as their domain <-> ${this.dr})` : ''));
    this.timers.push(setInterval(() => this.sweepDialogs(), 60000));
  }

  async stop() {
    this.timers.forEach(clearInterval);
    for (const t of this.local.values()) clearTimeout(t.timer);
    for (const f of this.flows.values()) try { f.sock.close(); } catch {}
    try { this.sock.close(); } catch {}
    this.saveStateNow();
  }

  async resolveUpstream() {
    const host = this.cfg.upstreamHost;
    const ip = /^\d+\.\d+\.\d+\.\d+$/.test(host) ? host : (await dns.lookup(host, { family: 4 })).address;
    if (this.up && this.up.host !== ip) this.log.warn(`Upstream ${host} moved ${this.up.host} -> ${ip}`);
    this.up = { host: ip, port: this.cfg.upstreamPort };
  }

  // ---------------- state (survives a restart) ----------------
  loadState() {
    try { this.state = Object.assign(this.state, JSON.parse(fs.readFileSync(this.cfg.stateFile, 'utf8'))); }
    catch { /* first run */ }
  }
  // what we know about each phone from its provisioning file: { mac, name, ext } by phone IP
  notePhone(ip, info) {
    this.state.phones = this.state.phones || {};
    const cur = this.state.phones[ip] || {};
    const next = Object.assign({}, cur);
    for (const k of Object.keys(info)) if (info[k]) next[k] = info[k];
    if (JSON.stringify(next) === JSON.stringify(cur)) return;
    this.state.phones[ip] = next;
    this.saveState();
    for (const r of this.rules) if (r.phoneInfo) r.phoneInfo(ip, next);
  }
  phoneInfo(ip) { return (this.state.phones || {})[ip] || {}; }

  // SIP passwords seen in the provisioning files (so park can answer the Yeastar's password challenge
  // without anyone typing passwords into config.json). Kept in their own file, readable by this user only.
  credFile() { return path.join(path.dirname(path.resolve(this.cfg.stateFile)), 'credentials.learned.json'); }
  getCredential(user) {
    if (!this.learned) { try { this.learned = JSON.parse(fs.readFileSync(this.credFile(), 'utf8')); } catch { this.learned = {}; } }
    return this.learned[user];
  }
  learnCredential(user, pass) {
    if (!user || !pass || this.getCredential(user) === pass) return;
    this.learned[user] = pass;
    try { fs.writeFileSync(this.credFile(), JSON.stringify(this.learned, null, 2), { mode: 0o600 }); fs.chmodSync(this.credFile(), 0o600); }
    catch (e) { this.log.warn(`could not save learned credentials: ${e.message}`); }
    this.log.info(`Learned the SIP password for ${user} from its provisioning file (used for park)`);
  }

  saveState() {
    clearTimeout(this.saveTimer);
    this.saveTimer = setTimeout(() => this.saveStateNow(), 1000);
  }
  saveStateNow() {
    clearTimeout(this.saveTimer);
    for (const [ip, f] of this.flows) this.state.flows[ip] = { localPort: f.localPort, contactUri: f.contactUri, user: f.user, ourDomain: !!f.ourDomain };
    for (const map of [this.state.tokens, this.state.targets]) {
      const keys = Object.keys(map);
      for (const k of keys.slice(0, Math.max(0, keys.length - MAX_TOKENS))) delete map[k];
    }
    try { fs.writeFileSync(this.cfg.stateFile, JSON.stringify(this.state, null, 2)); }
    catch (e) { this.log.warn(`could not save ${this.cfg.stateFile}: ${e.message}`); }
  }

  // ---------------- per-phone flows ----------------
  getFlow(ip) {
    if (this.flows.has(ip)) return Promise.resolve(this.flows.get(ip));
    if (this.pending.has(ip)) return this.pending.get(ip);
    const p = (async () => {
      const saved = this.state.flows[ip] || {};
      let s;
      try { s = await bindSocket(saved.localPort || 0, this.cfg.listenIp); }
      catch { s = await bindSocket(0, this.cfg.listenIp); }          // saved port taken - use any
      const flow = { ip, port: null, sock: s, localPort: s.address().port,
                     contactUri: saved.contactUri, user: saved.user, ourDomain: !!saved.ourDomain, lastSeen: 0 };
      s.on('message', (b, r) => { try { this.onUpstream(flow, b, r); } catch (e) { this.log.error(`upstream message: ${e.stack || e}`); } });
      s.on('error', (e) => this.log.error(`flow ${ip} socket: ${e.message}`));
      this.flows.set(ip, flow);
      this.pending.delete(ip);
      this.log.info(`New phone ${ip}: upstream socket ${flow.localPort}`);
      this.saveState();
      return flow;
    })();
    this.pending.set(ip, p);
    return p;
  }

  // ---------------- helpers ----------------
  // Is this address the middleman itself? When the Yeastar onsite proxy runs on the same machine (same IP,
  // port 5060), only the port tells us apart: an address on the upstream port (or with no port = 5060) is the proxy.
  isUs(host, port) {
    if (!host || host.toLowerCase() !== this.adv.toLowerCase()) return false;
    if (!this.sameHostAsUpstream) return true;
    return (port ? +port : 5060) !== +this.cfg.upstreamPort;
  }
  isOurVia(v) { return v && this.isUs(v.host, v.port) && typeof v.params.branch === 'string' && v.params.branch.startsWith(BR); }
  branchFor(m, salt) {
    const v = sip.topVia(m);
    const b = v && typeof v.params.branch === 'string' ? v.params.branch
            : `${sip.get(m, 'call-id')}|${(sip.get(m, 'cseq') || '').split(/\s+/)[0]}`;   // pre-RFC3261 fallback
    return BR + hash(b + '|' + salt);     // same input branch -> same output branch (CANCEL / ACK match)
  }
  decMaxForwards(m) {
    const v = sip.get(m, 'max-forwards');
    if (v === undefined) return true;
    const n = parseInt(v, 10);
    if (!(n > 0)) { this.log.warn(`Max-Forwards exhausted, dropping ${summary(m)}`); return false; }
    sip.set(m, 'max-forwards', String(n - 1));
    return true;
  }
  // From / To domain rewrite (only when domainRewrite is enabled)
  domainToUpstream(m) {
    if (!this.dr) return;
    for (const h of m.headers) {
      const n = sip.canon(h.name);
      if (n === 'from' || n === 'to') h.value = sip.mapAddr(h.value, u => this.isUs(u.host, u.port) ? { ...u, host: this.dr, port: undefined } : null);
    }
  }
  domainToPhone(m, flow) {
    if (!this.dr || !(flow && flow.ourDomain)) return;
    for (const h of m.headers) {
      const n = sip.canon(h.name);
      if (n === 'from' || n === 'to') h.value = sip.mapAddr(h.value, u => u.host.toLowerCase() === this.dr ? { ...u, host: this.adv, port: undefined } : null);
    }
  }
  // Phone's Contact -> remember it, and show the upstream the phone's flow socket instead
  contactToUpstream(flow, m) {
    const h = sip.getAll(m, 'contact')[0];
    if (!h || h.value.trim() === '*') return;
    h.value = sip.mapAddr(h.value, u => {
      if (this.isUs(u.host, u.port)) return null;
      const real = sip.formatUri(u);
      if (real !== flow.contactUri || u.user !== flow.user) { flow.contactUri = real; flow.user = u.user; this.saveState(); }
      return { ...u, host: this.adv, port: flow.localPort };
    });
  }
  // Upstream's Contact -> point it at the middleman, so the phone's in-dialog requests come back
  // here. The real URI is remembered two ways: a ;mmt=<token> URI parameter, and by Call-ID.
  // The user part stays the real name/number (the NEC shows it on screen when a call changes),
  // or the far end's number if the Yeastar's Contact has none.
  contactToPhone(m) {
    const h = sip.getAll(m, 'contact')[0];
    if (!h || h.value.trim() === '*') return;
    const callId = sip.get(m, 'call-id');
    h.value = sip.mapAddr(h.value, u => {
      if (this.isUs(u.host, u.port)) return null;
      const real = sip.formatUri(u);
      const t = hash(real, 10);
      if (this.state.tokens[t] !== real) { this.state.tokens[t] = real; this.saveState(); }
      if (callId && this.state.targets[callId] !== real) { this.state.targets[callId] = real; this.saveState(); }
      const far = sip.parseUri(sip.splitAddr(sip.get(m, m.isResponse ? 'to' : 'from') || '').uri) || {};
      const user = u.user || far.user || '';
      return { scheme: u.scheme, user, host: this.adv, port: this.cfg.listenPort, params: `;mmt=${t}`, headers: '' };
    });
  }
  // where an in-dialog request from the phone really has to go (undefined = not one of ours)
  realTarget(m, ru) {
    const p = /;mmt=([0-9a-f]+)/i.exec(ru.params || '');
    if (p && this.state.tokens[p[1]]) return this.state.tokens[p[1]];
    if (ru.user && ru.user.startsWith(TOKEN) && this.state.tokens[ru.user.slice(TOKEN.length)])   // v0.1 format
      return this.state.tokens[ru.user.slice(TOKEN.length)];
    if (this.isUs(ru.host, ru.port) && hasTag(sip.get(m, 'to'))) {         // phone dropped the parameter: use the call
      const t = this.state.targets[sip.get(m, 'call-id')];
      if (t) return t;
    }
    return undefined;
  }

  // REGISTER responses list the registered bindings. The Yeastar knows this phone by the
  // middleman's flow Contact; give the phone back its own Contact (with the Yeastar's ;expires),
  // otherwise it can't find itself in the 200 OK, thinks it failed and keeps re-registering.
  restorePhoneContacts(flow, m) {
    if (!flow.contactUri) return;
    const real = sip.parseUri(flow.contactUri);
    for (const h of sip.getAll(m, 'contact')) {
      h.value = sip.splitList(h.value).map(entry => sip.mapAddr(entry, u =>
        this.isUs(u.host, u.port) && (u.port === flow.localPort || !u.port) ? { ...real } : null)).join(', ');
    }
  }

  // ---------------- call tracking (used by the rules) ----------------
  // For every INVITE call we keep: the last request the phone sent in it (as the phone sent it,
  // and as it went to the Yeastar after rewriting), the highest CSeq each side has used, and
  // whether the phone has put it on hold. That's enough for the middleman to act for either side.
  dialog(callId, ip) {
    let d = this.dialogs.get(callId);
    if (!d) { d = { callId, ip, phoneCseq: 0, upCseq: 0, held: false, heldAt: 0, ended: false, touched: Date.now() }; this.dialogs.set(callId, d); }
    d.touched = Date.now();
    return d;
  }
  trackPhoneRequest(flow, m) {                 // before rewriting
    const cid = sip.get(m, 'call-id');
    if (!cid) return null;
    const inDialog = hasTag(sip.get(m, 'to'));
    if (!(m.method === 'INVITE' || (inDialog && this.dialogs.has(cid)))) return null;
    const d = this.dialog(cid, flow.ip);
    d.phoneReq = clone(m);
    d.phoneCseq = Math.max(d.phoneCseq, cseqNum(m));
    if (m.method === 'INVITE' && inDialog && /\bm=audio/.test(m.body || '')) {
      const hold = /a=(sendonly|inactive)\b/.test(m.body) || /c=IN IP4 0\.0\.0\.0/.test(m.body);
      if (hold !== d.held) this.log.info(`Call ${short(cid)} on ${flow.ip} ${hold ? 'put ON HOLD' : 'taken off hold'}`);
      d.held = hold; if (hold) d.heldAt = Date.now();
    }
    if (m.method === 'BYE') d.ended = true;
    return d;
  }
  trackUpstreamRequest(flow, m) {
    const cid = sip.get(m, 'call-id');
    if (!cid || !(m.method === 'INVITE' || this.dialogs.has(cid))) return;
    const d = this.dialog(cid, flow.ip);
    d.upCseq = Math.max(d.upCseq, cseqNum(m));
    if (m.method === 'BYE') d.ended = true;
  }
  // the phone's most recently held call that hasn't ended
  findHeldDialog(ip) {
    let best = null;
    for (const d of this.dialogs.values())
      if (d.ip === ip && d.held && !d.ended && d.upReq && (!best || d.heldAt > best.heldAt)) best = d;
    return best;
  }
  sweepDialogs() {
    const now = Date.now();
    for (const [k, d] of this.dialogs) if ((d.ended && now - d.touched > 120000) || now - d.touched > 4 * 3600000) this.dialogs.delete(k);
  }

  // ---------------- requests / responses the middleman makes itself ----------------
  // send a request from the middleman (to the Yeastar on a phone's flow socket, or to the phone);
  // retransmits like a UA would and resolves with the final response, or null after ~8 s
  sendLocal(flow, m, toUpstream) {
    const branch = BRL + crypto.randomBytes(6).toString('hex');
    sip.prependVia(m, `SIP/2.0/UDP ${this.adv}:${toUpstream ? flow.localPort : this.cfg.listenPort};branch=${branch};rport`);
    return new Promise((resolve) => {
      const t = { resolve, tries: 0, got1xx: false };
      const fire = () => {
        if (!t.got1xx) toUpstream ? this.toUpstream(flow, m) : this.toPhone(flow, m);
        t.tries++;
        if (t.tries > 6) { this.local.delete(branch); return resolve(null); }
        t.timer = setTimeout(fire, Math.min(500 * 2 ** (t.tries - 1), 4000));
      };
      this.local.set(branch, t);
      fire();
    });
  }
  localResponse(m) {
    const v = sip.topVia(m);
    const t = v && this.local.get(v.params.branch);
    if (!t) return;
    if (m.status < 200) { t.got1xx = true; return; }
    clearTimeout(t.timer); this.local.delete(v.params.branch);
    t.resolve(m);
  }
  // build a response to a request (we are the UAS)
  makeResponse(req, status, reason, { toTag, headers = [], body = '' } = {}) {
    const out = [];
    for (const h of req.headers) {
      const n = sip.canon(h.name);
      if (n === 'via' || n === 'from' || n === 'call-id' || n === 'cseq') out.push({ name: h.name, value: h.value });
      else if (n === 'to') out.push({ name: h.name, value: hasTag(h.value) || !toTag ? h.value : `${h.value};tag=${toTag}` });
    }
    return { isResponse: true, status, reason, headers: out.concat(headers), body };
  }
  respondPhone(flow, req, status, reason, opts) { this.toPhone(flow, this.makeResponse(req, status, reason, opts)); }
  respondUpstream(flow, req, status, reason, opts) {
    const m = this.makeResponse(req, status, reason, opts);
    const dest = sip.viaDestination(sip.topVia(req));
    const buf = sip.serialize(m);
    this.log.sip('>> YEASTAR', flow.ip, summary(m) + '  (answered by middleman)', buf);
    flow.sock.send(buf, dest.port, dest.host, () => {});
  }

  send(sock, m, host, port, dir, who) {
    const buf = sip.serialize(m);
    this.log.sip(dir, who, summary(m), buf);
    sock.send(buf, port, host, (e) => { if (e) this.log.error(`send to ${host}:${port} failed: ${e.message}`); });
  }
  toUpstream(flow, m) { this.send(flow.sock, m, this.up.host, this.up.port, '>> YEASTAR', flow.ip); }
  toPhone(flow, m) {
    let port = flow.port;
    if (!port) { const u = flow.contactUri && sip.parseUri(flow.contactUri); port = (u && u.port) || 5060; }
    this.send(this.sock, m, flow.ip, port, '>> PHONE', flow.ip);
  }

  // ---------------- phone -> upstream ----------------
  async onPhone(buf, rinfo) {
    let m;
    try { m = sip.parse(buf); } catch { return; }                       // keep-alive / junk
    const flow = await this.getFlow(rinfo.address);
    if (flow.port && flow.port !== rinfo.port)
      this.log.info(`Phone ${flow.ip} now sends from port ${rinfo.port} (was ${flow.port}) - rebooted? Upstream still sees socket ${flow.localPort}`);
    flow.port = rinfo.port;
    flow.lastSeen = Date.now();
    this.log.sip('PHONE >>', flow.ip, summary(m), buf);
    if (m.isResponse) {
      const v = sip.topVia(m);
      if (v && typeof v.params.branch === 'string' && v.params.branch.startsWith(BRL)) return this.localResponse(m);
      return this.phoneResponse(flow, m);
    }
    for (const r of this.rules) if (r.phoneRequest && r.phoneRequest(flow, m)) return;   // a rule took it
    // The NEC sends a BYE after hanging up a call that was still ringing (CANCEL -> 487). The call never
    // started, so the Yeastar ignores that BYE and the phone resends it for 32 s. Answer it here instead.
    if (m.method === 'BYE') {
      const cid = sip.get(m, 'call-id');
      if (this.unanswered.has(cid) && !this.answered.has(cid)) {
        if (!this.unanswered.get(cid).told) { this.log.info(`Phone ${flow.ip} hung up a call that was never answered - BYE answered by the middleman`); this.unanswered.get(cid).told = true; }
        return this.respondPhone(flow, m, 200, 'OK');
      }
    }
    return this.phoneRequest(flow, m);
  }

  phoneRequest(flow, m) {
    if (!this.decMaxForwards(m)) return;
    const d = this.trackPhoneRequest(flow, m);
    const ru = sip.parseUri(m.uri);
    const real = ru && this.realTarget(m, ru);
    if (real) {                                                        // in-dialog: back to the real target
      m.uri = real;
    } else if (ru && /;mmt=/i.test(ru.params || '')) {
      this.log.warn(`Unknown dialog token in ${m.method} ${m.uri} - forwarding unchanged`);
    } else if (this.dr && ru && this.isUs(ru.host, ru.port)) {
      m.uri = sip.formatUri({ ...ru, host: this.dr, port: undefined });
    }
    // drop Route entries that point at us (loose routing)
    // does this phone use the middleman's IP as its SIP domain? (decides the domain rewrite towards it)
    const fu = sip.parseUri(sip.splitAddr(sip.get(m, 'from') || '').uri);
    if (fu) { const ours = this.isUs(fu.host, fu.port); if (ours !== !!flow.ourDomain) { flow.ourDomain = ours; this.saveState(); this.log.info(`Phone ${flow.ip} uses ${ours ? 'the middleman IP' : fu.host} as its SIP domain${ours && this.dr ? ' - rewriting to ' + this.dr : ''}`); } }
    const routes = sip.getAll(m, 'route');
    if (routes.length) {
      const list = routes.flatMap(h => sip.splitList(h.value)).filter(r => { const u = sip.parseUri(sip.splitAddr(r).uri); return !(u && this.isUs(u.host, u.port)); });
      sip.remove(m, 'route');
      if (list.length) m.headers.push({ name: 'Route', value: list.join(', ') });
    }
    this.domainToUpstream(m);
    this.contactToUpstream(flow, m);
    if (d) d.upReq = clone(m);                        // as the Yeastar sees it (rules build from this)
    sip.prependVia(m, `SIP/2.0/UDP ${this.adv}:${flow.localPort};branch=${this.branchFor(m, flow.ip)};rport`);
    this.toUpstream(flow, m);
  }

  phoneResponse(flow, m) {
    for (const r of this.rules) if (r.phoneResponse) r.phoneResponse(flow, m);   // rules may adjust (e.g. BLF CSeq)
    const top = sip.topVia(m);
    if (!this.isOurVia(top)) { this.log.warn(`Response from ${flow.ip} without our Via - dropped: ${summary(m)}`); return; }
    sip.popVia(m);
    const next = sip.topVia(m);
    if (!next) return;
    const dest = sip.viaDestination(next);
    this.domainToUpstream(m);
    this.contactToUpstream(flow, m);
    const buf = sip.serialize(m);
    this.log.sip('>> YEASTAR', flow.ip, summary(m), buf);
    flow.sock.send(buf, dest.port, dest.host, (e) => { if (e) this.log.error(`send to ${dest.host}:${dest.port} failed: ${e.message}`); });
  }

  // ---------------- upstream -> phone ----------------
  onUpstream(flow, buf, rinfo) {
    let m;
    try { m = sip.parse(buf); } catch { return; }
    this.log.sip('YEASTAR >>', flow.ip, summary(m), buf);
    if (m.isResponse) {
      const v = sip.topVia(m);
      if (v && typeof v.params.branch === 'string' && v.params.branch.startsWith(BRL)) return this.localResponse(m);
      if (this.isOurVia(v)) sip.popVia(m);
      if (sip.method(m) === 'INVITE' && m.status >= 200) this.noteCallResult(sip.get(m, 'call-id'), m.status);
      this.domainToPhone(m, flow);
      if (sip.method(m) === 'REGISTER') this.restorePhoneContacts(flow, m);   // phone must see its own binding
      else this.contactToPhone(m);
      return this.toPhone(flow, m);
    }
    for (const r of this.rules) if (r.upstreamRequest && r.upstreamRequest(flow, m)) return;   // a rule took it
    if (!this.decMaxForwards(m)) return;
    this.trackUpstreamRequest(flow, m);
    const ru = sip.parseUri(m.uri);
    if (ru && this.isUs(ru.host, ru.port) && flow.contactUri) m.uri = flow.contactUri;        // our Contact -> phone's real one
    else if (this.dr && flow.ourDomain && ru && ru.host.toLowerCase() === this.dr) m.uri = sip.formatUri({ ...ru, host: this.adv, port: undefined });
    this.domainToPhone(m, flow);
    this.contactToPhone(m);
    sip.prependVia(m, `SIP/2.0/UDP ${this.adv}:${this.cfg.listenPort};branch=${this.branchFor(m, 'up' + flow.ip)};rport`);
    this.toPhone(flow, m);
  }

  noteCallResult(cid, status) {
    const now = Date.now();
    if (status < 300) { this.answered.set(cid, now); this.unanswered.delete(cid); }
    else if (!this.answered.has(cid) && !this.unanswered.has(cid)) this.unanswered.set(cid, { at: now });
    for (const [k, v] of this.unanswered) if (now - v.at > 120000) this.unanswered.delete(k);
    for (const [k, t] of this.answered) if (now - t > 12 * 3600000) this.answered.delete(k);
  }

  // for the status page later
  status() {
    return [...this.flows.values()].map(f => ({ ip: f.ip, phonePort: f.port, upstreamSocket: f.localPort,
      user: f.user, contact: f.contactUri, lastSeen: f.lastSeen ? new Date(f.lastSeen).toISOString() : null }));
  }
}

module.exports = { Middleman, BR, BRL, TOKEN, hasTag, clone, cseqNum, short };
