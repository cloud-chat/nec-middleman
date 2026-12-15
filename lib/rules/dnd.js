'use strict';
// DND rule - shows Do Not Disturb on the NEC's message waiting lamp.
//
// On the Yeastar P-Series, DND is a presence status set by feature codes (default *93 = Do Not Disturb,
// *91 Available, *92 Away, ...). The Yeastar applies it but never tells the NEC, so the handset shows nothing.
// The middleman sees the code being dialled (the call still goes to the Yeastar as normal) and then keeps the
// phone's message waiting lamp ON while the phone is in DND - on top of the normal voicemail light:
//   lamp on  = voicemail waiting  OR  DND on
// It rewrites the Yeastar's voicemail NOTIFYs (message-summary) while DND is on, and sends its own NOTIFY
// when DND changes. NOTIFYs on that subscription get their CSeq shifted, like the BLF test tool does.
// DND changed elsewhere (Linkus, Yeastar web) is not seen - dial the code on the phone.
//
// config.json:  "dnd": { "enabled": true, "onCode": "*93", "offCodes": ["*91", "*92", "*94", "*95", "*96", "*97", "*98", "*99"] }
const crypto = require('crypto');
const sip = require('../sip');

const hasTag = (v) => /;\s*tag=/i.test(v || '');
const userOf = (u) => { const p = sip.parseUri(sip.splitAddr(u || '').uri || u || ''); return p ? decodeURIComponent(p.user || '') : ''; };
const waiting = (body) => /^\s*Messages-Waiting\s*:\s*yes/im.test(body || '');

class DndRule {
  constructor(mm, cfg = {}) {
    this.name = 'dnd';
    this.mm = mm;
    this.cfg = Object.assign({ onCode: '*93', offCodes: ['*91', '*92', '*94', '*95', '*96', '*97', '*98', '*99'] }, cfg);
    this.subs = new Map();      // phone IP -> { cid, from, to, contact, upCseq, offset, lastBody }
    this.aors = new Map();      // phone IP -> its own account URI, from its REGISTER (sip:1000@<domain>)
  }

  isOn(ip) { return !!(this.mm.state.dnd || {})[ip]; }

  async setDnd(ip, on, why) {
    this.mm.state.dnd = this.mm.state.dnd || {};
    if (!!this.mm.state.dnd[ip] === on) return;
    if (on) this.mm.state.dnd[ip] = true; else delete this.mm.state.dnd[ip];
    this.mm.saveState();
    this.mm.log.info(`DND: ${ip} ${on ? 'ON - message lamp on' : 'off - message lamp back to voicemail'} (${why})`);
    await this.pushLamp(ip);
  }

  // body for the phone: the Yeastar's last voicemail summary, with Messages-Waiting forced on during DND
  bodyFor(ip, s) {
    const real = s && s.lastBody ? s.lastBody : 'Messages-Waiting: no\r\n';
    const lamp = waiting(real) || this.isOn(ip);
    return /^\s*Messages-Waiting\s*:/im.test(real)
      ? real.replace(/^(\s*Messages-Waiting\s*:\s*)(yes|no)/im, `$1${lamp ? 'yes' : 'no'}`)
      : `Messages-Waiting: ${lamp ? 'yes' : 'no'}\r\n` + real;
  }

  async pushLamp(ip) {
    const flow = this.mm.flows.get(ip);
    if (!flow) return;
    const s = this.subs.get(ip);
    let m;
    if (s) {                                         // on the phone's voicemail subscription
      s.offset++;
      m = { isResponse: false, method: 'NOTIFY', uri: flow.contactUri, body: this.bodyFor(ip, s), headers: [
        { name: 'From', value: s.from }, { name: 'To', value: s.to }, { name: 'Call-ID', value: s.cid },
        { name: 'CSeq', value: `${s.upCseq + s.offset} NOTIFY` }, { name: 'Max-Forwards', value: '70' },
        { name: 'Contact', value: s.contact || `<sip:${this.mm.adv}:${this.mm.cfg.listenPort}>` },
        { name: 'Event', value: 'message-summary' }, { name: 'Subscription-State', value: 'active;expires=600' },
        { name: 'Content-Type', value: 'application/simple-message-summary' } ] };
      this.mm.domainToPhone(m, flow);
      this.mm.contactToPhone(m);
    } else {                                         // no voicemail NOTIFY seen yet: unsolicited NOTIFY, like the Yeastar's
      // The DT900 only accepts it addressed to its own account (the AOR it registers: sip:1000@<its SIP domain>)
      const aor = this.aors.get(ip) || `sip:${flow.user || 'nec'}@${this.mm.adv}`;
      const body = this.bodyFor(ip, { lastBody: `Messages-Waiting: no\r\nMessage-Account: ${aor}\r\nVoice-Message: 0/0 (0/0)\r\n` });
      m = { isResponse: false, method: 'NOTIFY', uri: flow.contactUri, body, headers: [
        { name: 'From', value: `<${aor}>;tag=${crypto.randomBytes(4).toString('hex')}` }, { name: 'To', value: `<${aor}>` },
        { name: 'Call-ID', value: `dnd-${crypto.randomBytes(6).toString('hex')}@${this.mm.adv}` },
        { name: 'CSeq', value: '1 NOTIFY' }, { name: 'Max-Forwards', value: '70' },
        { name: 'Contact', value: `<sip:${this.mm.adv}:${this.mm.cfg.listenPort}>` },
        { name: 'Event', value: 'message-summary' }, { name: 'Content-Type', value: 'application/simple-message-summary' } ] };
    }
    const r = await this.mm.sendLocal(flow, m, false);
    if (!r || r.status >= 300) this.mm.log.warn(`DND: ${ip} did not accept the lamp update (${r ? r.status : 'no answer'})`);
  }

  // phone dials a presence code: note it (the call still goes to the Yeastar, which does the real DND)
  phoneRequest(flow, m) {
    if (m.method === 'REGISTER') {
      const u = sip.parseUri(sip.splitAddr(sip.get(m, 'to') || '').uri || '');
      if (u && u.user) this.aors.set(flow.ip, `sip:${u.user}@${u.host}${u.port ? ':' + u.port : ''}`);
      return false;
    }
    if (m.method !== 'INVITE' || hasTag(sip.get(m, 'to'))) return false;
    const code = userOf(m.uri);
    if (code === this.cfg.onCode) this.setDnd(flow.ip, true, `dialled ${code}`);
    else if (this.cfg.offCodes.includes(code)) this.setDnd(flow.ip, false, `dialled ${code}`);
    return false;
  }

  // Yeastar -> phone voicemail NOTIFY: remember the subscription, keep the lamp on during DND, shift CSeq
  upstreamRequest(flow, m) {
    if (m.method !== 'NOTIFY' || !/^message-summary\b/i.test(sip.get(m, 'event') || '')) return false;
    const cid = sip.get(m, 'call-id');
    let s = this.subs.get(flow.ip);
    if (!s || s.cid !== cid) { s = { cid, offset: 0 }; this.subs.set(flow.ip, s); }
    const n = parseInt(sip.get(m, 'cseq'), 10) || 0;
    Object.assign(s, { from: sip.get(m, 'from'), to: sip.get(m, 'to'), contact: sip.get(m, 'contact'), upCseq: n, lastBody: m.body });
    if (/terminated/i.test(sip.get(m, 'subscription-state') || '')) this.subs.delete(flow.ip);
    if (s.offset) sip.set(m, 'cseq', `${n + s.offset} NOTIFY`);
    if (this.isOn(flow.ip) && !waiting(m.body)) m.body = this.bodyFor(flow.ip, s);
    return false;
  }

  phoneResponse(flow, m) {
    const s = this.subs.get(flow.ip);
    if (!s || !s.offset || sip.method(m) !== 'NOTIFY' || sip.get(m, 'call-id') !== s.cid) return;
    const n = parseInt(sip.get(m, 'cseq'), 10) || 0;
    sip.set(m, 'cseq', `${n - s.offset} NOTIFY`);
  }
}

module.exports = { DndRule };
