'use strict';
// BLF rule (step 1: test injector)
//
// NEC DT900s subscribe to BLF with  Event: presence / Accept: application/xpidf+xml.
// The Yeastar only ever sends two XPIDF states:  inuse/onthephone (solid red) and  open/online (off),
// so the NEC can't show "ringing" (flash). XPIDF has no standard ringing state, so we have to find
// which status/substatus the NEC firmware flashes on.
//
// This rule remembers each phone's presence subscriptions (one per BLF key) and lets the admin page
// send a chosen XPIDF state to a key. To keep the phone happy, NOTIFYs on that subscription get their
// CSeq shifted towards the phone (and shifted back on the phone's replies), so the Yeastar's later
// NOTIFYs still arrive in order.
const sip = require('../sip');

const PRESETS = [
  ['inuse', 'onthephone', 'what the Yeastar sends for busy (solid red)'],
  ['open', 'online', 'what the Yeastar sends for idle (off)'],
  ['inuse', 'ringing', ''], ['inuse', 'alerting', ''], ['inuse', 'busy', ''], ['inuse', 'berightback', ''],
  ['inactive', 'away', ''], ['inactive', 'idle', ''], ['inactive', 'onthephone', ''],
  ['open', 'busy', ''], ['open', 'ringing', ''], ['open', 'away', ''], ['open', 'berightback', ''],
  ['closed', 'offline', ''], ['closed', 'onthephone', ''],
];

function xpidf(ext, phoneAor, status, sub) {
  return `<?xml version="1.0" encoding="UTF-8"?>\n<presence>\n <presentity uri="sip:${ext}@middleman;method=SUBSCRIBE" />\n` +
    ` <atom atomid="necmm-${ext}" id="${ext}">\n  <address uri="${phoneAor.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;')};user=ip" priority="0.80000">\n` +
    `   <status status="${status}" />\n   <msnsubstatus substatus="${sub}" />\n  </address>\n </atom>\n</presence>\n`;
}

class BlfRule {
  constructor(mm) {
    this.name = 'blf';
    this.mm = mm;
    this.subs = new Map();      // Call-ID -> { ip, ext, from, to, contact, upCseq, offset, lastBody, expires }
  }

  // Yeastar -> phone presence NOTIFY: remember the subscription, shift its CSeq. Never consumes.
  upstreamRequest(flow, m) {
    if (m.method !== 'NOTIFY' || !/^presence\b/i.test(sip.get(m, 'event') || '')) return false;
    const cid = sip.get(m, 'call-id');
    const fu = sip.parseUri(sip.splitAddr(sip.get(m, 'from') || '').uri) || {};
    if (this.subs.size > 1000) for (const [k, v] of this.subs) if (v.ended || Date.now() - v.touched > 2 * 3600000) this.subs.delete(k);
    let s = this.subs.get(cid);
    if (!s) { s = { ip: flow.ip, ext: fu.user, offset: 0 }; this.subs.set(cid, s); }
    const n = parseInt(sip.get(m, 'cseq'), 10) || 0;
    Object.assign(s, { ip: flow.ip, ext: fu.user || s.ext, from: sip.get(m, 'from'), to: sip.get(m, 'to'),
                       contact: sip.get(m, 'contact'), upCseq: n, lastBody: m.body, touched: Date.now(),
                       ended: /terminated/i.test(sip.get(m, 'subscription-state') || '') });
    if (s.offset) sip.set(m, 'cseq', `${n + s.offset} NOTIFY`);
    return false;
  }

  // phone's reply to a (shifted) NOTIFY: shift its CSeq back before it goes to the Yeastar
  phoneResponse(flow, m) {
    const s = this.subs.get(sip.get(m, 'call-id'));
    if (!s || !s.offset || sip.method(m) !== 'NOTIFY') return;
    const n = parseInt(sip.get(m, 'cseq'), 10) || 0;
    sip.set(m, 'cseq', `${n - s.offset} NOTIFY`);
  }

  // newest live subscription per key (older ones are left over from before a phone reboot)
  latest(ip, ext) {
    let best = null;
    for (const e of this.subs.entries()) if (e[1].ip === ip && e[1].ext === ext && !e[1].ended && (!best || e[1].touched > best[1].touched)) best = e;
    return best;
  }
  list(ip) {
    const exts = new Set([...this.subs.values()].filter(s => s.ip === ip && !s.ended).map(s => s.ext));
    return [...exts].map(ext => ({ ext, callId: this.latest(ip, ext)[0] })).sort((a, b) => String(a.ext).localeCompare(String(b.ext)));
  }

  // send a chosen XPIDF state to one BLF key on one phone
  async inject(ip, ext, status, substatus, rawBody, quiet) {
    const flow = this.mm.flows.get(ip);
    const entry = this.latest(ip, ext);
    if (!flow || !entry) return { ok: false, error: `no live BLF subscription for ${ext} on ${ip} (reboot the phone so it subscribes through the middleman)` };
    const [cid, s] = entry;
    const toUri = sip.splitAddr(s.to).uri;
    const body = rawBody || xpidf(ext, `<${toUri}>`, status, substatus);
    s.offset++;                                        // from now on everything on this subscription is shifted by one more
    const m = { isResponse: false, method: 'NOTIFY', uri: flow.contactUri, body, headers: [
      { name: 'From', value: s.from }, { name: 'To', value: s.to }, { name: 'Call-ID', value: cid },
      { name: 'CSeq', value: `${s.upCseq + s.offset} NOTIFY` }, { name: 'Max-Forwards', value: '70' },
      { name: 'Contact', value: s.contact || `<sip:${this.mm.adv}:${this.mm.cfg.listenPort}>` },
      { name: 'Event', value: 'presence' }, { name: 'Subscription-State', value: 'active;expires=600' },
      { name: 'Content-Type', value: 'application/xpidf+xml' },
    ] };
    this.mm.domainToPhone(m, flow);
    this.mm.contactToPhone(m);
    if (!quiet) this.mm.log.info(`BLF TEST: ${ip} key ${ext} <- status="${status}" substatus="${substatus}"`);
    const r = await this.mm.sendLocal(flow, m, false);
    return r ? { ok: r.status < 300, status: r.status } : { ok: false, error: 'phone did not answer' };
  }

  // flash a key by alternating red / off (the NEC has no flashing state of its own in XPIDF)
  async blink(ip, ext, periodMs = 1000, seconds = 10) {
    const key = `${ip}|${ext}`;
    this.blinking = this.blinking || new Map();
    if (this.blinking.has(key)) return { ok: false, error: 'already blinking' };
    const stop = { stopped: false };
    this.blinking.set(key, stop);
    this.mm.log.info(`BLF TEST: ${ip} key ${ext} blinking every ${periodMs} ms for ${seconds} s`);
    const end = Date.now() + seconds * 1000;
    let on = true, sent = 0, failed = 0;
    while (Date.now() < end && !stop.stopped) {
      const t0 = Date.now();
      const r = await this.inject(ip, ext, on ? 'inuse' : 'open', on ? 'onthephone' : 'online', null, true);
      r.ok ? sent++ : failed++;
      if (failed > 3) break;
      on = !on;
      await new Promise(res => setTimeout(res, Math.max(0, periodMs / 2 - (Date.now() - t0))));
    }
    this.blinking.delete(key);
    await this.restore(ip, ext);
    return { ok: failed <= 3, status: `${sent} updates sent${failed ? ', ' + failed + ' failed' : ''}` };
  }

  // put a key back to what the Yeastar last said
  restore(ip, ext) {
    const entry = this.latest(ip, ext);
    if (!entry) return Promise.resolve({ ok: false, error: 'unknown key' });
    return this.inject(ip, ext, 'restore', 'restore', entry[1].lastBody);
  }
}

module.exports = { BlfRule, PRESETS, xpidf };
