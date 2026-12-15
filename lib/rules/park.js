'use strict';
// PARK rule
//
// Problem (seen in the capture): pressing the park key mid-call on a DT900 puts the call on HOLD and
// makes a NEW call to the park slot (6000). It never sends a transfer, so nothing is parked; when the
// 6000 call ends the phone goes back to the held call.
// A Yealink instead sends REFER (blind transfer) on the live call with Refer-To: <sip:6000@domain>.
//
// What this rule does when an NEC phone has a call on hold and calls a park slot:
//   1. answers that new call itself (it never reaches the Yeastar)
//   2. sends the Yeastar the same REFER a Yealink sends, on the held call  -> the Yeastar parks it
//   3. once accepted: hangs up the held call towards the Yeastar (as the Yealink does) and towards
//      the phone, then answers + hangs up the phone's call to 6000, so the phone goes idle.
// Calling a park slot with NO call on hold (= retrieving a parked call) is passed through untouched.
//
// Park-slot key light (OPTIONAL, park.keyAsDialog: true - off by default, because on the DT900 a BLF-type key
// on 6000 already lights red through the Yeastar's presence; kept in case another model or firmware needs it):
// the NEC subscribes to its 6000 key with Event: presence, and the Yeastar's presence
// for a park slot always says "open" (key off). A Yealink subscribes with Event: dialog instead, and then
// the Yeastar reports  confirmed  while a call is parked. So for park slots only, the middleman asks the
// Yeastar for dialog and turns each dialog NOTIFY back into the XPIDF the NEC understands:
//   call parked (confirmed / early) -> inuse/onthephone (solid red)     slot empty -> open/online (off)
const crypto = require('crypto');
const sip = require('../sip');
const { authorize } = require('../digest');
const { hasTag, clone, short } = require('../proxy');

function parseSlots(list) {
  const out = [];
  for (const s of list || []) {
    const m = /^\s*(\d+)\s*(?:-\s*(\d+))?\s*$/.exec(String(s));
    if (!m) continue;
    if (m[2]) { for (let n = +m[1]; n <= +m[2]; n++) out.push(String(n).padStart(m[1].length, '0')); }
    else out.push(m[1]);
  }
  return new Set(out);
}

class ParkRule {
  constructor(mm, cfg = {}, credentials = {}) {
    this.name = 'park';
    this.mm = mm;
    this.slots = parseSlots(cfg.slots || ['6000']);
    this.credentials = credentials || {};
    this.keyAsDialog = cfg.keyAsDialog === true;   // off: a BLF key on the slot already lights via presence (tested on a DT900)
    this.parks = new Map();      // Call-ID of the phone's call to the slot -> state
    this.parkedCalls = new Set();// Call-IDs of calls we transferred to a slot (Yeastar side is ours now)
    mm.log.info(`Park rule: slots ${[...this.slots].join(', ')}`);
  }

  // ---------------- phone -> ----------------
  phoneRequest(flow, m) {
    const cid = sip.get(m, 'call-id');
    const st = this.parks.get(cid);
    if (st) return this.onParkDialogRequest(flow, st, m);     // ACK / BYE / retransmit of our local park call

    if (m.method === 'SUBSCRIBE' && this.keyAsDialog) return this.slotSubscribe(flow, m);
    if (m.method !== 'INVITE' || hasTag(sip.get(m, 'to'))) return false;
    const ru = sip.parseUri(m.uri);
    if (!ru || !this.slots.has(ru.user)) return false;
    const held = this.mm.findHeldDialog(flow.ip);
    if (!held) { this.mm.log.info(`PARK: ${flow.ip} calls slot ${ru.user} with no call on hold - retrieve, passing through`); return false; }

    const state = { flow, invite: m, slot: ru.user, held, toTag: crypto.randomBytes(5).toString('hex'),
                    phase: 'refer', okSent: null, acked: false };
    this.parks.set(cid, state);
    this.mm.respondPhone(flow, m, 100, 'Trying');
    this.run(state).catch(e => this.mm.log.error(`PARK failed: ${e.stack || e}`));
    return true;
  }

  onParkDialogRequest(flow, st, m) {
    if (m.method === 'INVITE' && !hasTag(sip.get(m, 'to'))) {          // phone retransmitted its INVITE
      if (st.okSent) this.mm.toPhone(flow, st.okSent); else this.mm.respondPhone(flow, m, 100, 'Trying');
    } else if (m.method === 'ACK') {
      if (!st.acked) { st.acked = true; clearTimeout(st.okTimer); this.hangupParkCall(st); }
    } else if (m.method === 'BYE') {
      this.mm.respondPhone(flow, m, 200, 'OK'); st.byeDone = true;
    } else if (m.method === 'CANCEL') {
      this.mm.respondPhone(flow, m, 200, 'OK');
    } else {
      this.mm.respondPhone(flow, m, 200, 'OK');
    }
    return true;
  }

  // ---------------- Yeastar -> ----------------
  // anything the Yeastar sends on a call we parked (NOTIFY sipfrag for the REFER, a BYE) is answered here
  upstreamRequest(flow, m) {
    const cid = sip.get(m, 'call-id');
    if (this.keyAsDialog && m.method === 'NOTIFY' && /^dialog\b/i.test(sip.get(m, 'event') || '')) { this.slotNotify(flow, m); return false; }
    if (!this.parkedCalls.has(cid)) return false;
    if (m.method === 'ACK') return true;
    const ok = ['NOTIFY', 'BYE', 'OPTIONS', 'INFO'].includes(m.method);
    this.mm.respondUpstream(flow, m, ok ? 200 : 481, ok ? 'OK' : 'Call/Transaction Does Not Exist');
    return true;
  }

  // ---------------- park-slot key light ----------------
  // phone's presence SUBSCRIBE to a slot -> ask the Yeastar for dialog instead (never consumes)
  slotSubscribe(flow, m) {
    const ru = sip.parseUri(m.uri);
    if (!ru || !this.slots.has(ru.user) || !/^presence\b/i.test(sip.get(m, 'event') || '')) return false;
    sip.set(m, 'event', 'dialog');
    sip.set(m, 'accept', 'application/dialog-info+xml');
    if (!this.slotSubs) this.slotSubs = new Set();
    const cid = sip.get(m, 'call-id');
    if (!this.slotSubs.has(cid)) this.mm.log.info(`PARK KEY: ${flow.ip} watches slot ${ru.user} - subscribing to the Yeastar as dialog`);
    this.slotSubs.add(cid);
    return false;
  }

  // Yeastar's dialog NOTIFY for a slot -> XPIDF presence for the NEC (rewritten in place, then proxied)
  slotNotify(flow, m) {
    const fu = sip.parseUri(sip.splitAddr(sip.get(m, 'from') || '').uri) || {};
    if (!this.slots.has(fu.user)) return;
    const body = m.body || '';
    const busy = /<state[^>]*>\s*(confirmed|early|trying|proceeding)\s*<\/state>/i.test(body);
    const aor = sip.splitAddr(sip.get(m, 'to') || '').uri || '';
    const esc = (x) => x.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    sip.set(m, 'event', 'presence');
    {
      sip.set(m, 'content-type', 'application/xpidf+xml');
      m.body = `<?xml version="1.0" encoding="UTF-8"?>\n<presence>\n <presentity uri="sip:${fu.user}@middleman;method=SUBSCRIBE" />\n` +
        ` <atom atomid="necmm-park-${fu.user}" id="${fu.user}">\n  <address uri="${esc('<' + aor + '>')};user=ip" priority="0.80000">\n` +
        `   <status status="${busy ? 'inuse' : 'open'}" />\n   <msnsubstatus substatus="${busy ? 'onthephone' : 'online'}" />\n  </address>\n </atom>\n</presence>\n`;
    }
    const was = this.slotState && this.slotState.get(flow.ip + '|' + fu.user);
    if (!this.slotState) this.slotState = new Map();
    this.slotState.set(flow.ip + '|' + fu.user, busy);
    if (was !== busy) this.mm.log.info(`PARK KEY: ${flow.ip} slot ${fu.user} ${busy ? 'has a parked call -> key red' : 'is empty -> key off'}`);
  }

  // ---------------- the park itself ----------------
  async run(st) {
    const { flow, held, slot } = st;
    const log = this.mm.log;
    log.info(`PARK: ${flow.ip} pressed park (${slot}) with call ${short(held.callId)} on hold -> transferring it to ${slot}`);
    this.parkedCalls.add(held.callId);

    const up = held.upReq;                          // the held call as the Yeastar knows it
    const fromUri = sip.parseUri(sip.splitAddr(sip.get(up, 'from')).uri);
    const referTo = `<sip:${slot}@${fromUri.host}${fromUri.port ? ':' + fromUri.port : ''}>`;
    let cseq = held.phoneCseq;

    const res = await this.sendUp(flow, up, 'REFER', () => ++cseq, [
      { name: 'Refer-To', value: referTo },
      { name: 'Referred-By', value: `<${sip.formatUri({ ...fromUri, params: '' })}>` },
    ], fromUri.user);

    if (!res || res.status >= 300) {
      this.parkedCalls.delete(held.callId);
      log.warn(`PARK: Yeastar did not accept the transfer (${res ? res.status + ' ' + res.reason : 'no answer'}) - call stays on hold`);
      this.mm.respondPhone(flow, st.invite, 503, 'Park Failed', { toTag: st.toTag });
      this.parks.delete(sip.get(st.invite, 'call-id'));
      return;
    }
    log.info(`PARK: Yeastar accepted (${res.status}) - call parked on ${slot}`);
    held.phoneCseq = cseq;
    held.ended = true;

    // 1) hang up the held call towards the Yeastar (the Yealink does this right after 202)
    this.sendUp(flow, up, 'BYE', () => ++cseq, [], fromUri.user)
      .then(r => log.info(`PARK: held call closed on the Yeastar side (${r ? r.status : 'no answer'})`));

    // 2) hang up the held call towards the phone, so it can't go back to it
    await this.byeToPhone(flow, held);

    // 3) answer the phone's call to the slot, then hang it up once the phone ACKs
    this.answerParkCall(st);
  }

  // in-dialog request to the Yeastar on the held call, acting as the phone (adds digest auth if challenged)
  async sendUp(flow, up, method, nextCseq, extra, user) {
    const build = (auth) => {
      const n = nextCseq();
      const headers = [];
      for (const h of up.headers) {
        const c = sip.canon(h.name);
        if (['from', 'to', 'call-id', 'contact', 'route'].includes(c)) headers.push({ name: h.name, value: h.value });
      }
      headers.push({ name: 'CSeq', value: `${n} ${method}` }, { name: 'Max-Forwards', value: '70' },
                   { name: 'User-Agent', value: 'NEC-middleman' }, ...extra);
      if (auth) headers.push(auth);
      return { isResponse: false, method, uri: up.uri, headers, body: '' };
    };
    let res = await this.mm.sendLocal(flow, build(null), true);
    if (res && (res.status === 401 || res.status === 407)) {
      const pass = this.credentials[user] || (this.mm.getCredential && this.mm.getCredential(user));
      if (!pass) { this.mm.log.warn(`PARK: Yeastar asked for a password on ${method} for ${user} - reboot the phone once so its provisioning file is read (or add "${user}" to "credentials" in config.json)`); return res; }
      const ch = sip.get(res, res.status === 401 ? 'www-authenticate' : 'proxy-authenticate');
      const value = authorize({ challenge: ch, method, uri: up.uri, username: user, password: pass });
      res = await this.mm.sendLocal(flow, build({ name: res.status === 401 ? 'Authorization' : 'Proxy-Authorization', value }), true);
    }
    return res;
  }

  // BYE to the phone on the held call, acting as the far end
  async byeToPhone(flow, held) {
    const p = held.phoneReq;                      // as the phone sent it: From = phone, To = far end
    const m = { isResponse: false, method: 'BYE', uri: flow.contactUri || p.uri, body: '', headers: [
      { name: 'From', value: sip.get(p, 'to') },
      { name: 'To', value: sip.get(p, 'from') },
      { name: 'Call-ID', value: held.callId },
      { name: 'CSeq', value: `${held.upCseq + 1} BYE` },
      { name: 'Max-Forwards', value: '70' },
    ] };
    held.upCseq++;
    const r = await this.mm.sendLocal(flow, m, false);
    this.mm.log.info(`PARK: held call cleared on the phone (${r ? r.status : 'no answer'})`);
  }

  answerParkCall(st) {
    const { flow, invite } = st;
    const cid = sip.get(invite, 'call-id');
    const sdp = this.answerSdp(invite.body || '');
    st.okSent = this.mm.makeResponse(invite, 200, 'OK', { toTag: st.toTag, body: sdp, headers: [
      { name: 'Contact', value: `<sip:${st.slot}@${this.mm.adv}:${this.mm.cfg.listenPort};mmpark=1>` },   // shows the slot, not an internal name
      { name: 'Content-Type', value: 'application/sdp' },
    ] });
    let n = 0;
    const send = () => {                                 // retransmit the 200 until the phone ACKs
      if (st.acked) return;
      this.mm.toPhone(flow, st.okSent);
      if (++n > 5) { st.acked = true; return this.hangupParkCall(st); }
      st.okTimer = setTimeout(send, 500 * 2 ** (n - 1));
    };
    send();
  }

  async hangupParkCall(st) {
    const { flow, invite } = st;
    const cid = sip.get(invite, 'call-id');
    const m = { isResponse: false, method: 'BYE', uri: sip.splitAddr(sip.get(invite, 'contact') || '').uri || flow.contactUri, body: '', headers: [
      { name: 'From', value: `${sip.get(invite, 'to')};tag=${st.toTag}` },
      { name: 'To', value: sip.get(invite, 'from') },
      { name: 'Call-ID', value: cid },
      { name: 'CSeq', value: '1 BYE' },
      { name: 'Max-Forwards', value: '70' },
    ] };
    const r = st.byeDone ? null : await this.mm.sendLocal(flow, m, false);
    this.mm.log.info(`PARK: done - phone ${flow.ip} idle${r ? '' : ''}`);
    setTimeout(() => this.parks.delete(cid), 32000);
    setTimeout(() => this.parkedCalls.delete(st.held.callId), 120000);
  }

  // a minimal "inactive" answer using the first codec the phone offered (no audio is ever sent)
  answerSdp(offer) {
    const m = /m=audio \d+ RTP\/AVP ([\d ]+)/.exec(offer);
    const pts = m ? m[1].trim().split(/\s+/) : ['0'];
    const pt = pts.find(p => ['0', '8', '9', '18'].includes(p)) || pts[0];
    const names = { 0: 'PCMU/8000', 8: 'PCMA/8000', 9: 'G722/8000', 18: 'G729/8000' };
    const id = Date.now() % 100000000;
    return `v=0\r\no=necmm ${id} ${id} IN IP4 ${this.mm.adv}\r\ns=-\r\nc=IN IP4 ${this.mm.adv}\r\nt=0 0\r\n` +
           `m=audio 9 RTP/AVP ${pt}\r\n${names[pt] ? `a=rtpmap:${pt} ${names[pt]}\r\n` : ''}a=inactive\r\n`;
  }
}

module.exports = { ParkRule, parseSlots };
