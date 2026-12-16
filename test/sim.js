'use strict';
// Simulated NEC phone + simulated Yeastar SBC, replaying the message patterns seen in the
// captures (REGISTER, presence SUBSCRIBE/NOTIFY, INVITE/ACK/BYE, CANCEL, a phone reboot).
// Run:  node test/sim.js        (needs nothing installed; uses 127.0.0.1-3 loopback addresses)
const dgram = require('dgram');
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const sip = require('../lib/sip');
const { Middleman } = require('../lib/proxy');
const { createLogger } = require('../lib/log');
const { ParkRule } = require('../lib/rules/park');
const { RebootRule } = require('../lib/rules/reboot');
const { BlfRule } = require('../lib/rules/blf');
const { KeysRule, parseContacts } = require('../lib/rules/keys');
const http = require('http');
const { startProvisioning } = require('../lib/provision');
const { md5, parseChallenge } = require('../lib/digest');

const PHONE_IP = '127.0.0.1', MM_IP = '127.0.0.2', UP_IP = '127.0.0.3';
const DOMAIN = 'yourpbx.ras.yeastar.com';
const verbose = process.argv.includes('-v');

// ---------- tiny UDP endpoint with an inbox ----------
async function endpoint(ip, port = 0) {
  const s = dgram.createSocket('udp4');
  await new Promise(r => s.bind(port, ip, r));
  const inbox = [], waiters = [];
  s.on('message', (b, rinfo) => {
    const m = sip.parse(b); m.rinfo = rinfo;
    const w = waiters.findIndex(x => x.pred(m));
    if (w >= 0) waiters.splice(w, 1)[0].resolve(m); else inbox.push(m);
  });
  return {
    sock: s, port: s.address().port,
    send: (m, host, port) => new Promise(r => s.send(typeof m === 'string' ? Buffer.from(m, 'latin1') : sip.serialize(m), port, host, r)),
    wait: (pred, ms = 1500) => new Promise((resolve, reject) => {
      const i = inbox.findIndex(pred);
      if (i >= 0) return resolve(inbox.splice(i, 1)[0]);
      const w = { pred, resolve };
      waiters.push(w);
      setTimeout(() => { const k = waiters.indexOf(w); if (k >= 0) { waiters.splice(k, 1); reject(new Error('timeout waiting for message')); } }, ms);
    }),
    // assert that nothing matching pred arrives within ms
    none: (pred, ms = 400) => new Promise((resolve, reject) => setTimeout(() => {
      const hit = inbox.find(pred);
      hit ? reject(new Error('unexpected message: ' + (hit.isResponse ? hit.status : hit.method + ' ' + hit.uri))) : resolve();
    }, ms)),
    close: () => s.close(),
  };
}

// build a response to a request (like a real UA / SBC would), adding received/rport to the top Via
function respond(req, status, reason, extra = [], toTag = 'uas' + Math.random().toString(36).slice(2, 8)) {
  const headers = [];
  let first = true;
  for (const h of req.headers) {
    const n = sip.canon(h.name);
    if (n === 'via') {
      if (first && req.rinfo) {
        const parts = sip.splitList(h.value);
        parts[0] = parts[0].replace(/;rport(?=;|$)/, `;rport=${req.rinfo.port}`) + `;received=${req.rinfo.address}`;
        headers.push({ name: h.name, value: parts.join(', ') });
      } else headers.push({ ...h });
      first = false;
    } else if (n === 'to') headers.push({ name: 'To', value: /;tag=/.test(h.value) ? h.value : `${h.value};tag=${toTag}` });
    else if (['from', 'call-id', 'cseq'].includes(n)) headers.push({ ...h });
  }
  return { isResponse: true, status, reason, headers: headers.concat(extra), body: '' };
}

const phoneReq = (method, uri, phonePort, callId, cseq, extra = '', body = '') =>
  `${method} ${uri} SIP/2.0\r\n` +
  `Via: SIP/2.0/UDP ${PHONE_IP}:${phonePort};branch=z9hG4bK${Math.random().toString(16).slice(2, 12)};rport\r\n` +
  `Max-Forwards: 70\r\n` +
  `From: NEC Test <sip:1000@${DOMAIN}:5060>;tag=f98485fea9\r\n` +
  `To: <${uri.replace(/;.*$/, '')}>\r\n` +
  `Call-ID: ${callId}\r\nCSeq: ${cseq} ${method}\r\n` +
  `Contact: NEC Test <sip:1000@${PHONE_IP}:5060;transport=udp>\r\n` +
  `User-Agent: NECSDT900_ITK-6DG/5.3.4.3_1C7C98000001\r\n` + extra +
  `Content-Length: ${body.length}\r\n\r\n${body}`;

async function run() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'necmm-'));
  const log = createLogger({ dir: path.join(tmp, 'logs'), quiet: !verbose });
  const up = await endpoint(UP_IP);
  const mm = new Middleman({ listenIp: MM_IP, listenPort: 0, advertiseIp: MM_IP,
    upstreamHost: UP_IP, upstreamPort: up.port, stateFile: path.join(tmp, 'state.json') }, log);
  // fake lockdown relay (records what the middleman asks of it)
  const relayCalls = [];
  let relayDuress = false;   // the fake relay's duress state (toggle)
  const relaySrv = http.createServer((req, res) => { relayCalls.push(req.url);
    if (req.url.startsWith('/duress')) { relayDuress = !relayDuress; return res.end(relayDuress ? 'Duress sent' : 'Duress cleared'); }
    res.end('OK'); });
  await new Promise(r => relaySrv.listen(0, '127.0.0.1', r));
  const { LockdownRule } = require('../lib/rules/lockdown');
  const lockdown = new LockdownRule(mm, { relay: `http://127.0.0.1:${relaySrv.address().port}`, pushPort: 0, pushPass: 'pushpw', blinkMs: 300, duressShowMs: 400 });
  mm.addRule(lockdown);
  mm.addRule(new ParkRule(mm, { slots: ['6000-6002'], keyAsDialog: true }, { '1000': 'secret' }));
  // fake DT900 web page: login returns a frameset with session=5705, reboot is a GET
  // behaves like the real DT900: default password -> Change Password page (session in a hidden input),
  // set=new_pass changes it, wrong passwords count down data-attemptsadmin
  const DEFAULT_PW = '6633222';
  const web = { reboots: 0, logins: 0, pw: 'pw123', attempts: 3, posts: [], contacts: [
    { index: '101', name: 'Park 03', number: '6000', speed: '3', monitor: '1' },
    { index: '103', name: 'Staff One', number: '7805', speed: '4', monitor: '1' } ] };
  const webSrv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x');
    const q = (k) => u.searchParams.get(k);
    if (q('username') === 'ADMIN') {
      web.logins++;
      if (web.attempts === 0) return res.end('<input type="hidden" id="authflag" value="0" data-attemptsuser="3" data-attemptsadmin="0" data-attemptsdev="3">');
      if (q('password') === web.pw && web.pw === DEFAULT_PW)
        return res.end('<input type="hidden" name="session" id="session" value="6776" ><input type="hidden" name="oldpasswordlabel" id="oldpasswordlabel" value="6633222" ><b>Change Password</b>');
      if (q('password') === web.pw) { web.attempts = 3; return res.end('<frameset><frame src="./menu.cgi?session=5705" name="left"><frame src="./index.cgi?session=5705&config=6010000"></frameset>'); }
      web.attempts--;
      return res.end(`<input type="hidden" id="authflag" value="0" data-attemptsuser="3" data-attemptsadmin="${web.attempts}" data-attemptsdev="3">`);
    }
    if (q('session') === '6776' && q('set') === 'new_pass' && /^\d{7,32}$/.test(q('item'))) { web.pw = q('item'); return res.end(''); }
    if (q('session') === '5705' && q('set') === 'reboot' && q('item') === '0') { web.reboots++; return res.end(''); }
    // Contact List page (BLF keys): built from web.contacts, saved with a JSON POST like the real DT900
    if (q('session') === '5705' && q('config') === 'c020000') {
      const tpl = fs.readFileSync(path.join(__dirname, 'fixtures/dt900-contact-list.html'), 'utf8');
      const head = tpl.split('<tbody id="appendafter">')[0], tail = tpl.slice(tpl.indexOf('</tbody>'));
      const row = (c, i) => `<tr style="display:none;"><input type="hidden" value="${c.index}" class="index"></tr>\n<tr><td>${i + 1}</td>` +
        `<td><input type="tel" class="name" value="${c.name.replace(/"/g, '&quot;')}" maxlength="24"></td><td><input type="tel" class="number" onkeypress='return event.charCode >= 48 && event.charCode <= 57' value="${c.number}" maxlength="24"></td>` +
        `<td><input type="number" class="speedDial" onkeypress='return event.charCode >= 48' value="${c.speed}" min="0" max="99"></td><td>` +
        `<button class="btn btn-sm btn-default dropdown-toggle monitor monitortxt" type="button" id="dropdownMenuButton" data-toggle="dropdown" value="${c.monitor}">Visual</button></td></tr>\n`;
      return res.end(head + '<tbody id="appendafter">\n' + web.contacts.map(row).join('') + tail);
    }
    if (req.method === 'POST' && u.pathname === '/index.cgi') {
      let b = ''; req.on('data', c => b += c);
      return req.on('end', () => {
        web.posts.push({ type: req.headers['content-type'], xhr: req.headers['x-requested-with'], body: b });
        const j = JSON.parse(b);
        if (j.session_id !== '5705') { res.statusCode = 403; return res.end(); }
        const e = { index: j.index, name: j.name, number: j.contactNo, speed: j.speed, monitor: j.monitor };
        const at = web.contacts.findIndex(c => c.index === j.index);
        if (at >= 0) web.contacts[at] = e; else web.contacts.push(e);
        res.end('');
      });
    }
    res.statusCode = 404; res.end();
  });
  await new Promise(r => webSrv.listen(0, PHONE_IP, r));
  const blf = new BlfRule(mm); mm.addRule(blf);
  const { DndRule } = require('../lib/rules/dnd');
  mm.addRule(new DndRule(mm));
  const reboot = new RebootRule(mm, { username: 'ADMIN', password: 'pw123', webPort: webSrv.address().port });
  mm.addRule(reboot);
  // listenPort 0 = any free port for the test; read back the real one
  await mm.start(); mm.cfg.listenPort = mm.sock.address().port;
  lockdown.start(tmp); await new Promise(r => setTimeout(r, 300)); lockdown.cfg.pushPort = lockdown.server.address().port;
  const MM_PORT = mm.cfg.listenPort;
  let phone = await endpoint(PHONE_IP);
  const results = [];
  const test = async (name, fn) => { try { await fn(); results.push(['PASS', name]); } catch (e) { results.push(['FAIL', name + ' -> ' + e.message]); } };

  let flowAddr;   // where the Yeastar sees this phone coming from

  await test('REGISTER goes up with middleman Via + flow Contact, 200 OK comes back to the phone', async () => {
    await phone.send(phoneReq('REGISTER', `sip:${DOMAIN}:5060`, phone.port, 'reg1@nec', 1, 'Expires: 3600\r\n'), MM_IP, MM_PORT);
    const r = await up.wait(m => m.method === 'REGISTER');
    flowAddr = r.rinfo;
    const vias = sip.getAll(r, 'via').flatMap(h => sip.splitList(h.value));
    assert.strictEqual(vias.length, 2, 'two Vias upstream');
    assert.ok(vias[0].startsWith(`SIP/2.0/UDP ${MM_IP}:${flowAddr.port};branch=z9hG4bK-nec`), 'top Via is the middleman flow socket');
    assert.ok(vias[1].includes(PHONE_IP), 'phone Via kept second');
    assert.strictEqual(sip.get(r, 'max-forwards'), '69');
    assert.strictEqual(sip.get(r, 'contact'), `NEC Test <sip:1000@${MM_IP}:${flowAddr.port};transport=udp>`);
    await up.send(respond(r, 200, 'OK', [{ name: 'Contact', value: sip.get(r, 'contact') + ';expires=3600' }]), r.rinfo.address, r.rinfo.port);
    const ok = await phone.wait(m => m.isResponse && m.status === 200);
    const pv = sip.getAll(ok, 'via').flatMap(h => sip.splitList(h.value));
    assert.strictEqual(pv.length, 1, 'phone sees only its own Via');
    assert.ok(pv[0].includes(PHONE_IP));
    // the phone must find ITS OWN contact in the 200 OK, or it thinks the registration failed
    assert.strictEqual(sip.get(ok, 'contact'), `NEC Test <sip:1000@${PHONE_IP}:5060;transport=udp>;expires=3600`);
  });

  await test('Yeastar NOTIFY (presence) reaches the phone; phone 200 OK goes back to the Yeastar', async () => {
    const notify = `NOTIFY sip:1000@${DOMAIN}:5060 SIP/2.0\r\n` +
      `Via: SIP/2.0/UDP ${UP_IP}:${up.port};branch=z9hG4bK5b3b.de75\r\nMax-Forwards: 69\r\n` +
      `From: "7804" <sip:7804@${DOMAIN}>;tag=8aa6\r\nTo: "NEC Test" <sip:1000@${DOMAIN}>;tag=9b68\r\n` +
      `Call-ID: sub7804@nec\r\nCSeq: 8513 NOTIFY\r\nContact: <sip:${DOMAIN}:5060>\r\nEvent: presence\r\n` +
      `Subscription-State: active;expires=2866\r\nContent-Type: application/xpidf+xml\r\n`;
    const body = '<presence><atom id="7804"><address><status status="inuse" /></address></atom></presence>';
    await up.send(notify + `Content-Length: ${body.length}\r\n\r\n${body}`, flowAddr.address, flowAddr.port);
    const n = await phone.wait(m => m.method === 'NOTIFY');
    assert.strictEqual(n.rinfo.address, MM_IP, 'arrives from the middleman');
    assert.ok(sip.topVia(n).params.branch.startsWith('z9hG4bK-nec'), 'middleman Via on top');
    assert.match(sip.get(n, 'contact'), new RegExp(`^<sip:7804@${MM_IP.replace(/\./g, '\\.')}:${MM_PORT};mmt=[0-9a-f]{10}>$`), 'Contact points at middleman, shows 7804 not an internal name');
    assert.strictEqual(n.body, body, 'body untouched');
    assert.strictEqual(n.uri, `sip:1000@${DOMAIN}:5060`, 'phone on the real domain: no domain rewrite towards it');
    await phone.send(respond(n, 200, 'OK'), n.rinfo.address, n.rinfo.port);
    const ok = await up.wait(m => m.isResponse && sip.method(m) === 'NOTIFY');
    assert.strictEqual(sip.getAll(ok, 'via').flatMap(h => sip.splitList(h.value)).length, 1, 'Yeastar sees only its own Via');
    assert.strictEqual(ok.rinfo.port, flowAddr.port, 'from the same flow socket');
  });

  let dialogTarget;
  await test('INVITE out, 200 OK Contact rewritten, ACK + BYE return with the real target', async () => {
    const sdp = 'v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 30000 RTP/AVP 9 0 101\r\na=sendrecv\r\n';
    await phone.send(phoneReq('INVITE', `sip:7802@${DOMAIN}:5060`, phone.port, 'call1@nec', 20, 'Content-Type: application/sdp\r\n', sdp), MM_IP, MM_PORT);
    const inv = await up.wait(m => m.method === 'INVITE');
    assert.strictEqual(inv.body, sdp, 'SDP untouched');
    const ok = respond(inv, 200, 'OK', [{ name: 'Contact', value: `<sip:7802@${DOMAIN}:5060>` }], 'b8c1');
    await up.send(ok, inv.rinfo.address, inv.rinfo.port);
    const pok = await phone.wait(m => m.isResponse && sip.method(m) === 'INVITE');
    dialogTarget = sip.splitAddr(sip.get(pok, 'contact')).uri;
    assert.ok(dialogTarget.startsWith(`sip:7802@${MM_IP}:`) && /;mmt=/.test(dialogTarget), 'phone gets a middleman target that still shows 7802: ' + dialogTarget);
    await phone.send(phoneReq('ACK', dialogTarget, phone.port, 'call1@nec', 20), MM_IP, MM_PORT);
    const ack = await up.wait(m => m.method === 'ACK');
    assert.strictEqual(ack.uri, `sip:7802@${DOMAIN}:5060`, 'ACK Request-URI restored');
    await phone.send(phoneReq('BYE', dialogTarget, phone.port, 'call1@nec', 21), MM_IP, MM_PORT);
    const bye = await up.wait(m => m.method === 'BYE');
    assert.strictEqual(bye.uri, `sip:7802@${DOMAIN}:5060`, 'BYE Request-URI restored');
    await up.send(respond(bye, 200, 'OK'), bye.rinfo.address, bye.rinfo.port);
    await phone.wait(m => m.isResponse && sip.method(m) === 'BYE');
  });

  await test('No internal names reach the phone, and a dropped ;mmt parameter still routes by Call-ID', async () => {
    await phone.send(phoneReq('INVITE', `sip:7805@${DOMAIN}:5060`, phone.port, 'nm1@nec', 50), MM_IP, MM_PORT);
    const inv = await up.wait(m => m.method === 'INVITE' && sip.get(m, 'call-id') === 'nm1@nec');
    await up.send(respond(inv, 200, 'OK', [{ name: 'Contact', value: `<sip:${DOMAIN}:5060>` }], 'r7805'), inv.rinfo.address, inv.rinfo.port);
    const ok = await phone.wait(m => m.isResponse && sip.get(m, 'call-id') === 'nm1@nec');
    const c = sip.get(ok, 'contact');
    assert.ok(!/mm\./.test(c) && c.startsWith(`<sip:7805@${MM_IP}:`), 'Contact shows the far end (7805): ' + c);
    const bare = `sip:7805@${MM_IP}:${MM_PORT}`;              // as if the phone stripped ;mmt=
    await phone.send(phoneReq('BYE', bare, phone.port, 'nm1@nec', 51).replace(/^To: .*$/m, `To: <sip:7805@${DOMAIN}:5060>;tag=r7805`), MM_IP, MM_PORT);
    const bye = await up.wait(m => m.method === 'BYE' && sip.get(m, 'call-id') === 'nm1@nec');
    assert.strictEqual(bye.uri, `sip:${DOMAIN}:5060`, 'BYE restored to the real target by Call-ID');
  });

  await test('CANCEL gets the same upstream branch as its INVITE', async () => {
    const inv = phoneReq('INVITE', `sip:7804@${DOMAIN}:5060`, phone.port, 'call2@nec', 30);
    const br = /branch=([^;\r]+)/.exec(inv)[1];
    await phone.send(inv, MM_IP, MM_PORT);
    const upInv = await up.wait(m => m.method === 'INVITE');
    const cancel = inv.replace(/^INVITE/, 'CANCEL').replace(/CSeq: 30 INVITE/, 'CSeq: 30 CANCEL').replace(/branch=[^;\r]+/, 'branch=' + br);
    await phone.send(cancel, MM_IP, MM_PORT);
    const upCancel = await up.wait(m => m.method === 'CANCEL');
    assert.strictEqual(sip.topVia(upCancel).params.branch, sip.topVia(upInv).params.branch);
  });

  await test('Hang up while ringing: BYE after CANCEL/487 is answered locally (the Yeastar ignores it); BYE on an answered call still goes up', async () => {
    const inv = phoneReq('INVITE', `sip:7802@${DOMAIN}:5060`, phone.port, 'ring1@nec', 40);
    await phone.send(inv, MM_IP, MM_PORT);
    const upInv = await up.wait(m => m.method === 'INVITE' && sip.get(m, 'call-id') === 'ring1@nec');
    await up.send(respond(upInv, 180, 'Ringing', [{ name: 'Contact', value: `<sip:7802@${DOMAIN}:5060>` }], 'rg1'), upInv.rinfo.address, upInv.rinfo.port);
    await phone.wait(m => m.isResponse && m.status === 180 && sip.get(m, 'call-id') === 'ring1@nec');
    await up.send(respond(upInv, 487, 'Request Terminated', [], 'rg1'), upInv.rinfo.address, upInv.rinfo.port);
    await phone.wait(m => m.isResponse && m.status === 487 && sip.get(m, 'call-id') === 'ring1@nec');
    await phone.send(phoneReq('BYE', `sip:7802@${MM_IP}:${MM_PORT}`, phone.port, 'ring1@nec', 41), MM_IP, MM_PORT);
    const r = await phone.wait(m => m.isResponse && sip.get(m, 'call-id') === 'ring1@nec' && sip.get(m, 'cseq') === '41 BYE');
    assert.strictEqual(r.status, 200);
    await up.none(m => m.method === 'BYE' && sip.get(m, 'call-id') === 'ring1@nec', 300);
    // call1@nec was answered (200 OK) earlier - its BYE must still reach the Yeastar
    await phone.send(phoneReq('BYE', dialogTarget, phone.port, 'call1@nec', 99), MM_IP, MM_PORT);
    await up.wait(m => m.method === 'BYE' && sip.get(m, 'call-id') === 'call1@nec');
  });

  await test('ONSITE PROXY on the same machine: only the port tells the middleman (5080) and the proxy (5060) apart', async () => {
    const m2 = new Middleman({ listenIp: MM_IP, listenPort: 0, advertiseIp: MM_IP, upstreamHost: MM_IP, upstreamPort: 5060,
      domainRewrite: { enabled: false }, stateFile: path.join(tmp, 'state-proxy.json') }, log);
    assert.strictEqual(m2.sameHostAsUpstream, true);
    assert.strictEqual(m2.isUs(MM_IP, 5080), true, 'middleman port');
    assert.strictEqual(m2.isUs(MM_IP, 5060), false, 'proxy port');
    assert.strictEqual(m2.isUs(MM_IP, undefined), false, 'no port = 5060 = the proxy');
    assert.strictEqual(m2.dr, null, 'no domain rewrite in proxy mode');
    assert.strictEqual(mm.isUs(MM_IP, undefined), true, 'normal (remote) mode unchanged');
  });

  await test('LOCKDOWN: Lockdown/Duress keys answered by the middleman; relay push flashes the key; Duress press goes to the relay', async () => {
    mm.notePhone(PHONE_IP, { mac: '1C7C98000001', name: 'Room 12', ext: '1000' });
    await new Promise(r => setTimeout(r, 200));
    assert.ok(relayCalls.some(u => u.startsWith('/register?') && u.includes('mac=1C7C98000001') && u.includes('key=5') && u.includes('dkey=6') && u.includes('name=Room+12')), 'registered with relay: ' + relayCalls.join(' '));
    const reg = new URLSearchParams(relayCalls.find(u => u.startsWith('/register?')).split('?')[1]);
    assert.strictEqual(reg.get('ip'), `${MM_IP}:${lockdown.cfg.pushPort}/nec/1C7C98000001`);
    // the phone subscribes to its Lockdown key: answered here, never sent to the Yeastar
    await phone.send(phoneReq('SUBSCRIBE', `sip:*8801@${DOMAIN}:5060`, phone.port, 'ldsub@nec', 1, 'Accept: application/xpidf+xml\r\nEvent: presence\r\nExpires: 3600\r\n'), MM_IP, MM_PORT);
    const ok = await phone.wait(m => m.isResponse && sip.get(m, 'call-id') === 'ldsub@nec');
    assert.strictEqual(ok.status, 200); assert.ok(/tag=/.test(sip.get(ok, 'to')));
    const n0 = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'ldsub@nec');
    assert.ok(n0.body.includes('status="open"'), 'starts off');
    await phone.send(respond(n0, 200, 'OK'), n0.rinfo.address, n0.rinfo.port);
    await up.none(m => sip.get(m, 'call-id') === 'ldsub@nec', 200);
    // relay pushes "lockdown on" (Yealink XML over HTTPS, Basic auth after a 401) -> key flashes red/off
    const push = (xml, auth) => new Promise((resolve, reject) => {
      const req = require('https').request({ host: '127.0.0.1', port: lockdown.cfg.pushPort, method: 'POST', path: '/nec/1C7C98000001/servlet?push=xml', rejectUnauthorized: false,
        headers: auth ? { Authorization: 'Basic ' + Buffer.from(auth).toString('base64') } : {} }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
      req.on('error', reject); req.end(xml); });
    assert.strictEqual(await push('<x/>'), 401, 'asks for a password');
    assert.strictEqual(await push('<x/>', 'admin:wrong'), 401);
    assert.strictEqual(await push('<YealinkIPPhoneExecute Beep="no"><ExecuteItem URI="Led:LINE5_GREEN=off"/><ExecuteItem URI="Led:LINE5_RED=fastflash"/></YealinkIPPhoneExecute>', 'admin:pushpw'), 200);
    const seen = [];
    for (let i = 0; i < 4; i++) { const n = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'ldsub@nec', 1000); seen.push(/inuse/.test(n.body) ? 'red' : 'off'); await phone.send(respond(n, 200, 'OK'), n.rinfo.address, n.rinfo.port); }
    assert.deepStrictEqual(seen, ['red', 'off', 'red', 'off'], 'flashing');
    await push('<YealinkIPPhoneExecute Beep="no"><ExecuteItem URI="Led:LINE5_RED=off"/></YealinkIPPhoneExecute>', 'admin:pushpw');
    const nOff = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'ldsub@nec' && /status="open"/.test(m.body), 1500);
    await phone.send(respond(nOff, 200, 'OK'), nOff.rinfo.address, nOff.rinfo.port);
    await new Promise(r => setTimeout(r, 500));
    // the phone watches its Duress key too
    await phone.send(phoneReq('SUBSCRIBE', `sip:*8802@${DOMAIN}:5060`, phone.port, 'drsub@nec', 1, 'Accept: application/xpidf+xml\r\nEvent: presence\r\nExpires: 3600\r\n'), MM_IP, MM_PORT);
    await phone.wait(m => m.isResponse && sip.get(m, 'call-id') === 'drsub@nec');
    const d0 = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'drsub@nec');
    assert.ok(d0.body.includes('status="open"'), 'duress starts off');
    await phone.send(respond(d0, 200, 'OK'), d0.rinfo.address, d0.rinfo.port);
    const press = async (cid) => {
      await phone.send(phoneReq('INVITE', `sip:*8802@${DOMAIN}:5060`, phone.port, cid, 1), MM_IP, MM_PORT);
      const dec = await phone.wait(m => m.isResponse && sip.get(m, 'call-id') === cid);
      assert.strictEqual(dec.status, 603);
      await phone.send(phoneReq('ACK', `sip:*8802@${DOMAIN}:5060`, phone.port, cid, 1), MM_IP, MM_PORT);
      await up.none(m => sip.get(m, 'call-id') === cid, 300);
    };
    const duressNotify = async (want) => { const n = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'drsub@nec', 1500);
      await phone.send(respond(n, 200, 'OK'), n.rinfo.address, n.rinfo.port); assert.strictEqual(/inuse/.test(n.body) ? 'red' : 'off', want); };
    // 1st press: relay told, key goes red and STAYS red (longer than the old few-second confirmation)
    await press('duress1@nec');
    assert.ok(relayCalls.includes('/duress?mac=1C7C98000001&action=toggle'), 'relay told: ' + relayCalls.join(' '));
    await duressNotify('red');
    await phone.none(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'drsub@nec', 700);
    // Reception clears it (CLEAR ALL / CLEAR ROOM): relay pushes the Duress key off
    await push('<YealinkIPPhoneExecute Beep="no"><ExecuteItem URI="Led:LINE6_RED=off"/></YealinkIPPhoneExecute>', 'admin:pushpw');
    await duressNotify('off');
    relayDuress = false;
    // pressed again from the room: on, then a second press clears it from the room
    await press('duress2@nec'); await duressNotify('red');
    await press('duress3@nec'); await duressNotify('off');
    // a relay "on" push for the Duress key (e.g. after the phone rebooted) turns it red, and the Lockdown key is untouched
    await push('<YealinkIPPhoneExecute Beep="no"><ExecuteItem URI="Led:LINE6_RED=on"/></YealinkIPPhoneExecute>', 'admin:pushpw');
    await duressNotify('red');
    await phone.none(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'ldsub@nec', 300);
    // unsubscribe
    await phone.send(phoneReq('SUBSCRIBE', `sip:*8801@${DOMAIN}:5060`, phone.port, 'ldsub@nec', 2, 'Event: presence\r\nExpires: 0\r\n').replace(/^(To: <[^>]+>)/m, `$1;tag=${/tag=([^;>\s]+)/.exec(sip.get(ok, 'to'))[1]}`), MM_IP, MM_PORT);
    const bye = await phone.wait(m => m.isResponse && sip.get(m, 'call-id') === 'ldsub@nec' && sip.get(m, 'cseq') === '2 SUBSCRIBE');
    assert.strictEqual(bye.status, 200);
    const nt = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'ldsub@nec' && /terminated/.test(sip.get(m, 'subscription-state')), 1500);
    await phone.send(respond(nt, 200, 'OK'), nt.rinfo.address, nt.rinfo.port);
  });

  await test('DND: dialling *93 turns the message lamp on (Yeastar voicemail NOTIFYs kept on), *91 puts it back', async () => {
    const mwi = (cseq, yes) => { const b = `Messages-Waiting: ${yes ? 'yes' : 'no'}\r\nMessage-Account: sip:*2@${DOMAIN}\r\nVoice-Message: ${yes ? 1 : 0}/0 (0/0)\r\n`;
      return `NOTIFY sip:1000@${DOMAIN}:5060 SIP/2.0\r\nVia: SIP/2.0/UDP ${UP_IP}:${up.port};branch=z9hG4bKmwi${cseq}\r\nMax-Forwards: 69\r\n` +
      `From: <sip:1000@${DOMAIN}>;tag=ysmwi\r\nTo: <sip:1000@${DOMAIN}>;tag=necmwi\r\nCall-ID: mwi@nec\r\nCSeq: ${cseq} NOTIFY\r\n` +
      `Contact: <sip:${DOMAIN}:5060>\r\nEvent: message-summary\r\nSubscription-State: active;expires=3600\r\nContent-Type: application/simple-message-summary\r\n` +
      `Content-Length: ${b.length}\r\n\r\n${b}`; };
    // the Yeastar's normal voicemail NOTIFY (no messages) passes through untouched
    await up.send(mwi(1, false), flowAddr.address, flowAddr.port);
    let n = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'mwi@nec');
    assert.ok(/Messages-Waiting: no/.test(n.body)); await phone.send(respond(n, 200, 'OK'), n.rinfo.address, n.rinfo.port);
    await up.wait(m => m.isResponse && sip.get(m, 'call-id') === 'mwi@nec' && sip.get(m, 'cseq') === '1 NOTIFY');
    // *93: the call still goes to the Yeastar, and the lamp comes on
    await phone.send(phoneReq('INVITE', `sip:*93@${DOMAIN}:5060`, phone.port, 'dnd93@nec', 1), MM_IP, MM_PORT);
    await up.wait(m => m.method === 'INVITE' && sip.get(m, 'call-id') === 'dnd93@nec');
    n = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'mwi@nec');
    assert.ok(/Messages-Waiting: yes/.test(n.body), 'lamp on'); assert.strictEqual(sip.get(n, 'cseq'), '2 NOTIFY');
    await phone.send(respond(n, 200, 'OK'), n.rinfo.address, n.rinfo.port);
    await up.none(m => m.isResponse && sip.get(m, 'call-id') === 'mwi@nec' && sip.get(m, 'cseq') !== '1 NOTIFY', 200);
    // the Yeastar sends "no messages" again during DND: lamp stays on; CSeq shifted, reply shifted back
    await up.send(mwi(2, false), flowAddr.address, flowAddr.port);
    n = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'mwi@nec');
    assert.ok(/Messages-Waiting: yes/.test(n.body), 'still on during DND'); assert.strictEqual(sip.get(n, 'cseq'), '3 NOTIFY');
    assert.strictEqual(+sip.get(n, 'content-length'), Buffer.byteLength(n.body, 'latin1'));
    await phone.send(respond(n, 200, 'OK'), n.rinfo.address, n.rinfo.port);
    await up.wait(m => m.isResponse && sip.get(m, 'call-id') === 'mwi@nec' && sip.get(m, 'cseq') === '2 NOTIFY');
    // *91: lamp back to the real voicemail state (none)
    await phone.send(phoneReq('INVITE', `sip:*91@${DOMAIN}:5060`, phone.port, 'dnd91@nec', 1), MM_IP, MM_PORT);
    await up.wait(m => m.method === 'INVITE' && sip.get(m, 'call-id') === 'dnd91@nec');
    n = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'mwi@nec');
    assert.ok(/Messages-Waiting: no/.test(n.body), 'lamp off'); await phone.send(respond(n, 200, 'OK'), n.rinfo.address, n.rinfo.port);
  });

  // ---------- PARK (flow taken from the DT900 capture) ----------
  await test('PARK: hold + call to 6000 becomes a Yealink-style REFER; both calls end cleanly on the phone', async () => {
    const sdp = (dir) => `v=0\r\nc=IN IP4 ${PHONE_IP}\r\nm=audio 30000 RTP/AVP 96 97 9 0 8 18 101\r\na=${dir}\r\n`;
    const FROM = `NEC Test <sip:1000@${DOMAIN}:5060>;tag=f98485fea9`;
    // 1. the call: NEC -> 7802, answered
    await phone.send(phoneReq('INVITE', `sip:7802@${DOMAIN}:5060`, phone.port, 'pk1@nec', 100, 'Content-Type: application/sdp\r\n', sdp('sendrecv')), MM_IP, MM_PORT);
    const inv = await up.wait(m => m.method === 'INVITE' && sip.get(m, 'call-id') === 'pk1@nec');
    await up.send(respond(inv, 200, 'OK', [{ name: 'Contact', value: `<sip:7802@${DOMAIN}:5060>` }], 'remote1'), inv.rinfo.address, inv.rinfo.port);
    const ok = await phone.wait(m => m.isResponse && sip.get(m, 'call-id') === 'pk1@nec');
    const target = sip.splitAddr(sip.get(ok, 'contact')).uri;
    const inDlg = (method, cseq, extra = '', body = '') =>
      phoneReq(method, target, phone.port, 'pk1@nec', cseq, extra, body).replace(/^To: .*$/m, `To: <sip:7802@${DOMAIN}:5060>;tag=remote1`);
    await phone.send(inDlg('ACK', 100), MM_IP, MM_PORT);
    await up.wait(m => m.method === 'ACK' && sip.get(m, 'call-id') === 'pk1@nec');
    // 2. park key pressed: the NEC puts the call on hold ...
    await phone.send(inDlg('INVITE', 101, 'Content-Type: application/sdp\r\n', sdp('sendonly')), MM_IP, MM_PORT);
    const hold = await up.wait(m => m.method === 'INVITE' && /sendonly/.test(m.body));
    await up.send(respond(hold, 200, 'OK', [{ name: 'Contact', value: `<sip:7802@${DOMAIN}:5060>` }]), hold.rinfo.address, hold.rinfo.port);
    await phone.wait(m => m.isResponse && sip.method(m) === 'INVITE' && sip.get(m, 'call-id') === 'pk1@nec');
    // ... and calls 6000 as a NEW call
    await phone.send(phoneReq('INVITE', `sip:6000@${DOMAIN}:5060`, phone.port, 'pk2@nec', 1, 'Content-Type: application/sdp\r\n', sdp('sendrecv')), MM_IP, MM_PORT);
    await phone.wait(m => m.isResponse && m.status === 100 && sip.get(m, 'call-id') === 'pk2@nec');
    // 3. the Yeastar gets a REFER on the held call - first unauthenticated, we challenge it
    const r1 = await up.wait(m => m.method === 'REFER');
    assert.strictEqual(sip.get(r1, 'call-id'), 'pk1@nec', 'REFER is on the held call');
    assert.strictEqual(r1.uri, `sip:7802@${DOMAIN}:5060`, 'REFER goes to the far end');
    assert.strictEqual(sip.get(r1, 'refer-to'), `<sip:6000@${DOMAIN}:5060>`, 'Refer-To the slot, like the Yealink');
    assert.ok(/tag=f98485fea9/.test(sip.get(r1, 'from')) && /tag=remote1/.test(sip.get(r1, 'to')), 'dialog tags');
    assert.strictEqual(sip.get(r1, 'cseq'), '102 REFER', 'CSeq continues after the hold re-INVITE');
    await up.send(respond(r1, 401, 'Unauthorized', [{ name: 'WWW-Authenticate', value: 'Digest realm="YSAsterisk",nonce="abc123",opaque="op1",algorithm=md5,qop="auth"' }]), r1.rinfo.address, r1.rinfo.port);
    const r2 = await up.wait(m => m.method === 'REFER');
    const a = parseChallenge(sip.get(r2, 'authorization'));
    const expect = md5(`${md5('1000:YSAsterisk:secret')}:abc123:${a.nc}:${a.cnonce}:auth:${md5(`REFER:${a.uri}`)}`);
    assert.strictEqual(a.response, expect, 'digest response correct');
    assert.strictEqual(sip.get(r2, 'cseq'), '103 REFER');
    // 4. Yeastar accepts and reports the transfer (sipfrag) - the middleman answers the NOTIFY itself
    await up.send(respond(r2, 202, 'Accepted'), r2.rinfo.address, r2.rinfo.port);
    const frag = `NOTIFY sip:1000@${MM_IP}:${flowAddr.port} SIP/2.0\r\nVia: SIP/2.0/UDP ${UP_IP}:${up.port};branch=z9hG4bKfrag1\r\n` +
      `From: <sip:7802@${DOMAIN}>;tag=remote1\r\nTo: ${FROM}\r\nCall-ID: pk1@nec\r\nCSeq: 5 NOTIFY\r\nEvent: refer\r\n` +
      `Subscription-State: terminated;reason=noresource\r\nContent-Type: message/sipfrag;version=2.0\r\nContent-Length: 16\r\n\r\nSIP/2.0 200 OK\r\n`;
    await up.send(frag, flowAddr.address, flowAddr.port);
    await up.wait(m => m.isResponse && sip.method(m) === 'NOTIFY' && sip.get(m, 'call-id') === 'pk1@nec');
    // 5. held call is closed towards the Yeastar ...
    const bye = await up.wait(m => m.method === 'BYE' && sip.get(m, 'call-id') === 'pk1@nec');
    assert.strictEqual(sip.get(bye, 'cseq'), '104 BYE');
    await up.send(respond(bye, 200, 'OK'), bye.rinfo.address, bye.rinfo.port);
    // ... and towards the phone (as if the far end hung up)
    const pbye = await phone.wait(m => m.method === 'BYE' && sip.get(m, 'call-id') === 'pk1@nec');
    assert.strictEqual(pbye.uri, `sip:1000@${PHONE_IP}:5060;transport=udp`);
    assert.ok(/tag=remote1/.test(sip.get(pbye, 'from')) && /tag=f98485fea9/.test(sip.get(pbye, 'to')), 'BYE from the far end to the phone');
    await phone.send(respond(pbye, 200, 'OK'), pbye.rinfo.address, pbye.rinfo.port);
    // 6. phone's call to 6000 is answered (inactive) then hung up
    const pok = await phone.wait(m => m.isResponse && m.status === 200 && sip.get(m, 'call-id') === 'pk2@nec');
    assert.ok(/a=inactive/.test(pok.body), 'inactive SDP answer');
    const ptarget = sip.splitAddr(sip.get(pok, 'contact')).uri;
    await phone.send(phoneReq('ACK', ptarget, phone.port, 'pk2@nec', 1).replace(/^To: .*$/m, sip.getAll(pok, 'to')[0].name + ': ' + sip.get(pok, 'to')), MM_IP, MM_PORT);
    const pbye2 = await phone.wait(m => m.method === 'BYE' && sip.get(m, 'call-id') === 'pk2@nec');
    await phone.send(respond(pbye2, 200, 'OK'), pbye2.rinfo.address, pbye2.rinfo.port);
    // 7. none of the park-call traffic, the phone's 200s or the sipfrag leaked through
    await up.none(m => sip.get(m, 'call-id') === 'pk2@nec' || (m.isResponse && sip.get(m, 'call-id') === 'pk1@nec'));
    await phone.none(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'pk1@nec');
  });

  await test('PARK: calling 6001 with no call on hold (retrieve) passes straight through', async () => {
    await phone.send(phoneReq('INVITE', `sip:6001@${DOMAIN}:5060`, phone.port, 'rt1@nec', 1), MM_IP, MM_PORT);
    const inv = await up.wait(m => m.method === 'INVITE' && sip.get(m, 'call-id') === 'rt1@nec');
    assert.strictEqual(inv.uri, `sip:6001@${DOMAIN}:5060`);
  });

  await test('Yeastar BYE to the flow Contact reaches the phone with the phone\'s real URI', async () => {
    const bye = `BYE sip:1000@${MM_IP}:${flowAddr.port};transport=udp SIP/2.0\r\n` +
      `Via: SIP/2.0/UDP ${UP_IP}:${up.port};branch=z9hG4bKbye1\r\nMax-Forwards: 70\r\n` +
      `From: <sip:7802@${DOMAIN}>;tag=b8c1\r\nTo: <sip:1000@${DOMAIN}>;tag=f984\r\nCall-ID: call3@nec\r\nCSeq: 425 BYE\r\nContent-Length: 0\r\n\r\n`;
    await up.send(bye, flowAddr.address, flowAddr.port);
    const b = await phone.wait(m => m.method === 'BYE');
    assert.strictEqual(b.uri, `sip:1000@${PHONE_IP}:5060;transport=udp`);
  });

  await test('Phone reboot (new source port): Yeastar still sees the same address; NOTIFY reaches the new port', async () => {
    phone.close();
    phone = await endpoint(PHONE_IP);                  // new random port, like the DT900 after a reboot
    await phone.send(phoneReq('REGISTER', `sip:${DOMAIN}:5060`, phone.port, 'reg2@nec', 1, 'Expires: 3600\r\n'), MM_IP, MM_PORT);
    const r = await up.wait(m => m.method === 'REGISTER');
    assert.strictEqual(r.rinfo.port, flowAddr.port, 'same upstream socket after reboot');
    await up.send(respond(r, 200, 'OK'), r.rinfo.address, r.rinfo.port);
    await phone.wait(m => m.isResponse && m.status === 200);
    const notify = `NOTIFY sip:1000@${DOMAIN}:5060 SIP/2.0\r\nVia: SIP/2.0/UDP ${UP_IP}:${up.port};branch=z9hG4bKold1\r\n` +
      `From: "6000" <sip:6000@${DOMAIN}>;tag=4118\r\nTo: <sip:1000@${DOMAIN}>;tag=old\r\nCall-ID: oldsub@nec\r\nCSeq: 3741 NOTIFY\r\nEvent: presence\r\nContent-Length: 0\r\n\r\n`;
    await up.send(notify, flowAddr.address, flowAddr.port);
    const n = await phone.wait(m => m.method === 'NOTIFY');
    assert.ok(n, 'old subscription NOTIFY delivered to the rebooted phone (it can now answer 481 and end it)');
  });

  await test('REBOOT: Yeastar check-sync;reboot=true -> 200 OK to Yeastar, login + reboot on the phone web page', async () => {
    const notify = (n) => `NOTIFY sip:1000@${MM_IP}:${flowAddr.port} SIP/2.0\r\nVia: SIP/2.0/UDP ${UP_IP}:${up.port};branch=z9hG4bKcs${n}\r\n` +
      `From: <sip:1000@${DOMAIN}>;tag=cs${n}\r\nTo: <sip:1000@${DOMAIN}>\r\nCall-ID: cs${n}@ys\r\nCSeq: 1 NOTIFY\r\nEvent: check-sync;reboot=true\r\nContent-Length: 0\r\n\r\n`;
    await up.send(notify(1), flowAddr.address, flowAddr.port);
    await up.wait(m => m.isResponse && m.status === 200 && sip.get(m, 'call-id') === 'cs1@ys');
    for (let i = 0; i < 20 && !web.reboots; i++) await new Promise(r => setTimeout(r, 50));
    assert.strictEqual(web.logins, 1, 'logged in once'); assert.strictEqual(web.reboots, 1, 'reboot sent');
    await phone.none(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'cs1@ys');
    // a repeat within a minute (e.g. retransmission) does not reboot again
    await up.send(notify(2), flowAddr.address, flowAddr.port);
    await up.wait(m => m.isResponse && sip.get(m, 'call-id') === 'cs2@ys');
    await new Promise(r => setTimeout(r, 200));
    assert.strictEqual(web.reboots, 1, 'no second reboot');
  });

  await test('REBOOT: password list - phone back on its default password is still rebooted', async () => {
    const r2 = new RebootRule(mm, { username: 'ADMIN', password: ['my-custom', 'pw123'], webPort: webSrv.address().port });
    const before = web.reboots;
    const r = await r2.reboot(PHONE_IP, 'test');
    assert.strictEqual(r.ok, true); assert.strictEqual(web.reboots, before + 1);
  });

  await test('REBOOT: phone back on its default password -> middleman sets ours again, logs in, reboots', async () => {
    web.pw = DEFAULT_PW;                                            // phone fell back to the default
    const r3 = new RebootRule(mm, { username: 'ADMIN', password: ['7654321', DEFAULT_PW], webPort: webSrv.address().port });
    const before = web.reboots;
    const r = await r3.reboot(PHONE_IP, 'test');
    assert.strictEqual(r.ok, true, 'rebooted');
    assert.strictEqual(web.pw, '7654321', 'password set back to the configured one');
    assert.strictEqual(web.reboots, before + 1);
    web.pw = 'pw123';
  });

  await test('REBOOT: stops trying passwords before the phone locks its ADMIN login', async () => {
    web.attempts = 3;
    const r4 = new RebootRule(mm, { username: 'ADMIN', password: ['1111111', '2222222', '3333333', '4444444'], webPort: webSrv.address().port });
    const r = await r4.reboot(PHONE_IP, 'test');
    assert.strictEqual(r.ok, false);
    assert.ok(web.attempts >= 1, `not locked (attempts left ${web.attempts})`);
    web.attempts = 3;
  });

  await test('REBOOT: wrong phone password -> no reboot, clear message', async () => {
    const bad = new RebootRule(mm, { username: 'ADMIN', password: 'wrong', webPort: webSrv.address().port });
    const r = await bad.reboot(PHONE_IP, 'test');
    assert.strictEqual(r.ok, false); assert.strictEqual(r.error, 'login failed'); assert.strictEqual(web.reboots, 3);
  });

  await test('BLF TEST: inject a state on a key; the Yeastar\'s later NOTIFYs stay in order and replies are mapped back', async () => {
    const pres = (cseq, st) => `NOTIFY sip:1000@${DOMAIN}:5060 SIP/2.0\r\nVia: SIP/2.0/UDP ${UP_IP}:${up.port};branch=z9hG4bKblf${cseq}\r\nMax-Forwards: 69\r\n` +
      `From: "7804" <sip:7804@${DOMAIN}>;tag=ys7804\r\nTo: "NEC Test" <sip:1000@${DOMAIN}>;tag=nec7804\r\nCall-ID: blf7804@nec\r\nCSeq: ${cseq} NOTIFY\r\n` +
      `Contact: <sip:${DOMAIN}:5060>\r\nEvent: presence\r\nSubscription-State: active;expires=2866\r\nContent-Type: application/xpidf+xml\r\n` +
      `Content-Length: ${st.length}\r\n\r\n${st}`;
    const idle = '<presence><atom id="7804"><address><status status="open" /><msnsubstatus substatus="online" /></address></atom></presence>';
    // 1. the Yeastar's normal NOTIFY passes through unchanged
    await up.send(pres(100, idle), flowAddr.address, flowAddr.port);
    const n1 = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'blf7804@nec');
    assert.strictEqual(sip.get(n1, 'cseq'), '100 NOTIFY');
    await phone.send(respond(n1, 200, 'OK'), n1.rinfo.address, n1.rinfo.port);
    await up.wait(m => m.isResponse && sip.get(m, 'call-id') === 'blf7804@nec' && sip.get(m, 'cseq') === '100 NOTIFY');
    // 2. inject a test state from the admin page
    const keys = blf.list(PHONE_IP);
    assert.deepStrictEqual(keys.map(k => k.ext), ['6000', '7804'], 'one entry per key');
    assert.strictEqual(keys.find(k => k.ext === '7804').callId, 'blf7804@nec', 'newest subscription for the key');
    const pending = blf.inject(PHONE_IP, '7804', 'inuse', 'ringing');
    const inj = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'blf7804@nec');
    assert.strictEqual(sip.get(inj, 'cseq'), '101 NOTIFY', 'next CSeq on the same subscription');
    assert.ok(/tag=ys7804/.test(sip.get(inj, 'from')) && /tag=nec7804/.test(sip.get(inj, 'to')), 'same dialog tags');
    assert.ok(/status="inuse"/.test(inj.body) && /substatus="ringing"/.test(inj.body), 'requested state');
    assert.strictEqual(inj.uri, `sip:1000@${PHONE_IP}:5060;transport=udp`, 'sent to the phone');
    await phone.send(respond(inj, 200, 'OK'), inj.rinfo.address, inj.rinfo.port);
    assert.strictEqual((await pending).ok, true);
    await up.none(m => m.isResponse && sip.get(m, 'cseq') === '101 NOTIFY', 200);   // the Yeastar never sees our test
    // 3. the Yeastar's next NOTIFY (its CSeq 101) is shifted to 102 for the phone, and the reply shifted back
    await up.send(pres(101, idle), flowAddr.address, flowAddr.port);
    const n2 = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'blf7804@nec');
    assert.strictEqual(sip.get(n2, 'cseq'), '102 NOTIFY', 'shifted past the injected one');
    await phone.send(respond(n2, 200, 'OK'), n2.rinfo.address, n2.rinfo.port);
    const back = await up.wait(m => m.isResponse && sip.get(m, 'call-id') === 'blf7804@nec');
    assert.strictEqual(sip.get(back, 'cseq'), '101 NOTIFY', 'Yeastar gets its own CSeq back');
    // 4. restore sends the Yeastar's last real state
    const pr = blf.restore(PHONE_IP, '7804');
    const rs = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'blf7804@nec');
    assert.strictEqual(sip.get(rs, 'cseq'), '103 NOTIFY'); assert.strictEqual(rs.body, idle);
    await phone.send(respond(rs, 200, 'OK'), rs.rinfo.address, rs.rinfo.port);
    await pr;
  });

  await test('BLF TEST: blink alternates red / off on the key, then restores the real state', async () => {
    const seen = [];
    const answer = (m) => { seen.push(/status="inuse"/.test(m.body) ? 'red' : /status="open"/.test(m.body) ? 'off' : 'other'); return phone.send(respond(m, 200, 'OK'), m.rinfo.address, m.rinfo.port); };
    const run = blf.blink(PHONE_IP, '7804', 300, 1);
    for (let i = 0; i < 12; i++) {
      let m; try { m = await phone.wait(x => x.method === 'NOTIFY' && sip.get(x, 'call-id') === 'blf7804@nec', 700); } catch { break; }
      await answer(m);
    }
    const r = await run;
    assert.strictEqual(r.ok, true);
    assert.ok(seen.length >= 4, 'several updates: ' + seen.join(','));
    assert.deepStrictEqual(seen.slice(0, 4), ['red', 'off', 'red', 'off'], 'alternates');
    await up.none(m => m.isResponse && sip.get(m, 'call-id') === 'blf7804@nec', 200);
  });

  await test('PARK KEY: the phone\'s presence SUBSCRIBE to 6000 goes up as dialog; parked = red, empty = off', async () => {
    await phone.send(phoneReq('SUBSCRIBE', `sip:6000@${DOMAIN}:5060`, phone.port, 'slotsub@nec', 1,
      'Accept: application/xpidf+xml\r\nEvent: presence\r\nExpires: 3600\r\n'), MM_IP, MM_PORT);
    const sub = await up.wait(m => m.method === 'SUBSCRIBE' && sip.get(m, 'call-id') === 'slotsub@nec');
    assert.strictEqual(sip.get(sub, 'event'), 'dialog');
    assert.strictEqual(sip.get(sub, 'accept'), 'application/dialog-info+xml');
    await up.send(respond(sub, 200, 'OK', [], 'ys6000'), sub.rinfo.address, sub.rinfo.port);
    await phone.wait(m => m.isResponse && sip.get(m, 'call-id') === 'slotsub@nec');
    const dlg = (cseq, st) => { const b = `<?xml version="1.0" encoding="UTF-8"?>\n<dialog-info xmlns="urn:ietf:params:xml:ns:dialog-info" version="${cseq}" state="full" entity="sip:6000@172.26.15.111:5060">\n` +
        (st ? ` <dialog id="6000">\n  <state>${st}</state>\n </dialog>\n` : '') + `</dialog-info>\n`;
      return `NOTIFY sip:1000@${DOMAIN}:5060 SIP/2.0\r\nVia: SIP/2.0/UDP ${UP_IP}:${up.port};branch=z9hG4bKpk${cseq}\r\nMax-Forwards: 69\r\n` +
      `From: <sip:6000@${DOMAIN}>;tag=ys6000\r\nTo: "NEC Test" <sip:1000@${DOMAIN}>;tag=necslot\r\nCall-ID: slotsub@nec\r\nCSeq: ${cseq} NOTIFY\r\n` +
      `Contact: <sip:${DOMAIN}:5060>\r\nEvent: dialog\r\nSubscription-State: active;expires=1685\r\nContent-Type: application/dialog-info+xml\r\n` +
      `Content-Length: ${b.length}\r\n\r\n${b}`; };
    for (const [cseq, st, want] of [[1, '', 'open'], [2, 'confirmed', 'inuse'], [3, 'terminated', 'open']]) {
      await up.send(dlg(cseq, st), flowAddr.address, flowAddr.port);
      const n = await phone.wait(m => m.method === 'NOTIFY' && sip.get(m, 'call-id') === 'slotsub@nec' && sip.get(m, 'cseq') === `${cseq} NOTIFY`);
      assert.strictEqual(sip.get(n, 'event'), 'presence');
      assert.strictEqual(sip.get(n, 'content-type'), 'application/xpidf+xml');
      assert.ok(n.body.includes(`status="${want}"`), `${st || 'empty'} -> ${want}: ${n.body}`);
      assert.strictEqual(+sip.get(n, 'content-length'), Buffer.byteLength(n.body, 'latin1'));
      await phone.send(respond(n, 200, 'OK'), n.rinfo.address, n.rinfo.port);
      await up.wait(m => m.isResponse && sip.get(m, 'cseq') === `${cseq} NOTIFY` && sip.get(m, 'call-id') === 'slotsub@nec');
    }
    // an ordinary BLF key (not a park slot) is left as presence
    await phone.send(phoneReq('SUBSCRIBE', `sip:7805@${DOMAIN}:5060`, phone.port, 'sub7805@nec', 1,
      'Accept: application/xpidf+xml\r\nEvent: presence\r\nExpires: 3600\r\n'), MM_IP, MM_PORT);
    const s2 = await up.wait(m => m.method === 'SUBSCRIBE' && sip.get(m, 'call-id') === 'sub7805@nec');
    assert.strictEqual(sip.get(s2, 'event'), 'presence');
  });

  await test('KEYS: reads the real DT900 Contact List page (buttons, numbers, monitor)', async () => {
    const c = parseContacts(fs.readFileSync(path.join(__dirname, 'fixtures/dt900-contact-list.html'), 'utf8'));
    assert.deepStrictEqual(c.map(x => [x.index, x.name, x.number, x.speed, x.monitor]), [
      ['101', 'Park 03', '6000', '3', '1'], ['103', 'Staff One', '7805', '4', '1'],
      ['104', 'Staff Two', '7804', '5', '1'], ['105', 'Staff Three', '7803', '6', '1']]);
  });

  await test('KEYS: preview changes nothing; save updates Park on button 3 and adds a new key in a free entry, others untouched', async () => {
    const reb = new RebootRule(mm, { username: 'ADMIN', password: 'pw123', webPort: webSrv.address().port });
    const keys = new KeysRule(mm, { entries: [{ button: 3, name: 'Park', number: '6000' }, { button: 1, name: 'Test Key', number: '7806' }] }, reb);
    const dry = await keys.sync(PHONE_IP, 'test', true);
    assert.strictEqual(dry.ok, true); assert.strictEqual(web.posts.length, 0, 'preview does not write');
    assert.deepStrictEqual(dry.changes.map(c => [c.index, c.speed, c.note]), [['101', '3', 'update'], ['102', '1', 'add']]);
    const r = await keys.sync(PHONE_IP, 'test');
    assert.strictEqual(r.ok, true, r.error); assert.strictEqual(r.applied, true);
    assert.strictEqual(web.posts.length, 2);
    assert.strictEqual(web.posts[0].type, 'application/json; charset=UTF-8'); assert.strictEqual(web.posts[0].xhr, 'XMLHttpRequest');
    assert.strictEqual(web.posts[0].body, '{"name":"Park","contactNo":"6000","index":"101","speed":"3","monitor":"1","image":"/webcgi/userpic.gif","image_name":"101","session_id":"5705"}', 'same JSON as the phone\'s own page');
    assert.deepStrictEqual(web.contacts.find(c => c.index === '103').name, 'Staff One', 'other keys untouched');
    const again = await keys.sync(PHONE_IP, 'test');
    assert.strictEqual(again.ok, true); assert.strictEqual(again.changes.length, 0); assert.strictEqual(web.posts.length, 2, 'nothing written second time');
  });

  await test('PROVISION: config fetched from the Yeastar with the phone\'s User-Agent; outbound proxy + AU DST set; password masked in the log copy', async () => {
    const fixture = fs.readFileSync(path.join(__dirname, 'fixtures', 'yeastar-nec-dt900.xml'));
    const firmware = Buffer.from([0, 1, 2, 3, 250, 251, 252]);
    const seen = [];
    const ys = http.createServer((req, res) => {
      seen.push({ url: req.url, ua: req.headers['user-agent'] });
      if (req.url === '/ap/AbCd') { res.setHeader('Content-Type', 'text/xml'); return res.end(fixture); }
      if (req.url === '/fw/itk.tgz') return res.end(firmware);
      res.statusCode = 404; res.end();
    });
    await new Promise(r => ys.listen(0, UP_IP, r));
    const logs = path.join(tmp, 'logs');
    const prov = startProvisioning(mm, { port: 0, listenIp: MM_IP, upstreamBase: `http://${UP_IP}:${ys.address().port}`, sipServer: 'yourpbx.ras.yeastar.com' }, logs);
    await new Promise(r => prov.once('listening', r));
    const get = (p) => new Promise((resolve, reject) => http.get({ host: MM_IP, port: prov.address().port, path: p, localAddress: PHONE_IP,
      headers: { 'User-Agent': 'NECSDT900_ITK-6DG/5.3.4.3_1C7C98000001' } }, (res) => {
      const c = []; res.on('data', d => c.push(d)); res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(c) }));
    }).on('error', reject));
    const r = await get('/ap/AbCd');
    const xml = r.body.toString('latin1');
    assert.strictEqual(r.status, 200);
    assert.strictEqual(seen[0].ua, 'NECSDT900_ITK-6DG/5.3.4.3_1C7C98000001', 'User-Agent (model + MAC) passed to the Yeastar');
    assert.ok(xml.includes('line.1.primary.address="yourpbx.ras.yeastar.com"'), 'SIP server = the domain the upstream accepts');
    assert.ok(xml.includes(`line.1.outboundproxy.address="${MM_IP}"`) && xml.includes(`line.1.outboundproxy.port="${MM_PORT}"`), 'outbound proxy = middleman');
    assert.ok(xml.includes('dst.start.month="10"') && xml.includes('dst.end.month="4"') && xml.includes('dst.end.change.time="180"'), 'AU daylight saving');
    assert.ok(xml.includes('network.gmt.offset="10"'), 'Sydney/Melbourne time zone (the Yeastar only offers GMT/CET for NEC)');
    const { editNecConfig } = require('../lib/provision');
    const wa = editNecConfig('<x network.gmt.offset="" dst.start.month="3" dst.time.adjustment="60"/>', { proxyHost: 'h', proxyPort: 1, dst: 'none', gmtOffset: '8' }).xml;
    assert.ok(wa.includes('network.gmt.offset="8"') && wa.includes('dst.time.adjustment="0"'), 'WA: GMT+8, no daylight saving: ' + wa);
    assert.ok(xml.includes('\r\n'), 'Windows line endings kept');
    await new Promise(res => setTimeout(res, 100));
    const saved = fs.readFileSync(path.join(logs, `provision-${PHONE_IP}.xml`), 'latin1');
    assert.ok(!saved.includes('SECRET-SIP-PW') && saved.includes('password="****"'), 'password masked in the saved copy');
    const user = /line\.1\.authentication\.username="([^"]+)"/.exec(xml)[1];
    assert.strictEqual(mm.getCredential(user), 'SECRET-SIP-PW', 'SIP password learned for park');
    const cf = fs.readFileSync(path.join(tmp, 'credentials.learned.json'), 'utf8');
    assert.ok(cf.includes('SECRET-SIP-PW'));
    if (process.platform !== 'win32') assert.strictEqual(fs.statSync(path.join(tmp, 'credentials.learned.json')).mode & 0o077, 0, 'file readable by owner only');
    const f = await get('/fw/itk.tgz');
    assert.ok(f.body.equals(firmware), 'non-config files pass through byte-for-byte');
    prov.close(); ys.close();
  });

  lockdown.stop(); relaySrv.close(); await mm.stop();
  webSrv.close();

  // ---------- domain rewrite mode ----------
  await test('Domain rewrite: phone uses the middleman IP as its domain, Yeastar sees the real domain', async () => {
    const mm2 = new Middleman({ listenIp: MM_IP, listenPort: 0, advertiseIp: MM_IP, upstreamHost: UP_IP, upstreamPort: up.port,
      stateFile: path.join(tmp, 'state2.json'), domainRewrite: { enabled: true, upstreamDomain: DOMAIN } }, log);
    await mm2.start(); mm2.cfg.listenPort = mm2.sock.address().port;
    const reg = phoneReq('REGISTER', `sip:${MM_IP}`, phone.port, 'reg3@nec', 1).replace(`sip:1000@${DOMAIN}:5060`, `sip:1000@${MM_IP}`);
    await phone.send(reg.replace(/^To: .*$/m, `To: <sip:1000@${MM_IP}>`), MM_IP, mm2.cfg.listenPort);
    const r = await up.wait(m => m.method === 'REGISTER');
    assert.strictEqual(r.uri, `sip:${DOMAIN}`, 'Request-URI domain');
    assert.ok(sip.get(r, 'from').includes(`sip:1000@${DOMAIN}`), 'From domain');
    assert.ok(sip.get(r, 'to').includes(`sip:1000@${DOMAIN}`), 'To domain');
    await up.send(respond(r, 200, 'OK'), r.rinfo.address, r.rinfo.port);
    const ok = await phone.wait(m => m.isResponse && m.status === 200);
    assert.ok(sip.get(ok, 'from').includes(`sip:1000@${MM_IP}`), 'phone sees its own domain back');
    await mm2.stop();
  });

  phone.close(); up.close();
  for (const [r, n] of results) console.log(`${r}  ${n}`);
  const failed = results.filter(r => r[0] === 'FAIL').length;
  console.log(failed ? `\n${failed} test(s) FAILED` : `\nAll ${results.length} tests passed`);
  process.exit(failed ? 1 : 0);
}

run().catch(e => { console.error(e); process.exit(1); });
