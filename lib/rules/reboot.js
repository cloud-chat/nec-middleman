'use strict';
// REBOOT rule
//
// The Yeastar reboots phones with   NOTIFY  Event: check-sync;reboot=true   (Yealink style).
// NEC phones ignore it. The DT900's own web page reboots it with two simple GETs:
//   login : http://<phone>/index.cgi?username=ADMIN&password=<pw>    -> page contains "session=5705"
//   reboot: http://<phone>/index.cgi?session=5705&set=reboot&item=0
// So: answer the Yeastar's NOTIFY ourselves, then do the login + reboot on the phone's web page.
const http = require('http');
const sip = require('../sip');

function get(url, timeoutMs = 6000) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, (res) => {
      let body = '';
      res.setEncoding('latin1');
      res.on('data', (c) => { body += c; if (body.length > 200000) req.destroy(); });
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error('timeout')));
    req.on('error', reject);
  });
}

class RebootRule {
  constructor(mm, cfg = {}) {
    this.name = 'reboot';
    this.mm = mm;
    this.cfg = Object.assign({ username: 'ADMIN', password: '', webPort: 80, phones: {} }, cfg);
    this.recent = new Map();      // phone IP -> time of last reboot (ignore repeats for 60 s)
  }

  // "password" can be one password or a list, e.g. ["my-password", "<phone default>"] - each is tried in turn
  // (NEC phones can fall back to their default admin password after a reboot / reprovision)
  creds(ip) {
    const p = this.cfg.phones[ip] || {};
    const pw = p.password !== undefined ? p.password : this.cfg.password;
    return { username: p.username || this.cfg.username, passwords: (Array.isArray(pw) ? pw : [pw]).filter(Boolean),
             port: p.webPort || this.cfg.webPort };
  }

  upstreamRequest(flow, m) {
    if (m.method !== 'NOTIFY') return false;
    const ev = (sip.get(m, 'event') || '').toLowerCase();
    if (!ev.startsWith('check-sync')) return false;
    this.mm.respondUpstream(flow, m, 200, 'OK');
    if (/reboot\s*=\s*true/.test(ev)) this.reboot(flow.ip, 'Yeastar').catch(() => {});
    else this.mm.log.info(`REBOOT: Yeastar sent check-sync (no reboot) for ${flow.ip} - nothing to do for NEC`);
    return true;
  }

  // log in to the phone's web page and press "Reboot Phone"
  async reboot(ip, who) {
    const last = this.recent.get(ip);
    if (last && Date.now() - last < 60000) { this.mm.log.info(`REBOOT: ${ip} already rebooted in the last minute - ignored`); return { ok: true, repeat: true }; }
    const c = this.creds(ip);
    if (!c.passwords.length) { this.mm.log.warn(`REBOOT: no phone admin password in config ("reboot": { "password": ... }) - cannot reboot ${ip}`); return { ok: false, error: 'no password configured' }; }
    const base = `http://${ip}${c.port === 80 ? '' : ':' + c.port}/index.cgi`;
    try {
      this.mm.log.info(`REBOOT: ${who} asked to reboot ${ip} - logging in to its web page`);
      const session = await this.login(ip, base, c);
      if (!session) return { ok: false, error: 'login failed' };
      this.recent.set(ip, Date.now());
      const r = await get(`${base}?session=${session}&set=reboot&item=0`).catch(e => ({ status: 0, error: e.message }));
      // the phone may drop the connection as it restarts - that still counts as rebooting
      this.mm.log.info(`REBOOT: ${ip} rebooting (HTTP ${r.status || 'closed'})`);
      return { ok: true };
    } catch (e) {
      this.mm.log.warn(`REBOOT: could not reach ${ip}'s web page: ${e.message}`);
      return { ok: false, error: e.message };
    }
  }
}

// What the DT900's login answer means (from its login page + webcgi/login.js):
//   normal login      -> frameset with  "./menu.cgi?session=5705"
//   default password  -> "Change Password" page with  <input id="session" value="6776">  and id="oldpasswordlabel"
//   wrong password    -> login page with  id="authflag" value="0"  data-attemptsadmin="N"  (0 = locked for 10 min)
function readLogin(body) {
  const frame = /session=([0-9a-fA-F]+)/.exec(body);
  if (frame) return { kind: 'ok', session: frame[1] };
  const hidden = /id="session"[^>]*value="([0-9a-fA-F]+)"|value="([0-9a-fA-F]+)"[^>]*id="session"/.exec(body);
  if (hidden && /oldpasswordlabel|Change Password/i.test(body)) return { kind: 'change', session: hidden[1] || hidden[2] };
  const left = /data-attemptsadmin="?(\d+)/i.exec(body);
  return { kind: 'bad', attemptsLeft: left ? +left[1] : null };
}

RebootRule.prototype.login = async function (ip, base, c) {
  const log = this.mm.log;
  this.good = this.good || new Map();                 // phone IP -> password that last worked (tried first)
  const wanted = c.passwords[0];                       // the password phones should have
  const order = [...new Set([this.good.get(ip), ...c.passwords].filter(Boolean))];
  const tryPw = async (pw) => readLogin((await get(`${base}?username=${encodeURIComponent(c.username)}&password=${encodeURIComponent(pw)}`)).body);
  let last = null, tried = 0;
  for (const pw of order) {
    tried++;
    const r = await tryPw(pw);
    last = r;
    if (r.kind === 'ok') { this.good.set(ip, pw); if (tried > 1) log.info(`REBOOT: ${ip} logged in with password #${tried}`); return r.session; }
    if (r.kind === 'change') {
      // phone is on its default password and insists on a new one: give it ours, then log in with it
      if (this.cfg.setPassword === false) { log.warn(`REBOOT: ${ip} is on its default password (setPassword is off) - trying its change-page session`); return r.session; }
      if (!/^\d{7,32}$/.test(wanted) || wanted === pw) {
        log.warn(`REBOOT: ${ip} wants a new password, but the first password in the list must be 7-32 digits and not the default - trying its change-page session`);
        return r.session;
      }
      await get(`${base}?session=${r.session}&set=new_pass&item=${encodeURIComponent(wanted)}`);
      log.info(`REBOOT: ${ip} was on its default password - set it back to the configured one`);
      const again = await tryPw(wanted);
      if (again.kind === 'ok') { this.good.set(ip, wanted); return again.session; }
      log.warn(`REBOOT: ${ip} password change did not take - trying its change-page session`);
      return r.session;
    }
    // wrong password: stop before the phone locks its ADMIN login (10 minutes)
    if (r.attemptsLeft !== null && r.attemptsLeft <= 1) { log.warn(`REBOOT: ${ip} has ${r.attemptsLeft} ADMIN login attempt(s) left - stopping so it doesn't lock`); break; }
  }
  if (this.logDir) require('fs').writeFile(require('path').join(this.logDir, `reboot-login-${ip}.html`), JSON.stringify(last), () => {});
  log.warn(`REBOOT: login to ${ip} failed with ${tried} password(s)${last && last.attemptsLeft !== null ? ` (${last.attemptsLeft} attempts left)` : ''} - wrong passwords in config? (the phone locks ADMIN for 10 min after too many)`);
  return null;
};

module.exports = { RebootRule, readLogin };
