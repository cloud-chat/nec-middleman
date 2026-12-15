'use strict';
// PROVISIONING PASS-THROUGH
//
// DHCP option 66 points NEC phones at the middleman instead of the Yeastar, e.g.
//     http://192.168.1.20:8091/ap/AbCd
// The middleman fetches the same path from the Yeastar (passing the phone's User-Agent, which carries
// its model and MAC, so the Yeastar still picks the right phone), then edits the NEC config:
//   * every line's outbound proxy  -> this middleman (its own IP + SIP port), so the phone keeps the
//     real SIP domain but sends everything through the middleman
//   * daylight saving              -> Australian rules (Yeastar's NEC template has American ones)
// Anything that isn't an NEC config (firmware, other files) is passed through untouched.
// The Yeastar stays the place where phones, extensions, keys and templates are managed.
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

const DST = {
  AU: { 'dst.start.month': '10', 'dst.end.month': '4', 'dst.start.dayofmonth': '0', 'dst.end.dayofmonth': '0',
        'dst.start.weekday': '1', 'dst.end.weekday': '1', 'dst.start.occurence': '1', 'dst.end.occurence': '1',
        'dst.start.last': '0', 'dst.end.last': '0', 'dst.start.change.time': '120', 'dst.end.change.time': '180',
        'dst.time.adjustment': '60' },
  // states without daylight saving (QLD, WA, NT): no clock change at all
  none: { 'dst.time.adjustment': '0' },
};
// Australian states -> hours from GMT (the DT900's network.gmt.offset is whole hours: CET in the Yeastar gives "1")
// and daylight saving. The Yeastar's NEC template only offers GMT and CET, so the middleman sets these.
const STATES = {
  VIC: { gmt: '10', dst: 'AU' }, NSW: { gmt: '10', dst: 'AU' }, ACT: { gmt: '10', dst: 'AU' }, TAS: { gmt: '10', dst: 'AU' },
  QLD: { gmt: '10', dst: 'none' }, SA: { gmt: '9.5', dst: 'AU' }, NT: { gmt: '9.5', dst: 'none' }, WA: { gmt: '8', dst: 'none' },
};

function setAttr(xml, name, value) {
  const re = new RegExp(`(\\b${name.replace(/\./g, '\\.')}=)"[^"]*"`, 'g');
  return re.test(xml) ? xml.replace(re, `$1"${value}"`) : xml;
}

// edit an NEC DT config (returns { xml, changes[] })
function editNecConfig(xml, { proxyHost, proxyPort, dst, gmtOffset, sipServer, sipPort }) {
  const changes = [];
  const lines = [...new Set([...xml.matchAll(/\bline\.(\d+)\.primary\.address=/g)].map(m => m[1]))];
  for (const n of lines) {
    if (sipServer) {          // SIP server/domain the middleman's upstream answers to (e.g. the RAS domain)
      const b = xml;
      xml = setAttr(xml, `line.${n}.primary.address`, sipServer);
      if (sipPort) xml = setAttr(xml, `line.${n}.primary.port`, String(sipPort));
      if (xml !== b) changes.push(`line ${n} SIP server -> ${sipServer}${sipPort ? ':' + sipPort : ''}`);
    }
    const before = xml;
    if (new RegExp(`\\bline\\.${n}\\.outboundproxy\\.address=`).test(xml)) {
      xml = setAttr(xml, `line.${n}.outboundproxy.address`, proxyHost);
      xml = setAttr(xml, `line.${n}.outboundproxy.port`, String(proxyPort));
    } else {   // template without the attribute: add it after the line's primary port
      xml = xml.replace(new RegExp(`(\\bline\\.${n}\\.primary\\.port="[^"]*")`),
        `$1 line.${n}.outboundproxy.address="${proxyHost}" line.${n}.outboundproxy.port="${proxyPort}"`);
    }
    if (xml !== before) changes.push(`line ${n} outbound proxy -> ${proxyHost}:${proxyPort}`);
  }
  if (gmtOffset !== undefined && gmtOffset !== null && gmtOffset !== '' && /\bnetwork\.gmt\.offset=/.test(xml)) {
    xml = setAttr(xml, 'network.gmt.offset', String(gmtOffset));
    changes.push(`time zone -> GMT+${gmtOffset}`);
  }
  if (dst && DST[dst] && /\bdst\.(start\.month|time\.adjustment)=/.test(xml)) {
    for (const [k, v] of Object.entries(DST[dst])) xml = setAttr(xml, k, v);
    changes.push(dst === 'none' ? 'no daylight saving' : `daylight saving -> ${dst}`);
  }
  return { xml, changes };
}

const mask = (xml) => xml.replace(/(password=)"[^"]*"/gi, '$1"****"');

function fetchUpstream(url, headers, insecure, redirects = 3) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const mod = u.protocol === 'https:' ? https : http;
    const req = mod.request(u, { method: 'GET', headers, rejectUnauthorized: !insecure, timeout: 10000 }, (res) => {
      if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && redirects > 0) {
        res.resume();
        return resolve(fetchUpstream(new URL(res.headers.location, u).toString(), headers, insecure, redirects - 1));
      }
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks) }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', reject);
    req.end();
  });
}

function startProvisioning(mm, cfg, logDir) {
  if (!cfg || cfg.enabled === false) return null;
  if (!cfg.upstreamBase) { mm.log.warn('Provisioning: set "provision": { "upstreamBase": "https://<yeastar>:8088" } to enable it'); return null; }
  const port = cfg.port || 8091;
  const base = cfg.upstreamBase.replace(/\/+$/, '');
  const proxyHost = cfg.proxyHost || mm.adv;
  const proxyPort = cfg.proxyPort || mm.cfg.listenPort;
  // "state": "VIC" sets both; otherwise "dst" (default AU) and "gmtOffset" (default 10 with AU daylight saving)
  const st = STATES[String(cfg.state || '').toUpperCase()];
  const dst = st ? st.dst : (cfg.dst === undefined ? 'AU' : cfg.dst);
  const gmtOffset = cfg.gmtOffset !== undefined ? cfg.gmtOffset : (st ? st.gmt : (dst === 'AU' ? '10' : undefined));
  // The phone's SIP server must be a domain the middleman's upstream accepts. Default: the upstream host
  // itself when it's a name (e.g. yourpbx.ras.yeastar.com). "sipServer": "" keeps the Yeastar's value.
  const sipServer = cfg.sipServer !== undefined ? cfg.sipServer
    : (/^\d+\.\d+\.\d+\.\d+$/.test(mm.cfg.upstreamHost) ? '' : mm.cfg.upstreamHost);
  const sipPort = cfg.sipPort || (sipServer ? mm.cfg.upstreamPort : undefined);

  const srv = http.createServer(async (req, res) => {
    const ip = req.socket.remoteAddress.replace(/^::ffff:/, '');
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405); return res.end(); }
    const target = base + req.url;
    const headers = {};
    for (const h of ['user-agent', 'accept', 'accept-encoding', 'if-modified-since', 'if-none-match'])
      if (req.headers[h] && h !== 'accept-encoding') headers[h] = req.headers[h];   // no gzip: we may edit the body
    try {
      const up = await fetchUpstream(target, headers, cfg.insecureTls === true);
      let body = up.body;
      let note = '';
      const text = body.toString('latin1');
      if (up.status === 200 && /<DT_PHONE_CONFIG_DATA|\bline\.\d+\.primary\.address=/.test(text)) {
        const r = editNecConfig(text, { proxyHost, proxyPort, dst, gmtOffset, sipServer, sipPort });
        for (const mt of text.matchAll(/line\.(\d+)\.authentication\.username="([^"]+)"/g)) {
          const pw = new RegExp(`line\\.${mt[1]}\\.authentication\\.password="([^"]*)"`).exec(text);
          if (pw && pw[1] && mm.learnCredential) mm.learnCredential(mt[2], pw[1]);
        }
        const macM = /dt-([0-9a-f]{12})/i.exec(req.url);
        const nameM = /line\.1\.displayname="([^"]*)"/.exec(text), extM = /line\.1\.extension="([^"]*)"/.exec(text);
        if (mm.notePhone) mm.notePhone(ip, { mac: macM && macM[1].toUpperCase(), name: nameM && nameM[1], ext: extM && extM[1] });
        body = Buffer.from(r.xml, 'latin1');
        note = `NEC config: ${r.changes.join(', ') || 'nothing to change'}`;
        if (logDir) fs.writeFile(path.join(logDir, `provision-${ip}.xml`), mask(r.xml), () => {});   // passwords masked
      } else if (up.status === 200) note = `passed through (${body.length} bytes)`;
      mm.log.info(`PROVISION: ${ip} GET ${req.url} [${req.headers['user-agent'] || 'no user-agent'}] -> Yeastar ${up.status}${note ? '  ' + note : ''}`);
      const out = { 'Content-Length': body.length };
      for (const h of ['content-type', 'last-modified', 'etag', 'cache-control']) if (up.headers[h]) out[h] = up.headers[h];
      res.writeHead(up.status, out);
      res.end(req.method === 'HEAD' ? undefined : body);
    } catch (e) {
      mm.log.warn(`PROVISION: ${ip} GET ${req.url} -> could not reach the Yeastar (${target}): ${e.message}`);
      res.writeHead(502); res.end();
    }
  });
  srv.on('error', (e) => mm.log.error(`provisioning server: ${e.message}`));
  srv.listen(port, cfg.listenIp || '0.0.0.0', () =>
    mm.log.info(`Provisioning: option 66 = http://${mm.adv}:${port}/<path from the Yeastar link>  (fetches from ${base}, outbound proxy -> ${proxyHost}:${proxyPort}${sipServer ? ', SIP server -> ' + sipServer : ''}${gmtOffset !== undefined ? ', GMT+' + gmtOffset : ''}${dst ? ', DST ' + dst : ''})`));
  return srv;
}

module.exports = { startProvisioning, editNecConfig };
