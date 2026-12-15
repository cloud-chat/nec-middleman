'use strict';
// Minimal SIP message parser / serializer for UDP.
// Works on 'latin1' strings so every byte of the original packet is preserved exactly.

const COMPACT = { v: 'via', m: 'contact', f: 'from', t: 'to', i: 'call-id', l: 'content-length',
                  c: 'content-type', k: 'supported', o: 'event', r: 'refer-to', b: 'referred-by' };

function canon(name) {
  const n = name.trim().toLowerCase();
  return COMPACT[n] || n;
}

// ---------- message ----------
function parse(buf) {
  const text = Buffer.isBuffer(buf) ? buf.toString('latin1') : buf;
  let sep = text.indexOf('\r\n\r\n');
  let headEnd = sep, bodyStart = sep + 4;
  if (sep < 0) { sep = text.indexOf('\n\n'); headEnd = sep; bodyStart = sep + 2; }
  const head = sep < 0 ? text : text.slice(0, headEnd);
  const body = sep < 0 ? '' : text.slice(bodyStart);
  const lines = head.split(/\r?\n/);
  const first = lines.shift();
  const headers = [];
  for (const line of lines) {
    if (!line) continue;
    if (/^[ \t]/.test(line) && headers.length) {            // folded line: join it (rare; loses the original folding)
      const h = headers[headers.length - 1]; h.value += ' ' + line.trim(); h.orig = h.value; h.raw = undefined; continue;
    }
    const i = line.indexOf(':');
    if (i < 0) continue;
    const rest = line.slice(i + 1);
    const sep = /^[ \t]*/.exec(rest)[0];                 // keep original spacing after the colon
    headers.push({ name: line.slice(0, i).trim(), value: rest.trim(), orig: rest.trim(), sep, raw: line });
  }
  const msg = { headers, body, origBody: body };
  let m;
  if ((m = /^SIP\/2\.0\s+(\d{3})\s*(.*)$/i.exec(first))) {
    msg.isResponse = true; msg.status = +m[1]; msg.reason = m[2];
  } else if ((m = /^([A-Z]+)\s+(\S+)\s+SIP\/2\.0$/i.exec(first))) {
    msg.isResponse = false; msg.method = m[1].toUpperCase(); msg.uri = m[2];
  } else {
    throw new Error('Not a SIP message: ' + first.slice(0, 60));
  }
  return msg;
}

function serialize(msg) {
  const first = msg.isResponse ? `SIP/2.0 ${msg.status} ${msg.reason}` : `${msg.method} ${msg.uri} SIP/2.0`;
  const body = msg.body || '';
  let hadLen = false;
  const lines = msg.headers.map(h => {
    const sep = h.sep === undefined ? ' ' : h.sep;
    if (canon(h.name) === 'content-length') {
      hadLen = true;
      if (h.raw && (+h.value === body.length || body === msg.origBody)) return h.raw;   // body untouched -> as received
      return `${h.name}:${sep}${body.length}`;
    }
    if (h.raw && h.value === h.orig) return h.raw;                  // untouched -> exactly as received
    return `${h.name}:${sep}${h.value}`;
  });
  if (!hadLen) lines.push(`Content-Length: ${body.length}`);
  return Buffer.from(first + '\r\n' + lines.join('\r\n') + '\r\n\r\n' + body, 'latin1');
}

// ---------- headers ----------
function getAll(msg, name) { const n = canon(name); return msg.headers.filter(h => canon(h.name) === n); }
function get(msg, name) { const h = getAll(msg, name)[0]; return h ? h.value : undefined; }
function set(msg, name, value) {
  const n = canon(name);
  const h = msg.headers.find(x => canon(x.name) === n);
  if (h) h.value = value; else msg.headers.push({ name, value });
}
function remove(msg, name) { const n = canon(name); msg.headers = msg.headers.filter(h => canon(h.name) !== n); }
function method(msg) {             // method of a request, or of the request a response answers (from CSeq)
  if (!msg.isResponse) return msg.method;
  const cs = get(msg, 'cseq') || '';
  return (cs.split(/\s+/)[1] || '').toUpperCase();
}

// split a header value on commas that are not inside <>, "" (for Via / Contact / Route lists)
function splitList(value) {
  const out = []; let cur = '', q = false, a = 0;
  for (const ch of value) {
    if (ch === '"') q = !q;
    else if (!q && ch === '<') a++;
    else if (!q && ch === '>') a--;
    if (ch === ',' && !q && a === 0) { out.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

// ---------- Via ----------
function parseVia(v) {
  const m = /^SIP\s*\/\s*2\.0\s*\/\s*(\w+)\s+([^;\s]+)\s*(.*)$/i.exec(v.trim());
  if (!m) return null;
  let host = m[2], port;
  const pm = /^(\[[^\]]+\]|[^:]+)(?::(\d+))?$/.exec(host);
  if (pm) { host = pm[1]; port = pm[2] ? +pm[2] : undefined; }
  const params = {};
  for (const p of m[3].split(';')) {
    if (!p.trim()) continue;
    const [k, val] = p.split('=');
    params[k.trim().toLowerCase()] = val === undefined ? true : val.trim();
  }
  return { transport: m[1].toUpperCase(), host, port, params };
}
function topVia(msg) {
  const h = getAll(msg, 'via')[0];
  return h ? parseVia(splitList(h.value)[0]) : null;
}
function prependVia(msg, value) {
  // new Via goes before the first existing Via header
  const i = msg.headers.findIndex(h => canon(h.name) === 'via');
  const hdr = { name: 'Via', value };
  if (i < 0) msg.headers.unshift(hdr); else msg.headers.splice(i, 0, hdr);
}
function popVia(msg) {
  const i = msg.headers.findIndex(h => canon(h.name) === 'via');
  if (i < 0) return null;
  const parts = splitList(msg.headers[i].value);
  const top = parts.shift();
  if (parts.length) msg.headers[i].value = parts.join(', '); else msg.headers.splice(i, 1);
  return parseVia(top);
}
// where a response should go, from a Via (received / rport rules of RFC 3261 + 3581)
function viaDestination(via) {
  const host = typeof via.params.received === 'string' ? via.params.received : via.host;
  let port = via.port || 5060;
  if (typeof via.params.rport === 'string' && /^\d+$/.test(via.params.rport)) port = +via.params.rport;
  return { host, port };
}

// ---------- URIs ----------
// parse "sip:user@host:port;params" (no angle brackets)
function parseUri(uri) {
  const m = /^(sips?):(?:([^@;]*)@)?([^;:?]+|\[[^\]]+\])(?::(\d+))?([^?]*)(\?.*)?$/i.exec(uri.trim());
  if (!m) return null;
  return { scheme: m[1], user: m[2], host: m[3], port: m[4] ? +m[4] : undefined, params: m[5] || '', headers: m[6] || '' };
}
function formatUri(u) {
  return `${u.scheme}:${u.user !== undefined && u.user !== '' ? u.user + '@' : ''}${u.host}${u.port ? ':' + u.port : ''}${u.params}${u.headers}`;
}
// find the URI inside a name-addr / addr-spec header value (From, To, Contact, Route...)
// returns { uri, before, after } so the value can be rebuilt as before + newUri + after
function splitAddr(value) {
  const lt = value.indexOf('<');
  if (lt >= 0) {
    const gt = value.indexOf('>', lt);
    return { uri: value.slice(lt + 1, gt), before: value.slice(0, lt + 1), after: value.slice(gt) };
  }
  // addr-spec without <>: URI runs until the first ';' (header params follow)
  const semi = value.indexOf(';');
  return semi < 0 ? { uri: value, before: '', after: '' }
                  : { uri: value.slice(0, semi), before: '', after: value.slice(semi) };
}
// apply fn(parsedUri) -> parsedUri|null to the URI inside a header value
function mapAddr(value, fn) {
  const s = splitAddr(value);
  const u = parseUri(s.uri);
  if (!u) return value;
  const out = fn(u);
  if (!out) return value;
  // a URI with params must be inside <> or its params would be read as header params
  if (!s.before && out.params) return `<${formatUri(out)}>${s.after}`;
  return s.before + formatUri(out) + s.after;
}

module.exports = { parse, serialize, get, getAll, set, remove, method, canon, splitList,
  parseVia, topVia, prependVia, popVia, viaDestination, parseUri, formatUri, splitAddr, mapAddr };
