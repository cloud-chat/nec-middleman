'use strict';
// SIP digest authentication (MD5, qop=auth) for requests the middleman sends itself (e.g. REFER).
const crypto = require('crypto');
const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');

function parseChallenge(value) {
  const out = {};
  const re = /(\w+)\s*=\s*(?:"([^"]*)"|([^,\s]+))/g;
  let m;
  while ((m = re.exec(value))) out[m[1].toLowerCase()] = m[2] !== undefined ? m[2] : m[3];
  return out;
}

// returns the Authorization header value
function authorize({ challenge, method, uri, username, password, nc = 1 }) {
  const c = parseChallenge(challenge);
  const ha1 = md5(`${username}:${c.realm}:${password}`);
  const ha2 = md5(`${method}:${uri}`);
  const qop = c.qop ? c.qop.split(',').map(s => s.trim()).find(q => q === 'auth') : null;
  const ncs = nc.toString(16).padStart(8, '0');
  const cnonce = crypto.randomBytes(8).toString('hex');
  const response = qop ? md5(`${ha1}:${c.nonce}:${ncs}:${cnonce}:${qop}:${ha2}`) : md5(`${ha1}:${c.nonce}:${ha2}`);
  let v = `Digest username="${username}", realm="${c.realm}", nonce="${c.nonce}", uri="${uri}", response="${response}", algorithm=MD5`;
  if (c.opaque !== undefined) v += `, opaque="${c.opaque}"`;
  if (qop) v += `, qop=${qop}, nc=${ncs}, cnonce="${cnonce}"`;
  return v;
}

module.exports = { authorize, parseChallenge, md5 };
