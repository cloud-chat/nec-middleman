'use strict';
// Console summary lines + a full SIP trace file per day (logs/sip-YYYY-MM-DD.log).
const fs = require('fs');
const path = require('path');

// local time (so it lines up with the phone, the Yeastar and Wireshark)
function local(d = new Date()) { return new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString(); }
function stamp() { return local().replace('T', ' ').slice(0, 23); }

function createLogger({ dir = 'logs', fullMessages = true, quiet = false } = {}) {
  if (dir) fs.mkdirSync(dir, { recursive: true });
  const file = () => path.join(dir, `sip-${local().slice(0, 10)}.log`);
  const write = (line) => { if (dir) fs.appendFile(file(), line + '\n', () => {}); };
  const out = (lvl, msg) => {
    const line = `${stamp()} ${lvl.padEnd(5)} ${msg}`;
    if (!quiet) console.log(line);
    write(line);
  };
  return {
    info: (m) => out('INFO', m),
    warn: (m) => out('WARN', m),
    error: (m) => out('ERROR', m),
    // one summary line per SIP message, plus the full text in the trace file
    sip: (dir, who, summary, raw) => {
      const line = `${stamp()} SIP   ${dir.padEnd(9)} ${who.padEnd(15)} ${summary}`;
      if (!quiet) console.log(line);
      write(line);
      if (fullMessages && raw) write(raw.toString('latin1').replace(/\r\n/g, '\n').trimEnd().split('\n').map(l => '    | ' + l).join('\n'));
    },
  };
}

module.exports = { createLogger };
