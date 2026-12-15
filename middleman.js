'use strict';
// Start the NEC middleman:   node middleman.js [config.json]
const fs = require('fs');
const path = require('path');
const { Middleman } = require('./lib/proxy');
const { createLogger } = require('./lib/log');

const cfgPath = path.resolve(process.argv[2] || path.join(__dirname, 'config.json'));
const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
const base = path.dirname(cfgPath);
cfg.stateFile = path.resolve(base, cfg.stateFile || 'state.json');
const log = createLogger({ dir: path.resolve(base, cfg.logDir || 'logs'), fullMessages: cfg.logFullMessages !== false });

const mm = new Middleman(cfg, log);

// NEC fixes - each one can be switched off in config.json
const { ParkRule } = require('./lib/rules/park');
const { RebootRule } = require('./lib/rules/reboot');
const { startAdmin } = require('./lib/admin');
const { BlfRule } = require('./lib/rules/blf');
const rules = {};
// Lockdown / Duress keys go first: their subscriptions and key presses never reach the Yeastar
const { LockdownRule } = require('./lib/rules/lockdown');
if (cfg.lockdown && cfg.lockdown.enabled !== false) mm.addRule(rules.lockdown = new LockdownRule(mm, cfg.lockdown));
if (!cfg.park || cfg.park.enabled !== false) mm.addRule(rules.park = new ParkRule(mm, cfg.park, cfg.credentials));
if (!cfg.blf || cfg.blf.enabled !== false) mm.addRule(rules.blf = new BlfRule(mm));
if (!cfg.reboot || cfg.reboot.enabled !== false) { mm.addRule(rules.reboot = new RebootRule(mm, cfg.reboot)); rules.reboot.logDir = path.resolve(base, cfg.logDir || 'logs'); }
const { DndRule } = require('./lib/rules/dnd');
if (cfg.dnd && cfg.dnd.enabled === true) mm.addRule(rules.dnd = new DndRule(mm, cfg.dnd));   // off unless switched on
const { KeysRule } = require('./lib/rules/keys');
if (cfg.keys && cfg.keys.enabled !== false) mm.addRule(rules.keys = new KeysRule(mm, cfg.keys, rules.reboot));

const { startProvisioning } = require('./lib/provision');
mm.start()
  .then(() => { if (rules.lockdown) rules.lockdown.start(path.dirname(cfg.stateFile)); startAdmin(mm, cfg.admin || {}, rules, path.resolve(base, cfg.logDir || 'logs')); startProvisioning(mm, cfg.provision, path.resolve(base, cfg.logDir || 'logs')); })
  .catch((e) => { log.error(`Could not start: ${e.message}`); process.exit(1); });

const shutdown = async () => { log.info('Stopping'); if (rules.lockdown) rules.lockdown.stop(); await mm.stop(); process.exit(0); };
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
process.on('uncaughtException', (e) => log.error(`Uncaught: ${e.stack || e}`));   // never die on one bad packet
