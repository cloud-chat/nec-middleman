#!/usr/bin/env bash
# Cloudchat NEC middleman - install on Ubuntu (e.g. the Yeastar on-site proxy machine) as an always-on systemd service.
# Run from the unzipped nec-middleman folder:
#   sudo bash install-middleman.sh
# The first time it asks for the school's settings and writes config.json. To answer them again:
#   sudo RECONFIGURE=1 bash install-middleman.sh
# Safe to re-run: it updates the program, keeps config.json / state.json / logs, and restarts the service.

set -euo pipefail

SERVICE="nec-middleman"
FOLDER="/opt/nec-middleman"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ $EUID -ne 0 ]]; then echo "Run as root: sudo bash install-middleman.sh"; exit 1; fi
if [[ ! -f "$HERE/middleman.js" ]]; then echo "middleman.js not found next to this script ($HERE)"; exit 1; fi

# 1. Node.js 18 or newer
need_node=1
if command -v node >/dev/null 2>&1; then
  major="$(node -p 'process.versions.node.split(".")[0]')"
  [[ "$major" -ge 18 ]] && need_node=0
fi
if [[ $need_node -eq 1 ]]; then
  echo "Installing Node.js..."
  apt-get update -qq
  apt-get install -y -qq curl ca-certificates >/dev/null
  if curl -fsSL https://deb.nodesource.com/setup_22.x -o /tmp/nodesource_setup.sh; then
    bash /tmp/nodesource_setup.sh >/dev/null && apt-get install -y -qq nodejs >/dev/null || true
    rm -f /tmp/nodesource_setup.sh
  fi
  if ! command -v node >/dev/null 2>&1 || [[ "$(node -p 'process.versions.node.split(".")[0]')" -lt 18 ]]; then
    echo "NodeSource didn't work - trying snap"
    snap install node --classic --channel=22
  fi
fi
NODE="$(command -v node)"
echo "Node.js: $("$NODE" -v)"

# 2. Copy the program to /opt/nec-middleman (config.json, state.json and logs are kept)
mkdir -p "$FOLDER"
if [[ "$(realpath "$HERE")" != "$(realpath "$FOLDER")" ]]; then   # (re-running it from /opt/nec-middleman itself: nothing to copy)
  for item in middleman.js lib test README.md config.example.json install-middleman.sh install.sh; do
    if [[ -e "$HERE/$item" ]]; then rm -rf "${FOLDER:?}/$item"; cp -r "$HERE/$item" "$FOLDER/"; fi
  done
fi
ask() {   # ask "question" default -> answer (reads the keyboard even when this script came through curl | bash)
  local a=""
  if ( : < /dev/tty ) 2>/dev/null; then read -r -p "$1 [${2}]: " a < /dev/tty || true; fi
  echo "${a:-$2}"
}
if [[ ! -f "$FOLDER/config.json" && -f "$HERE/config.json" ]]; then cp "$HERE/config.json" "$FOLDER/config.json"; echo "config.json copied"; fi
if [[ ! -f "$FOLDER/config.json" || "${RECONFIGURE:-0}" == "1" ]]; then
  echo
  echo "=== School settings (press Enter to keep the value in brackets) ==="
  MYIP_DEFAULT="$( (ip route get 1.1.1.1 2>/dev/null || true) | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}')"; [[ -n "$MYIP_DEFAULT" ]] || MYIP_DEFAULT="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  MYIP="${MM_IP:-$(ask "This machine's IP address (the NEC phones send to it)" "$MYIP_DEFAULT")}"
  MODE="${MM_MODE:-$(ask "How do the phones reach the Yeastar? 1 = remote (RAS domain), 2 = Yeastar onsite proxy on this machine" "2")}"
  LINK="${MM_LINK:-}"
  while [[ ! "$LINK" =~ ^https?://[^/]+/.+ ]]; do
    LINK="$(ask "Paste the Yeastar provisioning link for the NEC phones (Auto Provisioning, e.g. https://.../ap/AbCd)" "")"
    [[ "$LINK" =~ ^https?://[^/]+/.+ ]] || echo "  paste the whole link, starting with http:// or https://"
  done
  PROV="$(echo "$LINK" | sed -E 's#^(https?://[^/]+).*#\1#')"
  LINKPATH="$(echo "$LINK" | sed -E 's#^https?://[^/]+##')"
  if [[ "$MODE" == "1" ]]; then
    RAS="${MM_RAS:-}"
    RAS_DEFAULT="$(echo "$PROV" | sed -E 's#^https?://([^/:]+).*#\1#; s#\.cloudpbx\.#.ras.#')"
    [[ "$RAS_DEFAULT" == *.ras.* ]] || RAS_DEFAULT=""
    while [[ -z "$RAS" ]]; do RAS="$(ask "Yeastar RAS domain for this school (e.g. school.ras.yeastar.com)" "$RAS_DEFAULT")"; done
    UPHOST="$RAS"; UPPORT=5060; REWRITE=true
  else
    UPHOST="${MM_PROXY:-$(ask "Onsite proxy address (normally this machine)" "$MYIP")}"
    UPPORT="${MM_PROXY_PORT:-$(ask "Onsite proxy SIP port" "5060")}"
    RAS=""; REWRITE=false
  fi
  STATE=""
  while ! [[ "$STATE" =~ ^(VIC|NSW|ACT|TAS|QLD|SA|NT|WA)$ ]]; do
    STATE="$(echo "${MM_STATE:-$(ask "State the school is in (VIC NSW ACT TAS QLD SA NT WA) - sets the phones' clock" "VIC")}" | tr a-z A-Z)"; MM_STATE=""
  done
  PW=""
  while ! [[ "$PW" =~ ^[0-9]{7,32}$ ]]; do
    PW="${MM_PHONE_PW:-$(ask "NEC phone admin password to use (digits only, 7-32)" "")}"
    MM_PHONE_PW=""
    [[ "$PW" =~ ^[0-9]{7,32}$ ]] || echo "  digits only, 7 to 32 of them"
  done
  KEYS="${MM_KEYS:-$(ask "Put the standard NEC classroom keys on every phone? Park 6000-6003 on buttons 1-4, Lockdown 5, Duress 6 (y/n)" "y")}"
  if [[ "$KEYS" =~ ^[Yy] ]]; then PARK="6000-6003"; KEYS=y; else KEYS=n; PARK="${MM_PARK:-$(ask "Park slot(s), e.g. 6000 or 6000-6009" "6000")}"; fi
  RELAY="${MM_RELAY:-$(ask "School lockdown relay address (none = no Lockdown/Duress keys)" "http://127.0.0.1:8099")}"
  PUSHPASS="$(head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  TOKEN="${MM_TOKEN:-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')}"
  MYIP="$MYIP" UPHOST="$UPHOST" UPPORT="$UPPORT" REWRITE="$REWRITE" PROV="$PROV" LINKPATH="$LINKPATH" PW="$PW" STATE="$STATE" PARK="$PARK" KEYS="$KEYS" RELAY="$RELAY" PUSHPASS="$PUSHPASS" TOKEN="$TOKEN" OUT="$FOLDER/config.json" "$NODE" -e '
    const e = process.env;
    const c = {
      listenIp: "0.0.0.0", listenPort: 5080, advertiseIp: e.MYIP,
      upstreamHost: e.UPHOST, upstreamPort: +e.UPPORT,
      domainRewrite: e.REWRITE === "true" ? { enabled: true, upstreamDomain: e.UPHOST } : { enabled: false },
      park: { enabled: true, slots: e.PARK.split(/[ ,]+/).filter(Boolean) },
      credentials: {},
      reboot: { enabled: true, username: "ADMIN", password: [e.PW, "6633222"] },
      admin: { port: 8090, token: e.TOKEN },
      provision: Object.assign({ upstreamBase: e.PROV.replace(/\/+$/, ""), port: 8091, state: e.STATE, linkPath: e.LINKPATH },
                               e.REWRITE === "true" ? {} : { sipServer: "", insecureTls: true }),
      stateFile: "state.json", logDir: "logs", logFullMessages: true };
    if (e.KEYS === "y") c.keys = { enabled: true, auto: true, entries: [
      { button: 1, name: "Park 1", number: "6000" }, { button: 2, name: "Park 2", number: "6001" },
      { button: 3, name: "Park 3", number: "6002" }, { button: 4, name: "Park 4", number: "6003" },
      { button: 5, name: "Lockdown", number: "*8801" }, { button: 6, name: "Duress", number: "*8802" } ] };
    if (e.RELAY && e.RELAY !== "none") c.lockdown = { enabled: true, relay: e.RELAY, lockdownNumber: "*8801", duressNumber: "*8802",
      lockdownButton: 5, pushPort: 8443, pushPass: e.PUSHPASS };
    require("fs").writeFileSync(e.OUT, JSON.stringify(c, null, 2) + "\n", { mode: 0o600 });'
  chmod 600 "$FOLDER/config.json"
  echo "Settings saved to $FOLDER/config.json"
  SHOW_SUMMARY=1
fi
"$NODE" -e "JSON.parse(require('fs').readFileSync('$FOLDER/config.json','utf8'))" || { echo "config.json is not valid JSON - fix it and re-run"; exit 1; }

# 3. systemd service: starts at boot, restarts if it stops
cat > "/etc/systemd/system/${SERVICE}.service" <<UNIT
[Unit]
Description=Cloudchat NEC middleman (NEC phones <-> Yeastar)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${FOLDER}
ExecStart=${NODE} ${FOLDER}/middleman.js ${FOLDER}/config.json
Restart=always
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable "$SERVICE" >/dev/null 2>&1
systemctl restart "$SERVICE"

# 4. Firewall (only if ufw is switched on)
read -r SIP ADMIN PROV PUSH < <("$NODE" -e "const c=JSON.parse(require('fs').readFileSync('$FOLDER/config.json','utf8'));console.log(c.listenPort||5080,(c.admin||{}).port||8090,(c.provision||{}).port||8091,(c.lockdown&&c.lockdown.enabled!==false)?(c.lockdown.pushPort||8443):0)")
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow "${SIP}/udp" >/dev/null; ufw allow "${ADMIN}/tcp" >/dev/null; ufw allow "${PROV}/tcp" >/dev/null
  [[ "$PUSH" != "0" ]] && ufw allow "${PUSH}/tcp" >/dev/null
  echo "Firewall: opened ${SIP}/udp (SIP), ${ADMIN}/tcp (admin page), ${PROV}/tcp (provisioning)"
fi

# 5. Check it is running
sleep 3
if systemctl is-active --quiet "$SERVICE"; then
  echo "NEC middleman is running - OK"
  if [[ "${SHOW_SUMMARY:-0}" == "1" ]]; then
    "$NODE" -e '
      const c = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
      const p = c.provision.upstreamBase;
      console.log("");
      console.log("  Mode:                               " + (c.domainRewrite.enabled === false ? "Yeastar onsite proxy at " + c.upstreamHost + ":" + c.upstreamPort : "remote via " + c.upstreamHost));
      console.log("  DHCP option 66 for the NEC phones:  http://" + c.advertiseIp + ":" + c.provision.port + (c.provision.linkPath || "/<path of the Yeastar provisioning link>"));
      console.log("  Admin page:                         http://" + c.advertiseIp + ":" + c.admin.port + "/?token=" + c.admin.token);
      console.log("");' "$FOLDER/config.json"
  fi
  echo "  live log:   sudo journalctl -u $SERVICE -f"
  echo "  SIP log:    $FOLDER/logs/"
  echo "  restart:    sudo systemctl restart $SERVICE"
else
  echo "NEC middleman did not start - see: sudo journalctl -u $SERVICE -n 50"
  exit 1
fi
