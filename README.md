# NEC middleman - v0.12.0 (proxy + park + reboot + provisioning + time zone + Lockdown/Duress keys)


## What's new in v0.12.0
- **Duress stays on.** Pressing the Duress key sends the alert and the key stays solid red until the duress is
  cleared: by pressing the Duress key again in the room, or from Reception (CLEAR ALL, or CLEAR ROOM).
  Needs the school lockdown relay v9.6 or later. The Duress key is button 6 (`"duressButton"` in config.json).

## Install on a school's Ubuntu machine (one line)

    curl -fsSL https://raw.githubusercontent.com/cloud-chat/nec-middleman/main/install.sh | sudo bash

The first run asks whether the phones reach the Yeastar remotely (RAS) or through the Yeastar onsite proxy on the same machine, asks you to paste the NEC provisioning link, then the other school settings, and shows the DHCP option 66 value and the admin page link.
Run the same line again to update (the school's settings are kept). `sudo RECONFIGURE=1 bash /opt/nec-middleman/install-middleman.sh` asks the questions again.

Sits between NEC phones and the Yeastar. This first version changes **nothing about how calls
behave**. It only puts itself in the path, so the NEC fixes (park, BLF flashing, reboot,
lockdown) can be added as rules on top.

```
NEC phone --UDP 5080--> middleman (this PC / later the school VM) --> Yeastar (RAS SBC or on-site proxy)
```

What it already does:
- Passes every SIP message through, byte-for-byte unless it has to change a header.
  It was checked against all 511 messages in our Wireshark captures.
- Gives each phone its own fixed upstream socket. After a phone reboots, the Yeastar still sees
  the same address, so old BLF subscriptions don't pile up (we saw five stale ones).
- Keeps every in-dialog message (BYE, re-INVITE, ACK, NOTIFY) flowing through the middleman
  in both directions.
- Logs every message: a one-line summary in the window, and the full text in `logs\sip-YYYY-MM-DD.log`.
  This replaces Wireshark for NEC testing.
- Leaves audio alone. RTP still goes phone <-> Yeastar directly.

Not in this version: the NEC fixes themselves, TCP/TLS, the status page, the lockdown relay link.

## Run it on a Windows PC (test bench)

1. Install **Node.js LTS** from nodejs.org. Nothing else needs installing; there are no packages.
2. Unzip this folder, e.g. to `C:\nec-middleman`.
3. Edit `config.json`:
   - `advertiseIp`: this PC's LAN address, e.g. `192.168.1.20`. Set it by hand. `auto` can
     pick the wrong adapter on a PC with VPN or Wi-Fi adapters.
   - `upstreamHost`: `yourpbx.ras.yeastar.com` for the demo system, or the on-site proxy's IP at a school.
4. Allow it through Windows Firewall (PowerShell as Administrator, once):
   ```
   New-NetFirewallRule -DisplayName "NEC middleman" -Direction Inbound -Program (Get-Command node).Source -Action Allow
   ```
5. Start it from the folder:
   ```
   node middleman.js
   ```
   Stop with Ctrl+C. Optional self-test: `node test\sim.js` should print `All 22 tests passed`.

## Keep it running on Windows (test bench)
Running it in a PowerShell window is fine for watching, but if the window is closed, frozen (QuickEdit) or the PC
restarts, the NEC phones lose service. To run it in the background instead - PowerShell **as Administrator**:

    cd "C:\Users\<you>\Desktop\NEC Middle\nec-middleman"
    powershell -ExecutionPolicy Bypass -File .\install-middleman-windows.ps1

It stops any copy already running, opens the firewall, and creates the scheduled task "Cloudchat NEC Middleman":
starts with the PC, restarts the middleman within 5 s if it stops, and re-checks every 5 minutes.
Watch it with the admin page or `logs\sip-<date>.log`; crashes and restarts go to `logs\service.log`.
Re-run it after unzipping a new version. Stop/remove commands are at the top of the script.

### Log window
Easiest from any PC on the network: **http://<server>:8090/log?token=...** (live log in the browser; tick "full SIP messages" for everything, type in the filter box to show only one phone or method). Also linked from the admin page.

`view-log.ps1` opens a live view of the log (add `-Full` for every SIP message). It's view only.
`add-log-window-at-login.ps1` (run once, normal PowerShell) makes that window open each time you log in.

## Run it on Ubuntu (Yeastar on-site proxy machine - production)
Copy the unzipped `nec-middleman` folder to the Ubuntu machine (with your `config.json` in it if you have one), then in that folder:

    sudo bash install-middleman.sh

The first time, it asks for the school's settings (this machine's IP, the Yeastar RAS domain, the provisioning
address, the NEC admin password, park slots) and writes config.json; it then shows the DHCP option 66 value and
the admin page link. `sudo RECONFIGURE=1 bash install-middleman.sh` asks again. SIP passwords are not needed in
config.json: the middleman learns each phone's from its provisioning file (credentials.learned.json, owner-only).
It installs Node.js if needed, copies the program to `/opt/nec-middleman`, keeps any existing config.json /
state.json / logs, starts it as the always-on service `nec-middleman`, and opens its ports if the ufw firewall is on.
Re-run it to update. Useful commands:

    sudo journalctl -u nec-middleman -f          live log (Ctrl+C to stop watching - the service keeps running)
    sudo nano /opt/nec-middleman/config.json     edit settings, then:
    sudo systemctl restart nec-middleman

The lockdown relay installs on the same machine with its own `install-lockdown-relay.sh` (port 8099, /opt/lockdown).

## Point the DT900 at it

On the DT900's web UI (SIP settings):
- **SIP server / 1st Server Address** = this PC's IP (e.g. `192.168.1.20`), **port 5080**.
- **Domain**: if the phone has a separate *domain* (or *outbound proxy*) field, keep the domain as
  `yourpbx.ras.yeastar.com` and leave `domainRewrite` off.
  If it only has the one server field, set `"domainRewrite": { "enabled": true, ... }` in `config.json`
  and restart the middleman. It swaps the PC's IP for the real domain on the way to the Yeastar.
- **Yeastar auto-provisioning will overwrite these settings** when the phone resyncs or reboots.
  While testing, take this phone off auto-provisioning in the Yeastar, or clear the provisioning
  server on the phone.

Reboot the phone. In the middleman window you should see `New phone 192.168.1.50`, then
`REGISTER` going `>> YEASTAR` and `200 OK` coming back `>> PHONE`.

## Test checklist (everything should behave exactly as it does today)

| Test | Expected |
|---|---|
| Phone registers | Yeastar shows ext 1000 registered |
| Call out / call in / hang up both ends | Normal audio both ways |
| BLF keys | Solid red when busy, as before |
| Park retrieve from the 6000 key | Works as before |
| Reboot the phone | Log says "now sends from port ... rebooted?" and the Yeastar keeps **one** registration with no stale subscriptions |

If anything behaves differently from today, send `logs\sip-<today>.log`. It has every message both ways.

**Rollback:** point the phone's server back at `yourpbx.ras.yeastar.com:5060`.

## Files

```
middleman.js      start here
config.json       settings
lib/sip.js        SIP parser (no dependencies)
lib/proxy.js      the proxy: flows, Via, Contact, domain rewrite
lib/log.js        console + trace file
lib/digest.js     password (digest) handling for requests the middleman sends itself
lib/rules/park.js the park fix
lib/rules/reboot.js remote reboot
lib/rules/blf.js  BLF test injector (finds the NEC flashing state)
lib/admin.js      admin / status page
lib/provision.js  provisioning pass-through (option 66)
test/sim.js       simulated NEC phone + Yeastar, built from the captured call flows
state.json        created at runtime: per-phone sockets and dialog tokens (survives restarts)
```

## Rule: park (v0.2)

With a call on hold, a DT900's park key makes a new call to the slot instead of transferring.
The middleman spots this (a call on hold, then a call to a slot listed in `park.slots`) and:
1. answers the phone's call to the slot itself
2. sends the Yeastar the same REFER a Yealink sends, on the held call, so the Yeastar parks it
3. hangs up the held call on both sides and closes the slot call, so the phone goes idle

Calling a slot with no call on hold (retrieving a parked call) passes straight through.

```
"park": { "enabled": true, "slots": ["6000"] }      ranges work too: ["6000-6009"]
"credentials": { "1000": "<ext 1000 registration password>" }
```
`credentials` is only needed if the Yeastar asks for a password on the REFER. If it does, the log says
`PARK: Yeastar asked for a password on REFER - add "1000" to "credentials"`.

The window shows each step: `PARK: ... pressed park`, `Yeastar accepted (202)`, `held call cleared`, `done`.

## Rule: reboot (v0.3)

The Yeastar reboots phones with a SIP `NOTIFY` (`Event: check-sync;reboot=true`), which NEC phones ignore.
The middleman answers it, logs in to the phone's web page and presses Reboot Phone for you:
`index.cgi?username=ADMIN&password=...` (the page returns `session=xxxx`), then `index.cgi?session=xxxx&set=reboot&item=0`.

```
"reboot": { "enabled": true, "username": "ADMIN", "password": "<phone admin password>" }
```
If a phone has a different password: `"phones": { "192.168.1.50": { "password": "..." } }` inside `reboot`.
Repeat reboot requests within 60 seconds are ignored, so retransmissions don't cause a reboot loop.

`password` can be a list. **Put the password you want phones to have first**, then the phone's default:
`"password": ["<your 7-32 digit password>", "<NEC default>"]`. NEC phones can fall back to the default after a
reboot, and then insist on a new password. When the middleman sees that Change Password page, it sets the phone
back to the first password in the list (it must be **7-32 digits, numbers only**), logs in and reboots.
The password that worked for each phone is tried first next time. It also stops before the phone's ADMIN login locks
(the phone locks ADMIN for 10 minutes after too many wrong passwords).

## Admin page (v0.3)

`http://<server>:8090/?token=<token>` lists the NEC phones, with a Reboot link for each.
`/status?token=...` gives the same as JSON. Set the token in `"admin": { "port": 8090, "token": "..." }`.
Use it to test reboots without the Yeastar.

## Provisioning pass-through (v0.4)

Point DHCP option 66 at the middleman instead of the Yeastar. Take the Yeastar's provisioning link
(Auto Provisioning, phone, *Provision Link (Remote)*), keep its path, and use the middleman's address:

```
Yeastar link : https://yourpbx.cloudpbx.yeastar.com:8088/ap/AbCd
option 66    : http://192.168.1.20:8091/ap/AbCd
```
```
"provision": { "upstreamBase": "https://yourpbx.cloudpbx.yeastar.com:8088", "port": 8091, "dst": "AU" }
```
The middleman fetches the config from the Yeastar, passing on the phone's User-Agent (model + MAC), then:
- sets every line's **outbound proxy** to itself (its IP + SIP port). The phone keeps the real SIP
  domain but sends everything through the middleman.
- fixes **daylight saving** to Australian rules (the Yeastar's NEC template has US dates)
- serves it to the phone; anything else (firmware etc.) passes through untouched

Use the **default** Yeastar NEC template. The custom one isn't needed, because the middleman adds the proxy.
The window shows `PROVISION: <ip> GET ... -> Yeastar 200  NEC config: line 1 outbound proxy -> ...`.
A copy of the last config each phone got is saved as `logs\provision-<ip>.xml`, with passwords masked.

## BLF test page (v0.5)

The Yeastar sends NEC phones only two BLF states (XPIDF `inuse/onthephone` = solid red, `open/online` = off), so
a ringing extension can't flash. To find which state the DT900 flashes on, open the admin page and click
**BLF test** next to a phone. For each BLF key you get buttons with different status/substatus pairs (plus a
custom box). Clicking one sends that state straight to the key, so you can watch the LED. The Yeastar's next real
update puts the key back (or click *restore real state*). The phone must have subscribed through the middleman, so
reboot it once after starting the middleman.

## Next rules (in order)

1. **BLF ringing:** once the test page finds a flashing state, subscribe to the Yeastar with `dialog` and send the NEC that state while an extension rings.
2. **Lockdown:** a `*LD` key, a Yealink-style push listener and the relay link.

### BLF blink test (v0.5.1)
On the BLF test page each key now has **Blink test** buttons (fast 400 ms, normal 1000 ms, slow 2000 ms).
The middleman alternates red / off on that key for 10 seconds, then puts back the real state from the Yeastar.
The DT900 has no flashing state of its own in presence XML (inuse = red, everything else = off),
so this is how ringing and lockdown flashing would be shown.

### Park key light via dialog (v0.6, OFF by default - `"park": {"keyAsDialog": true}`)
Not needed on the DT900: a BLF-type key on 6000 already lights red when a call is parked. Kept for other models.

The DT900 subscribes to its park key (6000) with presence, and the Yeastar's presence for a park slot is always
"open", so the key never lit. Yealinks subscribe with dialog, and the Yeastar then reports `confirmed` while a call
is parked. For the slots listed in `park.slots` the middleman now subscribes to the Yeastar as dialog on the
phone's behalf and turns each update back into what the NEC understands: parked = solid red, empty = off.
Other BLF keys are not touched. Reboot the phone once after upgrading so the park key subscribes again.
Log lines: `PARK KEY: <ip> slot 6000 has a parked call -> key red` / `is empty -> key off`.

## Standard keys (v0.7)
The Yeastar's NEC template has no key settings, so the middleman puts the school's standard keys on each
NEC phone through the phone's web page (same login as reboot). On the DT900 a BLF key is a Contact List entry:
name, number, speed dial (= button number) and monitor (1 = visual).

    "keys": { "enabled": true, "auto": false,
              "entries": [ { "button": 3, "name": "Park", "number": "6000" } ] }

Admin page -> **Keys** next to a phone: shows what's on the phone and what would change; **Save to phone** writes it.
Only the configured buttons are touched. A different key already on one of those buttons is replaced (shown first).
`"auto": true` checks each phone about 30 s after it boots and fixes its keys without the admin page.


## Lockdown and Duress keys (v0.10)
Works with the school lockdown relay (github.com/cloud-chat/school-lockdown) on the same machine.
- Keys: the installer can put the standard classroom layout on every NEC phone (Park 6000-6003 on buttons 1-4,
  Lockdown on 5, Duress on 6) through the phone's web page, about 30 s after each boot. Leave those buttons empty in the Yeastar.
- Lockdown (*8801): lights up (flashing) while Reception has the school in lockdown. Pressing it does nothing.
- Duress (*8802): pressing it pops up "DURESS - <room>" with a beep on every Reception phone. The key shows red
  for a few seconds when the relay has it (flashes if the relay could not be reached). Nothing shows in the room.
- The middleman answers the phones' BLF subscriptions for *8801/*8802 itself, registers every NEC phone with the
  relay as a classroom phone, and receives the relay's light commands on https port 8443 (self-signed certificate,
  made with openssl on first start).

    "lockdown": { "enabled": true, "relay": "http://127.0.0.1:8099", "lockdownNumber": "*8801",
                  "duressNumber": "*8802", "lockdownButton": 5, "pushPort": 8443, "pushPass": "<random>" }

## Time zone (v0.10.1)
The Yeastar's NEC template only offers GMT and CET, so the middleman sets the phone's clock from the school's state
(`"provision": { "state": "VIC" }`, asked by the installer): VIC/NSW/ACT/TAS GMT+10 with daylight saving, QLD GMT+10,
SA GMT+9.5 with daylight saving, NT GMT+9.5, WA GMT+8. Without "state" it uses GMT+10 with Australian daylight saving.
Leave the Yeastar template's Time Zone on GMT. (Half-hour zones for SA/NT are untested on the DT900.)

## DND on the message lamp (v0.11 - OFF by default since v0.11.2)
The Yeastar's DND codes (*93 Do Not Disturb, *91 Available, other *9x presence codes) work on the NEC, but the
Yeastar never tells the phone. The middleman sees the code being dialled and keeps the message waiting lamp on
while the phone is in DND (lamp on = voicemail waiting or DND). DND changed in Linkus or the Yeastar web is not
seen - dial *91 on the phone. The phone also shows its voicemail envelope, so it is off by default;
switch it on with "dnd": { "enabled": true }; codes: "onCode", "offCodes".
