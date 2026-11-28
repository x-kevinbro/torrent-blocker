#!/usr/bin/env bash
# =============================================================================
#  Torrent Blocker for VPS / 3x-ui / Xray
#  https://github.com/x-kevinbro/torrent-blocker
#
#  Layers:
#   1. Firewall (iptables/ip6tables): drops BitTorrent handshakes, DHT, tracker
#      requests (HTTP + UDP), magnet/peer traffic and default torrent ports.
#   2. Xray (3x-ui): blocks "bittorrent" protocol + public tracker domains and
#      turns on sniffing (routeOnly) for every inbound so detection works.
#   3. Optional STRICT mode: drops new outbound UDP to non-common ports
#      (kills uTP / DHT almost completely, may affect some games/VoIP).
#
#  Usage:
#    bash <(curl -fsSL https://raw.githubusercontent.com/x-kevinbro/torrent-blocker/main/install.sh)
#    torrent-block install | status | apply | remove
#    STRICT=1 torrent-block install     # optional strict UDP mode
# =============================================================================
set -euo pipefail

RAW_URL="https://raw.githubusercontent.com/x-kevinbro/torrent-blocker/main/install.sh"
BIN=/usr/local/sbin/torrent-block
SVC=/etc/systemd/system/torrent-block.service
CONF_DIR=/etc/torrent-block
CHAIN=TORRENT_BLOCK
XUI_DB=/etc/x-ui/x-ui.db
XUI_BIN_DIR=/usr/local/x-ui/bin

G='\033[0;32m'; Y='\033[1;33m'; R='\033[0;31m'; N='\033[0m'
ok(){ echo -e "${G}[✓]${N} $*"; }
warn(){ echo -e "${Y}[!]${N} $*"; }
die(){ echo -e "${R}[x]${N} $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run as root (sudo -i)."

# ---- strings that only appear in torrent traffic (case-insensitive) ---------
PATTERNS=(
  "BitTorrent protocol"   # peer handshake
  "torrent"               # client user-agents, .torrent files, tracker urls
  "info_hash"             # HTTP tracker announce
  "peer_id="              # HTTP tracker announce
  "/announce?"            # HTTP tracker announce
  "/scrape?"              # HTTP tracker scrape
  "announce_peer"         # DHT
  "get_peers"             # DHT
  "find_node"             # DHT
  "d1:ad2:id20:"          # DHT query
  "d1:rd2:id20:"          # DHT response
  "magnet:?xt=urn:btih"   # magnet links
  "ut_metadata"           # metadata exchange
  "ut_pex"                # peer exchange
  "azureus"               # Vuze/Azureus
)
TORRENT_PORTS="6881:6999,51413,6969,1337,2710"
STRICT_ALLOW_UDP="53,67,68,123,443,500,853,1194,1701,3478:3481,4500,5349,8801:8810,19302:19309,51820"

ensure_deps(){
  command -v iptables >/dev/null || { apt-get update -qq && apt-get install -y -qq iptables >/dev/null; } || die "iptables missing"
  iptables -m string --help >/dev/null 2>&1 || die "iptables 'string' module not available on this kernel"
}

fw_flush_family(){
  local ipt=$1
  command -v "$ipt" >/dev/null || return 0
  while "$ipt" -D OUTPUT -j "$CHAIN" 2>/dev/null; do :; done
  while "$ipt" -D FORWARD -j "$CHAIN" 2>/dev/null; do :; done
  "$ipt" -F "$CHAIN" 2>/dev/null || true
  "$ipt" -X "$CHAIN" 2>/dev/null || true
}

fw_apply_family(){
  local ipt=$1 udp_off_from udp_off_to
  command -v "$ipt" >/dev/null || return 0
  "$ipt" -L >/dev/null 2>&1 || return 0
  fw_flush_family "$ipt"
  "$ipt" -N "$CHAIN"
  # never touch loopback
  "$ipt" -A "$CHAIN" -o lo -j RETURN
  for p in "${PATTERNS[@]}"; do
    "$ipt" -A "$CHAIN" -m string --string "$p" --algo bm --icase -j DROP
  done
  # UDP tracker protocol "connect" magic 0x41727101980 at start of UDP payload
  if [ "$ipt" = iptables ]; then udp_off_from=28; udp_off_to=40; else udp_off_from=48; udp_off_to=60; fi
  "$ipt" -A "$CHAIN" -p udp -m string --hex-string "|0000041727101980|" --algo bm --from $udp_off_from --to $udp_off_to -j DROP
  # default torrent / tracker ports
  "$ipt" -A "$CHAIN" -p tcp -m multiport --dports "$TORRENT_PORTS" -j DROP
  "$ipt" -A "$CHAIN" -p udp -m multiport --dports "$TORRENT_PORTS" -j DROP
  # optional strict mode: only new outbound UDP to well-known ports allowed
  if [ "$(cat $CONF_DIR/strict 2>/dev/null || echo 0)" = 1 ]; then
    "$ipt" -A "$CHAIN" -p udp -m conntrack --ctstate NEW -m multiport ! --dports "$STRICT_ALLOW_UDP" -j DROP
  fi
  "$ipt" -I OUTPUT 1 -j "$CHAIN"
  "$ipt" -I FORWARD 1 -j "$CHAIN"
}

fw_apply(){ fw_apply_family iptables; fw_apply_family ip6tables; }
fw_flush(){ fw_flush_family iptables; fw_flush_family ip6tables; }

# ---- Xray / 3x-ui part -------------------------------------------------------
xray_patch(){ # $1 = apply | remove
  [ -f "$XUI_DB" ] || { warn "3x-ui not found ($XUI_DB) - firewall-only mode."; return 0; }
  command -v python3 >/dev/null || { warn "python3 missing - skipping Xray part."; return 0; }
  local xray; xray=$(ls $XUI_BIN_DIR/xray-linux-* 2>/dev/null | head -1)
  mkdir -p "$CONF_DIR"
  cp -a "$XUI_DB" "$CONF_DIR/x-ui.db.bak-$(date +%Y%m%d-%H%M%S)"
  ACTION="$1" XRAY="$xray" BIN_DIR="$XUI_BIN_DIR" DB="$XUI_DB" CONF="$CONF_DIR" python3 - <<'PY'
import json, os, sqlite3, subprocess, sys, re
act, xray, bdir, dbp, conf = (os.environ[k] for k in ("ACTION","XRAY","BIN_DIR","DB","CONF"))
db = sqlite3.connect(dbp)
TAGS = ("torrent-block", "torrent-block-domains")

def geosite_has(cat):
    try:
        data = open(os.path.join(bdir, "geosite.dat"), "rb").read()
        return re.search(rb"[^A-Za-z0-9_-]" + cat.upper().encode() + rb"[^A-Za-z0-9_!@-]", data) is not None
    except Exception:
        return False

def patch(c, add=True):
    r = c.setdefault("routing", {})
    rules = [x for x in r.get("rules", []) if x.get("ruleTag") not in TAGS]
    if add:
        doms = ["keyword:torrent", "regexp:(^|\\.)(open)?tracker[0-9]*\\."]
        for cat in ("category-public-tracker", "category-pt"):
            if geosite_has(cat): doms.insert(0, "geosite:" + cat)
        new = [{"type": "field", "ruleTag": "torrent-block", "protocol": ["bittorrent"], "outboundTag": "blocked"},
               {"type": "field", "ruleTag": "torrent-block-domains", "domain": doms, "outboundTag": "blocked"}]
        idx = next((i + 1 for i, x in enumerate(rules) if x.get("outboundTag") == "api"), 0)
        rules = rules[:idx] + new + rules[idx:]
        obs = c.setdefault("outbounds", [])
        if not any(o.get("tag") == "blocked" for o in obs):
            obs.append({"tag": "blocked", "protocol": "blackhole", "settings": {}})
    r["rules"] = rules
    return c

# template (3x-ui stores it in settings.xrayTemplateConfig)
row = db.execute("select value from settings where key='xrayTemplateConfig'").fetchone()
if row:
    tpl = json.loads(row[0])
else:
    tpl = json.load(open(os.path.join(bdir, "config.json")))
    tpl["inbounds"] = [i for i in tpl.get("inbounds", []) if not str(i.get("tag", "")).startswith("inbound-")]

# sniffing changes
changed_file = os.path.join(conf, "sniff-changed.json")
sniff_updates = {}
if act == "apply":
    changed = json.load(open(changed_file)) if os.path.exists(changed_file) else {}
    for iid, port, sn in db.execute("select id, port, sniffing from inbounds"):
        try: s = json.loads(sn) if sn else {}
        except Exception: s = {}
        if not s.get("enabled"):
            changed.setdefault(str(iid), sn)
            s.update({"enabled": True, "routeOnly": True, "metadataOnly": False,
                      "destOverride": s.get("destOverride") or ["http", "tls", "quic"]})
            sniff_updates[iid] = (port, json.dumps(s, indent=2))
else:
    changed = json.load(open(changed_file)) if os.path.exists(changed_file) else {}
    for iid, orig in changed.items():
        sniff_updates[int(iid)] = (None, orig)

new_tpl = patch(json.loads(json.dumps(tpl)), add=(act == "apply"))

# validate against the live config before touching the panel database
live = json.load(open(os.path.join(bdir, "config.json")))
test = patch(live, add=(act == "apply"))
for ib in test.get("inbounds", []):
    for iid, (port, sn) in sniff_updates.items():
        if port is not None and ib.get("port") == port:
            ib["sniffing"] = json.loads(sn)
if xray:
    json.dump(test, open("/tmp/torrent-block-test.json", "w"))
    res = subprocess.run([xray, "run", "-test", "-c", "/tmp/torrent-block-test.json"], capture_output=True, text=True)
    if "Configuration OK" not in res.stdout + res.stderr:
        print("Xray config test FAILED, nothing changed:\n" + (res.stdout + res.stderr)[-800:]); sys.exit(2)

if row:
    db.execute("update settings set value=? where key='xrayTemplateConfig'", (json.dumps(new_tpl, indent=2),))
else:
    db.execute("insert into settings(key, value) values('xrayTemplateConfig', ?)", (json.dumps(new_tpl, indent=2),))
for iid, (_, sn) in sniff_updates.items():
    db.execute("update inbounds set sniffing=? where id=?", (sn, iid))
db.commit()
if act == "apply":
    json.dump(changed, open(changed_file, "w"))
elif os.path.exists(changed_file):
    os.remove(changed_file)
print(f"xray rules {'added' if act=='apply' else 'removed'}; sniffing changed on {len(sniff_updates)} inbound(s)")
PY
  systemctl restart x-ui
  sleep 5
  if systemctl is-active --quiet x-ui && pgrep -f "xray-linux" >/dev/null; then
    ok "3x-ui restarted, Xray running."
  else
    warn "Xray did not start - restoring previous panel database."
    cp -a "$(ls -t $CONF_DIR/x-ui.db.bak-* | head -1)" "$XUI_DB"; systemctl restart x-ui
    die "Rolled back. Please open an issue with: journalctl -u x-ui -n 50"
  fi
}

install_service(){
  if [ -f "$0" ] && [ "$(readlink -f "$0")" != "$BIN" ] && grep -q "Torrent Blocker" "$0" 2>/dev/null; then
    cp "$0" "$BIN"
  elif [ "$(readlink -f "$0" 2>/dev/null)" != "$BIN" ]; then
    curl -fsSL "$RAW_URL" -o "$BIN" || die "Could not download $RAW_URL"
  fi
  chmod +x "$BIN"
  cat > "$SVC" <<EOF
[Unit]
Description=Torrent Blocker firewall rules
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$BIN apply
ExecStop=$BIN flush

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable torrent-block.service >/dev/null 2>&1
}

status(){
  echo "== Firewall (packets dropped per rule) =="
  iptables -L "$CHAIN" -v -n 2>/dev/null | awk 'NR>2 && $3=="DROP"{printf "  %-10s %s\n",$1,substr($0,index($0,$10))}' || warn "firewall chain not loaded"
  echo "== Service ==";  systemctl is-enabled torrent-block 2>/dev/null || true
  echo "== Strict UDP mode: $( [ "$(cat $CONF_DIR/strict 2>/dev/null)" = 1 ] && echo ON || echo off )"
  if [ -f "$XUI_BIN_DIR/config.json" ]; then
    echo "== Xray rules ==";  grep -o '"ruleTag": *"torrent-block[a-z-]*"' "$XUI_BIN_DIR/config.json" | sort -u || echo "  none"
  fi
}

case "${1:-install}" in
  install)
    ensure_deps; mkdir -p "$CONF_DIR"
    echo "${STRICT:-0}" > "$CONF_DIR/strict"
    install_service
    fw_apply; ok "Firewall torrent rules active (IPv4 + IPv6)."
    systemctl start torrent-block.service >/dev/null 2>&1 || true
    xray_patch apply
    ok "Done. Check anytime with: torrent-block status"
    ;;
  apply)  fw_apply ;;
  flush)  fw_flush ;;
  status) status ;;
  strict-on)  mkdir -p "$CONF_DIR"; echo 1 > "$CONF_DIR/strict"; fw_apply; ok "Strict UDP mode ON" ;;
  strict-off) mkdir -p "$CONF_DIR"; echo 0 > "$CONF_DIR/strict"; fw_apply; ok "Strict UDP mode off" ;;
  remove|uninstall)
    fw_flush; systemctl disable --now torrent-block.service >/dev/null 2>&1 || true
    rm -f "$SVC"; systemctl daemon-reload
    xray_patch remove
    rm -f "$BIN"; ok "Torrent Blocker removed (backups kept in $CONF_DIR)."
    ;;
  *) echo "Usage: torrent-block {install|status|strict-on|strict-off|remove}"; exit 1 ;;
esac
