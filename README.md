# Torrent Blocker for VPS / 3x-ui / Xray

Blocks torrent downloads (uTorrent, uTorrent Web, qBittorrent, BitTorrent, BitComet, Transmission, etc.) on your VPS so your users can't get your hosting account suspended for DMCA / abuse reports.

## Install (one line)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/x-kevinbro/torrent-blocker/main/install.sh)
```

Optional **strict mode** (also blocks uTP/DHT over UDP to unusual ports – strongest, but may affect some online games / VoIP apps):

```bash
STRICT=1 bash <(curl -fsSL https://raw.githubusercontent.com/x-kevinbro/torrent-blocker/main/install.sh)
```

## What it does

| Layer | Blocks |
| --- | --- |
| Firewall (iptables + ip6tables, survives reboot) | BitTorrent handshakes, DHT (`get_peers`, `find_node`, `announce_peer`), HTTP tracker announces (`info_hash`, `peer_id`), UDP tracker protocol, magnet / metadata / PEX traffic, torrent client user-agents, default torrent ports (6881-6999, 51413, 6969, 1337, 2710) |
| Xray (3x-ui, auto-detected) | `bittorrent` protocol rule, public tracker domains (`geosite:category-public-tracker`, `geosite:category-pt`, `torrent` / `tracker` domains), turns on sniffing (`routeOnly`) on every inbound so detection works |
| Strict mode (optional) | New outbound UDP to non-common ports |

Before changing 3x-ui it backs up `/etc/x-ui/x-ui.db` to `/etc/torrent-block/`, tests the new Xray config, and rolls back automatically if Xray fails to start.

## Commands

```bash
torrent-block status       # see how many torrent packets were dropped
torrent-block strict-on    # enable strict UDP mode
torrent-block strict-off   # disable strict UDP mode
torrent-block remove       # uninstall everything and undo the 3x-ui changes
```

## Limits

No server-side method can block 100% of torrents: a client using full encryption **and** only HTTPS trackers can sometimes slip through. The combination here (plus strict mode) stops practically all real-world torrent clients.
