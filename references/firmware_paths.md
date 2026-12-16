# Xiaomi MiWiFi Firmware Path Map (RD05/R4A lineage)

## HTTP endpoints (luci API)

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/cgi-bin/luci/api/xqsystem/login` | POST | Get stok token. Body: username, password (sha256 SCRAM-like), logtype=2, nonce |
| `/cgi-bin/luci/api/xqsystem/renew_token?ip=127.0.0.1` | GET (Host: localhost) | SSRF token theft, bypasses SDK auth |
| `/cgi-bin/luci/api/xqsystem/reboot` | GET | Reboot router |
| `/cgi-bin/luci/api/xqsystem/upload_rom` | POST multipart | Flash firmware (needs /tmp space) |
| `/cgi-bin/luci/api/misystem/c_upload` | POST multipart (field: image) | Config backup upload -> /tmp/cfgbackup.tar.gz. Only accepts pristine des+mbu package |
| `/cgi-bin/luci/api/misystem/c_download` | GET ?filename= | Config backup download |
| `/cgi-bin/luci/api/misystem/iperf` | GET | Trigger speedtest -> auto_speedtestd -> download_speedtest |
| `/cgi-bin/luci/api/misystem/sys_log` | GET | Generate log tar, returns filename |
| `/cgi-bin/luci/api/misystem/status` | GET | Device list, WAN info, memory |
| `/cgi-bin/luci/api/misystem/devicelist` | GET | Connected devices |
| `/cgi-bin/luci/api/xqnetwork/wifi_detail_all` | GET | WiFi SSID + plaintext PSK |
| `/cgi-bin/luci/api/xqnetwork/scan_mesh_node` | GET | Mesh scan |
| `/cgi-bin/luci/api/misns/wifi_access` | GET | CVE-2018-13023 command injection (patched on 2024 RD05) |
| `/cgi-bin/upload?target=&file_rename=&backupType=` | POST multipart | Arbitrary file write. backupType non-empty bypasses prefix whitelist |
| `/backup/log/<filename>` | GET | Download sys_log tar from /tmp/syslogbackup/ |

## Firmware files

| Path | Role |
|------|------|
| `/usr/sbin/auto_speedtestd` | Speedtest daemon, listens 127.0.0.1:1036, orchestrates download/upload_speedtest |
| `/usr/bin/download_speedtest` | Reads /tmp/speedtest_urls.xml, `os.execute('wget -q -O /dev/null ' .. url)` — injection point |
| `/usr/bin/upload_speedtest` | Upload speedtest, `ab_work` command injection variant |
| `/usr/bin/prepare_speedtest_xml` | Generates /tmp/speedtest_urls.xml from ab config |
| `/usr/sbin/speedtest_cmd` | Lua CLI, connects to 1036, sends action strings |
| `/etc/init.d/auto_speedtest` | Init script, `do_speedtest` subcommand triggers immediate test |
| `/etc/config/ab` | UCI config: `ab.settings.enabled`, speedtest intervals |
| `/www/cgi-bin/upload` | FastCGI upload handler, `target`/`file_rename`/`backupType` params |
| `/www/cgi-bin/luci` | Lua SGI entry, loads luci dispatcher |
| `/usr/lib/lua/luci/controller/api/misystem.lua` | c_upload/c_download/iperf/sys_log handlers |
| `/usr/lib/lua/luci/controller/api/xqsystem.lua` | login/reboot/upload_rom/renew_token |
| `/usr/lib/lua/luci/controller/api/misns.lua` | wifi_access (CVE-2018-13023) |
| `/usr/lib/lua/xiaoqiang/module/XQBackup.lua` | Config backup: /tmp/cfgbackup.tar.gz, /tmp/syslogbackup/, /backup/log/ |
| `/usr/sbin/log_collection.sh` | Log packer, writes /tmp/log.tar.gz |
| `/etc/sysapihttpd/sysapihttpd.conf` | nginx config: listens 80/8098, /backup/log/ alias, FastCGI proxy |
| `/usr/sbin/sysapi` | Shell API: system_info, macfilter, traffic_ctl, webinitrdr |

## Fate/Z bytecode

- Magic: `1b 46 61 74 65 2f 5a 1b` (ESC F a t e / Z ESC)
- Header: 16 bytes, then proto tree
- Strings: u32 LE length (includes NUL), then XOR-encoded bytes. Per-string single-byte key, key varies per string.
- Known decode keys: misns.lua `wifi_access` = 0xd3; misystem.lua `iperf` = 0x0b, `c_upload` = 0xac
- Not standard lua 5.1 bytecode — luac/loadstring will not work

## Nginx routing

- Port 80/8098: main server, root /www, FastCGI proxy to 127.0.0.1:8920 (fcgi-cgi via spawn-fcgi)
- `/cgi-bin/upload`: internal, FastCGI to upload CGI
- `/uploadfile/cgi-bin/luci/...`: ROM upload path, client_body_temp /tmp/uploadfiles/
- `/backup/log/`: alias /tmp/syslogbackup/
- `/download-userdisk/`: alias /userdisk/data/
- `/download-extdisks/`: alias /extdisks/
- `/download-pridisk/`: alias /userdisk/privacyData/

## FCGI backend

- spawn-fcgi runs fcgi-cgi on 127.0.0.1:8920, 2 worker processes
- 128MB RAM total — 100+ concurrent API calls OOM-kills the workers
- nginx master survives, returns 502 for all /api/ requests while static pages (200) still serve
- Recovery: procd respawn (minutes) or manual `/etc/init.d/sysapihttpd restartFcgi`
