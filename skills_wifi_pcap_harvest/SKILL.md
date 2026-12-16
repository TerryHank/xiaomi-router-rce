---
name: wifi-pcap-harvest
description: Harvest WPA/WPA2 4-way handshakes (EAPOL M1M2) from nearby WiFi with a monitor-mode NIC, then emit crackable per-SSID hash files. Use when capturing handshakes for offline cracking with hashcat/aircrack, or splitting a raw 802.11 capture into one file per BSSID/SSID.
---

# WiFi Pcap Harvest

Capture complete, crackable WPA handshakes from every reachable nearby AP, across 2.4G and 5G, and hand back per-SSID files that `hashcat -m 22000` can consume directly.

## When this applies

- You have a monitor-capable NIC (e.g. RT3572/rt2800usb, AR9271, RTL8812AU) on Kali/WSL.
- Goal is offline password cracking, so a "captured" file only counts if it yields real M1M2 hash pairs, not just beacons.

## Core workflow

1. **Enumerate the band.** Create a monitor interface, sweep channels, record `SSID -> BSSID -> channel`. Both bands are usually available on one dual-band card; check `iw phy <phy> info` frequency list before assuming a card is 2.4G-only.
2. **Force handshakes.** Beacons alone are useless. Deauth each BSS to force client re-association and capture the EAPOL exchange:
   - Broadcast deauth per BSS: `aireplay-ng --deauth 15 -a <BSSID> --ignore-negative-one <mon>`.
   - Gentle rate wins: ~15 deauth bursts every ~7s. Flooding (60+/burst, back-to-back) makes the AP reset its EAPOL timer and produces zero hash pairs.
   - `--ignore-negative-one` is required when the driver reports channel `-1`, or aireplay silently sends nothing.
3. **Capture with tcpdump, not airodump `-w`.** On rt2800usb, `airodump-ng -w` frequently writes an empty cap while still showing beacons live. Use `timeout N tcpdump -i <mon> -s 0 -w out.pcap`, pinned to one channel at a time via `iw dev <mon> set channel N`.
4. **Extract per-SSID.** Run `hcxpcapngtool --all -o out.hcx <cap>`; decode field `[5]` (hex SSID) to attribute hashes. `mergecap -F pcap -w merged.pcap r*.pcap` to combine rounds (plain `cat` corrupts pcap headers).
5. **Verify before delivering.** A file is deliverable only if it contains valid `WPA*02*...` M1M2 pairs that hashcat accepts. Beacon-only or M3-only files are not crackable; say so explicitly.

## Hard-won constraints

- Channel lock: on rt2800usb a freshly added monitor interface may report `set channel ... busy`. Re-add the interface, or unbind/bind the USB device (`echo <dev> > /sys/bus/usb/drivers/<drv>/unbind` then `bind`) to clear the pinned-channel state. `airodump-ng -c N` also pins the card.
- One interface per channel per pass. Hop channels between captures; a single tcpdump run stays on whatever channel the card is pinned to.
- Sleeping clients do not re-associate. If a BSS produces zero handshakes across several deauth rounds, its clients are asleep; note it as beacon-only rather than pretending it is crackable.
- `hcxpcapngtool` 7.x uses `-o` (not `-O`); `hcxdumptool` 7.x uses `-O` for output (not `-o`).

## Scripts

- `scripts/harvest.sh` — full per-channel deauth+capture+extract+per-SSID split. Set the vars at the top (interface, channel list, BSSID map) and run.
- `scripts/split_ssid.py` — merge rounds with mergecap and write one `.pcap` per SSID, plus per-SSID `.hcx` hash files.
