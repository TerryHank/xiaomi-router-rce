#!/usr/bin/env python3
"""Merge harvest rounds with mergecap, split into one pcap per BSSID, and write
per-SSID crackable .hcx files. Usage: split_ssid.py <harvest_dir>
"""
import glob, os, subprocess, sys
from collections import Counter, defaultdict

def run(cmd):
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def main(d):
    caps = sorted(glob.glob(os.path.join(d, "*.pcap")))
    merged = os.path.join(d, "merged.pcap")
    if caps:
        run(["mergecap", "-F", "pcap", "-w", merged] + caps)
    else:
        merged = None

    os.makedirs(os.path.join(d, "perssid"), exist_ok=True)
    os.makedirs(os.path.join(d, "crackable"), exist_ok=True)

    # per-SSID hashes from every .hcx produced by harvest
    by = defaultdict(list)
    counts = Counter()
    for hcx in glob.glob(os.path.join(d, "*.hcx")):
        for line in open(hcx):
            p = line.strip().split("*")
            if len(p) < 6:
                continue
            try:
                ssid = bytes.fromhex(p[5]).decode("utf-8", "replace")
            except ValueError:
                ssid = p[5]
            by[ssid].append(line.strip())
            counts[ssid] += 1
    for ssid, lines in by.items():
        safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in ssid) or "hidden"
        with open(os.path.join(d, "crackable", safe + ".hcx"), "w") as fh:
            fh.write("\n".join(lines) + "\n")

    # split merged capture per BSSID (beacon src = AP)
    if merged and os.path.getsize(merged) > 0:
        out = subprocess.run(
            ["tshark", "-r", merged, "-Y", "wlan.fc.type_subtype==8",
             "-Tfields", "-e", "wlan.bssid", "-e", "wlan.ssid"],
            capture_output=True, text=True).stdout
        seen = set()
        for row in out.strip().splitlines():
            parts = row.split("\t")
            if len(parts) < 2:
                continue
            bssid, hexs = parts[0], parts[1]
            if hexs == "<MISSING>":
                name = "hidden_" + bssid.replace(":", "")
            else:
                try:
                    name = bytes.fromhex(hexs).decode("utf-8", "replace").strip() \
                        or ("hidden_" + bssid.replace(":", ""))
                except ValueError:
                    name = "hidden_" + bssid.replace(":", "")
            if name in seen:
                continue
            seen.add(name)
            safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in name)
            run(["tshark", "-r", merged, "-Y", f"wlan.bssid=={bssid}",
                 "-F", "pcap", "-w", os.path.join(d, "perssid", safe + ".pcap")])

    print("per-SSID crackable hashes:")
    for ssid, n in counts.most_common():
        print(f"  {ssid!r:<22} {n}")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
