import sys,collections

path=sys.argv[1]
by_ssid=collections.OrderedDict()
for line in open(path):
    line=line.strip()
    if not line.startswith("WPA*"): continue
    parts=line.split("*")
    # WPA*02*<ap_nonce>*<bssid>*<client_mac>*<essid_hex>*<supp_nonce>*<eapol>*<mic>
    if len(parts)<8: continue
    essid_hex=parts[5]
    try: ssid=bytes.fromhex(essid_hex).decode("utf-8","replace")
    except Exception: ssid=essid_hex
    bssid=parts[3]
    key=(ssid,bssid)
    if key not in by_ssid:
        by_ssid[key]={"count":0,"client_macs":set()}
    by_ssid[key]["count"]+=1
    by_ssid[key]["client_macs"].add(parts[4])

print("%-24s %-18s %6s  %s"%("SSID","BSSID","hashes","client MACs"))
print("-"*90)
for (ssid,bssid),info in sorted(by_ssid.items(),key=lambda x:-x[1]["count"]):
    clients=",".join(sorted(info["client_macs"]))
    print("%-24s %-18s %6d  %s"%(ssid,bssid,info["count"],clients))
