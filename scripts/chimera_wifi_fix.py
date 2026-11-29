#!/usr/bin/env python3
# Chimera V4 WiFi fix: align net/TCP/regulatory config to Miru (known-good).
# Usage: python3 chimera_wifi_fix.py <defconfig>
import sys, re
p = sys.argv[1] if len(sys.argv)>1 else "arch/arm64/configs/chimera_defconfig"
s = open(p).read()

wanted = {
  "DEFAULT_TCP_CONG": '"bbr"',
  "TCP_CONG_BBR": "y",
  "CFG80211_CRDA_SUPPORT": "y",
  "CFG80211_CERTIFICATION_ONUS": "y",
  "DNS_RESOLVER": "y",
  "NETFILTER_XT_TARGET_HMARK": "y",
  "NET_SCH_FQ": "y",
  "XFRM_INTERFACE": "y",
  "SOCK_DIAG": "y",
}
lines = s.splitlines()
out=[]
for l in lines:
    ll=l.strip(); new=None; key=None
    if ll.startswith("# CONFIG_") and ll.endswith("is not set"):
        key = ll.replace("# CONFIG_","").replace(" is not set","").strip()
        if key in wanted: new = f"CONFIG_{key}={wanted[key]}"
    elif ll.startswith("CONFIG_"):
        body=ll[len("CONFIG_"):]
        key = body.split("=",1)[0] if "=" in body else body
        if key in wanted: new = f"CONFIG_{key}={wanted[key]}"
    out.append(new if new is not None else l)

present={x.strip().replace("CONFIG_","").split("=")[0] for x in out if x.strip().startswith("CONFIG_")}
for k,v in wanted.items():
    if k not in present:
        out.append(f"CONFIG_{k}={v}")
open(p,"w").write("\n".join(out)+"\n")
print("chimera wifi fix applied:", len(wanted), "keys")
