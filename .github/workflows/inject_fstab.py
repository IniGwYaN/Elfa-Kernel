#!/usr/bin/env python3
# Inject firmware/android/fstab node into every FDT appended to Image.gz-dtb.
# Usage: inject_fstab.py <input Image.gz-dtb> <output> <path-to-dtc>
import sys, struct, subprocess, tempfile, os

src, dst, dtc = sys.argv[1], sys.argv[2], sys.argv[3]
data = open(src, 'rb').read()
magic = struct.pack('>I', 0xd00dfeed)

offs = []
s = 0
while True:
    i = data.find(magic, s)
    if i < 0:
        break
    offs.append(i)
    s = i + 1
if not offs:
    print('no FDT found; nothing to inject')
    sys.exit(0)

kernel = data[:offs[0]]
blob = data[offs[0]:]

chunks = []
p = 0
while p < len(blob):
    ts = struct.unpack_from('>I', blob, p + 4)[0]
    chunks.append(blob[p:p + ts])
    p += ts

fstab = '''
            firmware {
                android {
                    fstab {
                        compatible = "android,fstab";
                        vendor {
                            compatible = "android,vendor";
                            dev = "/dev/block/platform/soc/1d84000.ufshc/by-name/vendor";
                            type = "ext4";
                            mnt_flags = "ro,barrier=1,discard";
                            fsmgr_flags = "wait";
                            status = "ok";
                        };
                        system {
                            compatible = "android,system";
                            dev = "/dev/block/platform/soc/1d84000.ufshc/by-name/system";
                            type = "ext4";
                            mnt_flags = "ro,barrier=1,discard";
                            fsmgr_flags = "wait";
                            status = "ok";
                        };
                        system_ext {
                            compatible = "android,system_ext";
                            dev = "/dev/block/platform/soc/1d84000.ufshc/by-name/cust";
                            type = "ext4";
                            mnt_flags = "ro,barrier=1,discard";
                            fsmgr_flags = "wait";
                            status = "ok";
                        };
                    };
                };
            };
'''

new_chunks = []
for c in chunks:
    f1 = tempfile.mktemp(suffix='.dtb')
    open(f1, 'wb').write(c)
    dtsf = tempfile.mktemp(suffix='.dts')
    subprocess.run([dtc, '-I', 'dtb', '-O', 'dts', '-o', dtsf, f1], check=True)
    dts = open(dtsf).read()
    idx = dts.rstrip().rfind('}')
    dts2 = dts[:idx] + fstab + dts[idx:]
    dts2f = tempfile.mktemp(suffix='.dts2')
    open(dts2f, 'w').write(dts2)
    out = tempfile.mktemp(suffix='.dtb.new')
    subprocess.run([dtc, '-I', 'dts', '-O', 'dtb', '-o', out, dts2f], check=True)
    new_chunks.append(open(out, 'rb').read())
    for f in (f1, dtsf, dts2f, out):
        try:
            os.unlink(f)
        except OSError:
            pass

open(dst, 'wb').write(kernel + b''.join(new_chunks))
print('injected fstab into %d FDTs -> %s' % (len(new_chunks), dst))
