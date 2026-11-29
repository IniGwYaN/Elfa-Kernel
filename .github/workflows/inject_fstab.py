#!/usr/bin/env python3
# Inject firmware/android/fstab into every FDT appended to Image.gz-dtb.
# Merges into existing firmware/android node (no duplicate nodes).
# Usage: inject_fstab.py <input Image.gz-dtb> <output> <path-to-dtc>
import sys, struct, subprocess, tempfile, os, re

FTAB = '''
            fstab {
                compatible = "android,fstab";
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
                vendor {
                    fsmgr_flags = "wait";
                };
            };

'''


def find_close(s, i):
    depth = 0
    in_str = False
    j = i
    while j < len(s):
        ch = s[j]
        if in_str:
            if ch == '"':
                if j > 0 and s[j - 1] == '\\':
                    j += 1
                    continue
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == '{':
                depth += 1
            elif ch == '}':
                depth -= 1
                if depth == 0:
                    return j
        j += 1
    return -1


def remove_node(s, name):
    # brace-aware remove of a whole child node (incl. trailing ';')
    pat = re.compile(r'\n(?P<ws>\s*)' + re.escape(name) + r'\s*\{')
    m = pat.search(s)
    if not m:
        return s
    op = s.index('{', m.start())
    cl = find_close(s, op)
    end = cl + 1
    while end < len(s) and s[end] in ' \t':
        end += 1
    if end < len(s) and s[end] == ';':
        end += 1
    return s[:m.start()] + s[end:]


def merge_fstab(dts):
    m = re.search(r'(?m)^(\s*)firmware\s*\{', dts)
    if not m:
        idx = dts.rstrip().rfind('}')
        return dts[:idx] + '''
            firmware {
                android {
''' + FTAB + '''
                };
            };
''' + dts[idx:]
    fw_open = dts.index('{', m.end() - 1)
    fw_close = find_close(dts, fw_open)
    body = dts[m.end():fw_close]
    if 'fstab {' in body:
        return dts  # already present
    am = re.search(r'(?m)^(\s*)android\s*\{', body)
    if am:
        a_abs = m.end() + am.start()
        a_open = dts.index('{', a_abs)
        a_close = find_close(dts, a_open)
        body = dts[a_open:a_close]
        # mirror Chimera's /delete-node/ vbmeta; (remove vbmeta subnode from android)
        body = remove_node(body, 'vbmeta')
        return dts[:a_open] + body + FTAB + dts[a_close:]
    return dts[:fw_close] + '''
            android {
''' + FTAB + '''
            };
''' + dts[fw_close:]


def main():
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
    new_chunks = []
    for c in chunks:
        f1 = tempfile.mktemp(suffix='.dtb')
        open(f1, 'wb').write(c)
        dtsf = tempfile.mktemp(suffix='.dts')
        subprocess.run([dtc, '-I', 'dtb', '-O', 'dts', '-o', dtsf, f1], check=True)
        dts = open(dtsf).read()
        dts2 = merge_fstab(dts)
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


if __name__ == '__main__':
    main()
