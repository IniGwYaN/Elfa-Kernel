#!/bin/bash
# variant profile gpu834: Chimera mapping, Elfa top 834000000MHz, idle 124MHz below 257, voltage follows corner table (no extra UV shift)
set -euo pipefail
cd "$GITHUB_WORKSPACE/device_kernel"
python3 - <<'PYEOF'
import re, sys
TOP = 834000000
DTSI_DESC = [834000000, 820000000, 787000000, 710000000, 596000000, 520000000, 414000000, 342000000, 257000000, 124000000]
BUS = {834000000: (12, 12, 12), 820000000: (12, 12, 12), 787000000: (12, 12, 12), 710000000: (11, 10, 12), 596000000: (8, 7, 9), 520000000: (7, 6, 9), 414000000: (6, 5, 8), 342000000: (6, 5, 7), 257000000: (4, 3, 5), 124000000: (2, 1, 3)}
CLK_ASC = [124000000, 257000000, 342000000, 414000000, 520000000, 596000000, 710000000, 787000000, 820000000, 834000000]
RM = {'MIN': 257000000, 'LOWER': 342000000, 'LOW': 414000000, 'LOW_L1': 520000000, 'NOMINAL': 596000000, 'NOMINAL_L1': 596000000, 'HIGH': 820000000, 'HIGH_L1': 834000000}
INIT_IDX = 8

def patch(path, fn):
    raw = open(path, 'rb').read()
    crlf = raw.count(b'\r\n') > 0
    t = raw.decode().replace('\r\n', '\n')
    t = fn(t)
    open(path, 'wb').write(t.replace('\n', '\r\n').encode() if crlf else t.encode())

def once(t, old, new, label):
    n = t.count(old)
    if n != 1:
        sys.exit(f'anchor {label}: count={n}')
    return t.replace(old, new)

def gpucc(t):
    lines = []
    for f in CLK_ASC:
        pd = 2 if f == 124000000 else 1
        lines.append(f'\tF({f}, P_CRC_DIV,  {pd}, 0, 0),')
    body = '\n' + '\n'.join(lines) + '\n\t{ }\n};'
    t2, n = re.subn(r'(ftbl_gpu_cc_gx_gfx3d_clk_src_sdm845_v2\[\] = \{).*?\n\t\{ \}\n\};', lambda m: m.group(1) + body, t, count=1, flags=re.S)
    assert n == 1, f'F block sub={n}'
    t = t2
    m = re.search(r'static void gpu_cc_gfx_sdm845_fixup_sdm845v2\(void\)\n\{.*?^\}', t, re.S | re.M)
    assert m, 'v2 fixup fn not found'
    blk = m.group(0)
    for lvl, nv in RM.items():
        pat = r'(rate_max\[VDD_GX_' + lvl + r'\]\s*=\s*)\d+'
        nb, n = re.subn(pat, r'\g<1>' + str(nv), blk)
        assert n == 1, f'rate_max {lvl} sub={n}'
        blk = nb
    return t[:m.start()] + blk + t[m.end():]

def spawn_block(src, freq, bus):
    b = src
    b = re.sub(r'reg = <\d+>', 'reg = <0>', b)
    b = re.sub(r'qcom,gpu-freq = <\d+>', f'qcom,gpu-freq = <{freq}>', b)
    b = re.sub(r'qcom,bus-freq = <\d+>', f'qcom,bus-freq = <{bus[0]}>', b)
    b = re.sub(r'qcom,bus-min = <\d+>', f'qcom,bus-min = <{bus[1]}>', b)
    b = re.sub(r'qcom,bus-max = <\d+>', f'qcom,bus-max = <{bus[2]}>', b)
    return b

def dtsi(t):
    m = re.search(r'^\tqcom,gpu-pwrlevels \{.*?^\t\};', t, re.S | re.M)
    assert m, 'gpu-pwrlevels block not found'
    blk = m.group(0)
    lvl = re.findall(r'\t\tqcom,gpu-pwrlevel@\d+ \{.*?\n\t\t\};', blk, re.S)
    assert len(lvl) == 8, f'pwrlevel count {len(lvl)}'
    def freq(b):
        mm = re.search(r'gpu-freq = <(\d+)>', b)
        assert mm, 'gpu-freq missing in block'
        return int(mm.group(1))
    byf = {freq(b): b for b in lvl}
    seq = []
    for f in DTSI_DESC:
        bus = BUS[f]
        if f in byf:
            seq.append(spawn_block(byf[f], f, bus))
        elif f == 124000000:
            seq.append(spawn_block(byf[257000000], f, bus))
        else:
            seq.append(spawn_block(byf[710000000], f, bus))
    seq.append(byf[0])
    out = []
    for i, b in enumerate(seq):
        b = re.sub(r'gpu-pwrlevel@\d+', f'gpu-pwrlevel@{i}', b)
        b = re.sub(r'reg = <\d+>', f'reg = <{i}>', b)
        out.append(b)
    head = blk[:blk.index('\t\tqcom,gpu-pwrlevel@0')]
    t = t[:m.start()] + head + '\n'.join(out) + '\n\t};' + t[m.end():]
    t = once(t, 'qcom,initial-pwrlevel = <6>;',
             f'qcom,initial-pwrlevel = <{INIT_IDX}>;', 'initial-pwrlevel')
    return t

patch('drivers/clk/qcom/gpucc-sdm845.c', gpucc)
patch('arch/arm64/boot/dts/qcom/sdm845-v2.dtsi', dtsi)
print('gpu variant tables patched')
PYEOF
echo "[+] GPU variant gpu834 applied"
