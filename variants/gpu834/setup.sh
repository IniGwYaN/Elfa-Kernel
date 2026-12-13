#!/bin/bash
# variant profile gpu834: GPU top 834MHz (+OC steps), idle 124MHz, UV 1 corner
set -euo pipefail
cd "$GITHUB_WORKSPACE/device_kernel"
python3 - <<'PYEOF'
import re, sys
TOP = 834 * 1000000
OC_DESC = [834,820,787]  # MHz, descending, first = TOP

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
    t = once(t, 'ftbl_gpu_cc_gx_gfx3d_clk_src_sdm845_v2[] = {\n\tF(180000000, P_CRC_DIV,  1, 0, 0),\n',
             'ftbl_gpu_cc_gx_gfx3d_clk_src_sdm845_v2[] = {\n\tF(124000000, P_CRC_DIV,  2, 0, 0),\n\tF(180000000, P_CRC_DIV,  1, 0, 0),\n', 'gpucc idle F')
    if OC_DESC:
        add = ''.join(f'\tF({s*1000000}, P_CRC_DIV,  1, 0, 0),\n' for s in sorted(OC_DESC))
        t = once(t, '\tF(710000000, P_CRC_DIV,  1, 0, 0),\n',
                 '\tF(710000000, P_CRC_DIV,  1, 0, 0),\n' + add, 'gpucc OC F')
    m = re.match(r'.*?(static void gpu_cc_gfx_sdm845_fixup_sdm845v2\(void\)\n\{.*?^\})', t, re.S | re.M)
    assert m, 'v2 fixup fn not found'
    blk = m.group(1)
    newv = {'MIN':'124000000','LOWER':'180000000','LOW':'257000000','LOW_L1':'342000000',
            'NOMINAL':'414000000','NOMINAL_L1':'520000000','HIGH':'596000000','HIGH_L1':str(TOP)}
    for lvl, nv in newv.items():
        pat = r'(rate_max\[VDD_GX_' + lvl + r'\]\s*=\s*)\d+'
        nb, n = re.subn(pat, r'\g<1>' + nv, blk)
        assert n == 1, f'rate_max {lvl} sub={n}'
        blk = nb
    return t[:m.start(1)] + blk + t[m.end(1):]

def dtsi(t):
    m = re.match(r'.*?(qcom,gpu-pwrlevels \{.*?qcom,gpu-pwrlevel@7 \{.*?\};)', t, re.S)
    assert m, 'gpu-pwrlevels block not found'
    blk = m.group(1)
    lvl = re.findall(r'\t\tqcom,gpu-pwrlevel@\d+ \{.*?\};', blk, re.S)
    assert len(lvl) == 8, f'pwrlevel count {len(lvl)}'
    def freq(b):
        mm = re.search(r'gpu-freq = <(\d+)>', b)
        return int(mm.group(1))
    byf = {freq(b): b for b in lvl}
    stock = [byf[f] for f in (710000000, 675000000, 596000000, 520000000, 414000000, 342000000, 257000000)]
    # OC levels: clone @0 block, swap freq only (bus 12/12/12)
    ocs = [re.sub(r'gpu-freq = <\d+>', f'gpu-freq = <{s*1000000}>', byf[710000000]) for s in OC_DESC]
    # idle 124: clone 257 block, freq 124, bus 2/1/3 (Chimera 180 style); 257 kept above it
    idle = re.sub(r'gpu-freq = <\d+>', 'gpu-freq = <124000000>', byf[257000000])
    idle = re.sub(r'bus-freq = <\d+>', 'bus-freq = <2>', idle)
    idle = re.sub(r'bus-min = <\d+>', 'bus-min = <1>', idle)
    idle = re.sub(r'bus-max = <\d+>', 'bus-max = <3>', idle)
    seq = ocs + stock + [idle, byf[0]]
    out = []
    for i, b in enumerate(seq):
        b = re.sub(r'gpu-pwrlevel@\d+', f'gpu-pwrlevel@{i}', b)
        b = re.sub(r'reg = <\d+>', f'reg = <{i}>', b)
        out.append(b)
    head = blk[:blk.index('\t\tqcom,gpu-pwrlevel@0')]
    t = t[:m.start(1)] + head + '\n'.join(out) + t[m.end(1):]
    t = once(t, 'qcom,initial-pwrlevel = <6>;',
             f'qcom,initial-pwrlevel = <{len(ocs)+6}>;', 'initial-pwrlevel')
    return t

patch('drivers/clk/qcom/gpucc-sdm845.c', gpucc)
patch('arch/arm64/boot/dts/qcom/sdm845-v2.dtsi', dtsi)
print('gpu variant tables patched')
PYEOF
echo "[+] GPU variant gpu834 applied"
