#!/bin/bash
# variant profile gpu844: NGK-style tables (drop 520/675), top 844MHz, idle 124MHz, UV rate_max up 1 step
set -euo pipefail
cd "$GITHUB_WORKSPACE/device_kernel"
python3 - <<'PYEOF'
import re, sys
TOP = 844000000
DTSI_DESC = [844000000, 820000000, 787000000, 710000000, 596000000, 414000000, 342000000, 257000000, 124000000]
CLK_ASC = [124000000, 257000000, 342000000, 414000000, 596000000, 710000000, 787000000, 820000000, 844000000]
RM = {'MIN':124000000, 'LOWER':257000000, 'LOW':342000000, 'LOW_L1':414000000, 'NOMINAL':596000000, 'NOMINAL_L1':710000000, 'HIGH':820000000, 'HIGH_L1':844000000}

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
    m = re.match(r'.*?(static void gpu_cc_gfx_sdm845_fixup_sdm845v2\(void\)\n\{.*?^\})', t, re.S | re.M)
    assert m, 'v2 fixup fn not found'
    blk = m.group(1)
    for lvl, nv in RM.items():
        pat = r'(rate_max\[VDD_GX_' + lvl + r'\]\s*=\s*)\d+'
        nb, n = re.subn(pat, r'\g<1>' + str(nv), blk)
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
    seq = []
    for f in DTSI_DESC:
        if f == 124000000:
            b = re.sub(r'gpu-freq = <\d+>', 'gpu-freq = <124000000>', byf[257000000])
            b = re.sub(r'bus-freq = <\d+>', 'bus-freq = <2>', b)
            b = re.sub(r'bus-min = <\d+>', 'bus-min = <1>', b)
            b = re.sub(r'bus-max = <\d+>', 'bus-max = <3>', b)
            seq.append(b)
        elif f in byf:
            seq.append(byf[f])
        else:
            seq.append(re.sub(r'gpu-freq = <\d+>', f'gpu-freq = <{f}>', byf[710000000]))
    seq.append(byf[0])
    out = []
    for i, b in enumerate(seq):
        b = re.sub(r'gpu-pwrlevel@\d+', f'gpu-pwrlevel@{i}', b)
        b = re.sub(r'reg = <\d+>', f'reg = <{i}>', b)
        out.append(b)
    head = blk[:blk.index('\t\tqcom,gpu-pwrlevel@0')]
    t = t[:m.start(1)] + head + '\n'.join(out) + t[m.end(1):]
    t = once(t, 'qcom,initial-pwrlevel = <6>;',
             f'qcom,initial-pwrlevel = <{len(DTSI_DESC)-1}>;', 'initial-pwrlevel')
    return t

patch('drivers/clk/qcom/gpucc-sdm845.c', gpucc)
patch('arch/arm64/boot/dts/qcom/sdm845-v2.dtsi', dtsi)
print('gpu variant tables patched')
PYEOF
echo "[+] GPU variant gpu844 applied"
