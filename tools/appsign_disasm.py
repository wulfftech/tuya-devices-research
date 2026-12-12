"""Targeted arm64 disassembly of one registered native from the loaded .so.

Scope: offline RE of a registered native (for example decryptResponseData) --
resolves the JNI export through the harness's ELF loader and prints a
bounded capstone listing with string literals for arg-role analysis.
"""
import sys
import appsign_emu as emu

APK = emu.APK_DEFAULT
CERT = emu.CERT_DEFAULT
SEC = emu.SEC_DEFAULT
ALG = emu.ALG_DEFAULT


def main():
    want = sys.argv[1] if len(sys.argv) > 1 else 'decryptResponseData'
    assets = emu.load_assets(APK, ['t_s.bmp', 't_s_daily.bmp', 'fixed_key.bmp',
                                   'tecrkcehc_ext'])
    cert = open(CERT, 'rb').read()
    h = emu.Harness(SEC, ALG, assets, cert_der=cert)

    if want.lower().startswith('0x'):
        va = int(want, 16)
        print('raw VA %#x (caller-supplied; JNI natives live outside .dynsym)' % va)
        hits = {want: va}
    else:
        hits = {n: va for n, va in h.sec.defined.items() if want.lower() in n.lower()}
        if not hits:
            print('no symbol matching %r; nearby candidates:' % want)
            for n in sorted(h.sec.defined):
                if any(k in n.lower() for k in ('response', 'decrypt', 'crypto', 'aes')):
                    print('  %s = %#x' % (n, h.sec.defined[n]))
            return 1
        for name, va in sorted(hits.items()):
            print('symbol %s = %#x' % (name, va))
        va = sorted(hits.values())[0]
    if va < emu.LIB_SEC_BASE:          # ELF VA -> emulator mapping
        va += emu.LIB_SEC_BASE
        print('mapped at %#x (LIB_SEC_BASE applied)' % va)

    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    # read code straight from the file image if the ELF loader exposes bytes,
    # else from the mapped emulator memory (Harness maps into uc)
    n = 0
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 220
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = False
    end = va + 0x1000
    while va < end and n < limit:
        chunk = bytes(h.uc.mem_read(va, min(64, end - va)))
        advanced = False
        for insn in md.disasm(chunk, va):
            print('  %#x  %-8s %s' % (insn.address, insn.mnemonic, insn.op_str))
            va = insn.address + insn.size
            n += 1
            advanced = True
            if n >= limit:
                break
        if not advanced:
            print('  %#x  <undecodable>' % va)
            va += 4
    return 0


if __name__ == '__main__':
    sys.exit(main())
