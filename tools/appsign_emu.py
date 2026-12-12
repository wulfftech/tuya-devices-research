"""Off-device aarch64 harness for libthing_security.so.

Loads libthing_security.so + libthing_security_algorithm.so into Unicorn, resolves
their relocations, stubs the bionic/libc++/JNI/AAsset surface they import, then
executes the registered JNI natives.

Milestone 1: JNI_OnLoad -> RegisterNatives table.
Milestone 2: doCommandNative(cmd=1, bytes, mD) -> sign string.

Usage:
    python appsign_emu.py --self-test
    python appsign_emu.py --sign "a=1||b=2||"
"""

import argparse
import collections
import hashlib
import io
import math
import os
import struct
import sys
import zipfile

from unicorn import (Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE,
                     UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE)
import unicorn.arm64_const as A64
from unicorn.arm64_const import (
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7,
    UC_ARM64_REG_X8, UC_ARM64_REG_LR, UC_ARM64_REG_SP, UC_ARM64_REG_PC,
    UC_ARM64_REG_TPIDR_EL0, UC_ARM64_REG_D0, UC_ARM64_REG_D1,
)

PAGE = 0x1000
RET = 0xD65F03C0

LIB_SEC_BASE = 0x70000000
LIB_ALG_BASE = 0x71000000

# Durable runtime inputs (see vendor/smartlife/README.md). Repo-relative so the
# oracle no longer depends on tmp/ or %TEMP%.
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VENDOR = os.path.join(ROOT, 'vendor', 'smartlife')
APK_DEFAULT = os.path.join(VENDOR, 'com.tuya.smartlife.sign-assets.zip')
CERT_DEFAULT = os.path.join(VENDOR, 'apksig_cert.der')
SEC_DEFAULT = os.path.join(VENDOR, 'libthing_security.so')
ALG_DEFAULT = os.path.join(VENDOR, 'libthing_security_algorithm.so')
STUB_BASE = 0x50000000
STUB_SIZE = 0x4000
HEAP_BASE = 0x60000000
HEAP_SIZE = 0x04000000
STACK_BASE = 0x7F000000
STACK_SIZE = 0x00800000
TLS_BASE = 0x7E000000
DATA_BASE = 0x5A000000
DATA_SIZE = 0x00100000


def align_up(v, a):
    return (v + a - 1) & ~(a - 1)


class Elf(object):
    def __init__(self, path, base):
        self.path = path
        self.base = base
        self.data = open(path, 'rb').read()
        self.loads = []
        self.relocs = []
        self.symtab = []       # (name, value, shndx, info)
        self.dynsym = []
        self.defined = {}
        self.undef = set()
        self._parse()

    def _parse(self):
        d = self.data
        e_phoff = struct.unpack_from('<Q', d, 0x20)[0]
        e_shoff = struct.unpack_from('<Q', d, 0x28)[0]
        e_phentsize, e_phnum = struct.unpack_from('<HH', d, 0x36)
        e_shentsize, e_shnum, _ = struct.unpack_from('<HHH', d, 0x3a)
        for i in range(e_phnum):
            o = e_phoff + i * e_phentsize
            t, fl, off, va, pa, fs, ms, al = struct.unpack_from('<IIQQQQQQ', d, o)
            if t == 1:
                self.loads.append((off, va, fs, ms, fl))
        self.sh = []
        for i in range(e_shnum):
            o = e_shoff + i * e_shentsize
            name, typ = struct.unpack_from('<II', d, o)
            flags, addr, off, size, link, info, al, entsize = struct.unpack_from(
                '<QQQQIIQQ', d, o + 8)
            self.sh.append({'type': typ, 'addr': addr, 'off': off, 'size': size,
                            'link': link, 'entsize': entsize})
        dynsym = [s for s in self.sh if s['type'] == 11]
        if not dynsym:
            return
        dynsym = dynsym[0]
        strtab = self.sh[dynsym['link']]
        st = d[strtab['off']:strtab['off'] + strtab['size']]
        n = dynsym['size'] // 24
        for i in range(n):
            o = dynsym['off'] + i * 24
            nm, info, other, shndx, val, size = struct.unpack_from('<IBBHQQ', d, o)
            e = st.find(b'\x00', nm)
            name = st[nm:e].decode('latin1')
            self.dynsym.append((name, val, shndx, info))
            if not name:
                continue
            if shndx == 0:
                self.undef.add(name)
            else:
                self.defined[name] = val
        for s in self.sh:
            if s['type'] != 4:
                continue
            n = s['size'] // 24
            for j in range(n):
                o = s['off'] + j * 24
                r_off, r_info, r_add = struct.unpack_from('<QQq', d, o)
                typ = r_info & 0xffffffff
                si = r_info >> 32
                sym = self.dynsym[si][0] if si and si < len(self.dynsym) else None
                self.relocs.append((r_off, typ, sym, r_add))

    def map_into(self, uc):
        for off, va, fs, ms, fl in self.loads:
            start = self.base + (va & ~(PAGE - 1))
            delta = va & (PAGE - 1)
            size = align_up(delta + ms, PAGE)
            uc.mem_map(start, size)
            if fs:
                uc.mem_write(self.base + va, self.data[off:off + fs])


class Allocator(object):
    def __init__(self, uc, base, size):
        self.uc = uc
        self.base = base
        self.size = size
        self.cur = base
        self.blocks = {}

    def malloc(self, n):
        n = int(n) & 0xffffffff
        if n == 0:
            n = 1
        if n > self.size:
            raise RuntimeError('malloc(%d) exceeds heap' % n)
        total = align_up(n, 16)
        if self.cur + total > self.base + self.size:
            raise RuntimeError('out of heap')
        p = self.cur
        self.cur += total
        self.blocks[p] = total
        self.uc.mem_write(p, b'\x00' * total)
        return p

    def calloc(self, count, size):
        return self.malloc(int(count) * int(size))

    def realloc(self, p, n):
        n = int(n) & 0xffffffff
        if not p or p not in self.blocks:
            return self.malloc(n)
        old = self.blocks.get(p, 0)
        np = self.malloc(n)
        keep = min(old, int(n))
        if keep:
            try:
                data = self.uc.mem_read(p, keep)
            except Exception as exc:
                raise RuntimeError('realloc read %#x/%d failed: %r' % (p, keep, exc))
            try:
                self.uc.mem_write(np, bytes(data))
            except Exception as exc:
                raise RuntimeError('realloc write %#x failed: %r (data=%r)'
                                   % (np, exc, type(data)))
        return np

    def free(self, p):
        pass


class StdString(object):
    """libc++ std::string layout as observed in this .so.

    byte 0 bit 0 = long flag.
    short: size = byte0 >> 1, data at obj+1, capacity 22.
    long : size = u64[8], data = u64[16], cap marker in u64[0] (odd).
    """

    SHORT_MAX = 22

    def __init__(self, uc, alloc):
        self.uc = uc
        self.alloc = alloc

    def read(self, obj):
        b0 = self.uc.mem_read(obj, 1)[0]
        if b0 & 1:
            size = struct.unpack('<Q', self.uc.mem_read(obj + 8, 8))[0]
            ptr = struct.unpack('<Q', self.uc.mem_read(obj + 16, 8))[0]
            if size > 0x100000 or ptr == 0:
                raise RuntimeError('bad long string obj=%#x size=%d ptr=%#x' % (obj, size, ptr))
            return bytes(self.uc.mem_read(ptr, size))
        size = b0 >> 1
        return bytes(self.uc.mem_read(obj + 1, size))

    def write(self, obj, data):
        if isinstance(data, str):
            data = data.encode('latin1')
        n = len(data)
        if n <= self.SHORT_MAX:
            buf = bytes([n << 1]) + data + b'\x00' * (23 - n)
            self.uc.mem_write(obj, buf + b'\x00')
            return obj
        ptr = self.alloc.malloc(n + 1)
        self.uc.mem_write(ptr, data + b'\x00')
        cap = align_up(n + 1, 16)
        self.uc.mem_write(obj, struct.pack('<QQQ', cap | 1, n, ptr))
        return obj

    def create(self, data):
        obj = self.alloc.malloc(24)
        return self.write(obj, data)


class StubSpace(object):
    def __init__(self, uc, base, size):
        self.uc = uc
        self.base = base
        self.size = size
        self.next = 0
        self.slots = {}
        self.byname = {}
        self.handlers = {}
        uc.mem_map(base, size)

    def addr(self, name):
        if name in self.byname:
            return self.byname[name]
        if self.next * 16 >= self.size:
            raise RuntimeError('stub space exhausted')
        a = self.base + self.next * 16
        self.next += 1
        self.uc.mem_write(a, struct.pack('<IIII', RET, RET, RET, RET))
        self.slots[a] = name
        self.byname[name] = a
        return a

    def bind(self, name, fn):
        a = self.addr(name)
        self.handlers[name] = (a, fn)
        return a


class Jni(object):
    """Fake JNIEnv / JavaVM with a handle table."""

    ENV_SLOTS = 240

    NAMES = {
        4: 'GetVersion', 6: 'FindClass', 15: 'ExceptionOccurred',
        16: 'ExceptionDescribe', 17: 'ExceptionClear',
        21: 'NewGlobalRef', 22: 'DeleteGlobalRef', 23: 'DeleteLocalRef',
        31: 'GetObjectClass', 32: 'IsInstanceOf', 33: 'GetMethodID',
        34: 'CallObjectMethod', 35: 'CallObjectMethodV', 36: 'CallObjectMethodA',
        113: 'GetStaticMethodID', 114: 'CallStaticObjectMethod',
        115: 'CallStaticObjectMethodV', 116: 'CallStaticObjectMethodA',
        141: 'CallStaticVoidMethod', 142: 'CallStaticVoidMethodV',
        143: 'CallStaticVoidMethodA',
        163: 'NewString', 167: 'NewStringUTF', 168: 'GetStringUTFLength',
        169: 'GetStringUTFChars', 170: 'ReleaseStringUTFChars',
        28: 'NewObject', 29: 'NewObjectV', 30: 'NewObjectA',
        94: 'GetFieldID', 95: 'GetObjectField',
        117: 'CallStaticBooleanMethod', 118: 'CallStaticBooleanMethodV',
        173: 'GetObjectArrayElement',
        171: 'GetArrayLength', 176: 'NewByteArray',
        184: 'GetByteArrayElements', 192: 'ReleaseByteArrayElements',
        200: 'GetByteArrayRegion',
        208: 'SetByteArrayRegion',
        215: 'RegisterNatives', 216: 'UnregisterNatives',
        219: 'GetJavaVM',
    }

    def __init__(self, h, alloc):
        self.h = h
        self.uc = h.uc
        self.alloc = alloc
        self.handles = {}
        self.next_handle = 0x1000
        self.natives = {}
        self.trace = []
        self.env_table = alloc.malloc(self.ENV_SLOTS * 8)
        for i in range(self.ENV_SLOTS):
            name = 'jni_%d' % i
            a = h.stubs.addr(name)
            self.uc.mem_write(self.env_table + i * 8, struct.pack('<Q', a))
            h.stubs.bind(name, self._env_handler(i))
        self.env = alloc.malloc(16)
        self.uc.mem_write(self.env, struct.pack('<Q', self.env_table))
        self.vm_table = alloc.malloc(64)
        for i, name in enumerate(['res0', 'res1', 'res2', 'DestroyJavaVM',
                                  'AttachCurrentThread', 'DetachCurrentThread', 'GetEnv',
                                  'AttachCurrentThreadAsDaemon']):
            a = h.stubs.addr('vm_' + name)
            self.uc.mem_write(self.vm_table + i * 8, struct.pack('<Q', a))
            h.stubs.bind('vm_' + name, self._vm_handler(i))
        self.vm = alloc.malloc(16)
        self.uc.mem_write(self.vm, struct.pack('<Q', self.vm_table))

    def new_handle(self, obj):
        hnd = self.next_handle
        self.next_handle += 1
        self.handles[hnd] = obj
        return hnd

    def obj(self, hnd):
        return self.handles.get(hnd)

    def name_of(self, hnd):
        o = self.handles.get(hnd)
        if isinstance(o, dict):
            return o.get('name')
        return None

    def _env_handler(self, idx):
        name = self.NAMES.get(idx, 'jnienv_%d' % idx)
        h = self.h
        uc = h.uc

        def arg(i):
            return uc.reg_read(h.REGS[i])

        def handler():
            if name == 'GetVersion':
                return 0x00010006
            if name == 'FindClass':
                cn = h.cstr(arg(1))
                self.trace.append('FindClass(%s)' % cn)
                return self.new_handle({'kind': 'class', 'name': cn})
            if name == 'GetObjectClass':
                ob = self.handles.get(arg(1))
                cn = ((ob.get('name') or ob.get('cls'))
                      if isinstance(ob, dict) else 'java/lang/Object')
                self.trace.append('GetObjectClass(%r) -> %s' % (ob, cn))
                return self.new_handle({'kind': 'class', 'name': cn})
            if name in ('GetMethodID', 'GetStaticMethodID'):
                cn = self.name_of(arg(1))
                mn = h.cstr(arg(2))
                sg = h.cstr(arg(3))
                self.trace.append('%s(%s.%s%s)' % (name, cn, mn, sg))
                return self.new_handle({'kind': 'method', 'class': cn,
                                        'name': mn, 'sig': sg,
                                        'static': name == 'GetStaticMethodID'})
            if name in ('CallObjectMethod', 'CallObjectMethodV', 'CallObjectMethodA'):
                ob = self.handles.get(arg(1))
                md = self.handles.get(arg(2)) or {}
                mn = md.get('name')
                self.trace.append('Call%s(%r, %s)' % (name, ob, mn))
                va = arg(3) if name == 'CallObjectMethodV' else 0
                return self.call_method(ob, md, va)
            if name in ('CallStaticObjectMethod', 'CallStaticObjectMethodV',
                        'CallStaticObjectMethodA'):
                md = self.handles.get(arg(2)) or {}
                self.trace.append('%s(%s.%s)' % (name, md.get('class'), md.get('name')))
                va = arg(3) if name == 'CallStaticObjectMethodV' else 0
                return self.call_method(None, md, va)
            if name in ('CallStaticBooleanMethod', 'CallStaticBooleanMethodV'):
                md = self.handles.get(arg(2)) or {}
                self.trace.append('%s(%s.%s)' % (name, md.get('class'), md.get('name')))
                return 0
            if name in ('NewObject', 'NewObjectV', 'NewObjectA'):
                md = self.handles.get(arg(2)) or {}
                cls = self.name_of(arg(1))
                self.trace.append('%s(%s, %s)' % (name, cls, md.get('name')))
                return self.new_handle({'kind': 'object', 'cls': cls,
                                        'fields': {}})
            if name == 'GetFieldID':
                cls = self.name_of(arg(1))
                fn = h.cstr(arg(2))
                fs = h.cstr(arg(3))
                self.trace.append('GetFieldID(%s.%s %s)' % (cls, fn, fs))
                return self.new_handle({'kind': 'field', 'class': cls,
                                        'name': fn, 'sig': fs})
            if name == 'GetObjectField':
                ob = self.handles.get(arg(1)) or {}
                fd = self.handles.get(arg(2)) or {}
                return (ob.get('fields') or {}).get(fd.get('name'), 0)
            if name == 'GetObjectArrayElement':
                ob = self.handles.get(arg(1)) or {}
                items = ob.get('items') or []
                i = int(arg(2))
                return items[i] if 0 <= i < len(items) else 0
            if name == 'CallStaticObjectMethodV':
                md = self.handles.get(arg(2)) or {}
                mn = md.get('name')
                self.trace.append('CallStaticObjectMethodV(%s)' % mn)
                return 0
            if name in ('CallStaticVoidMethod', 'CallStaticVoidMethodV',
                        'CallStaticVoidMethodA'):
                md = self.handles.get(arg(2)) or {}
                mn = md.get('name')
                extra = ''
                if name == 'CallStaticVoidMethodV' and arg(3):
                    try:
                        val, _ = h._read_va(arg(3))
                        extra = ' arg0=%#x' % val
                    except Exception:
                        extra = ' (va unreadable)'
                self.trace.append('%s(%s%s)' % (name, mn, extra))
                return 0
            if name == 'RegisterNatives':
                clazz = self.name_of(arg(1))
                methods = arg(2)
                n = int(arg(3))
                for i in range(n):
                    base = methods + i * 24
                    namep, sigp, fnp = struct.unpack('<QQQ', uc.mem_read(base, 24))
                    nm = h.cstr(namep)
                    sg = h.cstr(sigp)
                    self.natives[nm] = (sg, fnp)
                    self.trace.append('RegisterNatives(%s, %s, %s, %#x)'
                                      % (clazz, nm, sg, fnp))
                return 0
            if name == 'GetArrayLength':
                ob = self.handles.get(arg(1)) or {}
                if ob.get('kind') == 'array':
                    return len(ob.get('items') or [])
                return len(ob.get('bytes', b''))
            if name == 'GetByteArrayElements':
                ob = self.handles.get(arg(1)) or {}
                data = ob.get('bytes', b'')
                ptr = h.heap.malloc(len(data) + 8)
                uc.mem_write(ptr, data)
                ob['elems'] = ptr
                return ptr
            if name == 'ReleaseByteArrayElements':
                return 0
            if name == 'NewByteArray':
                n = int(arg(1))
                return self.new_handle({'kind': 'bytearray', 'bytes': b'\x00' * n})
            if name == 'SetByteArrayRegion':
                ob = self.handles.get(arg(1)) or {}
                start = int(arg(2))
                n = int(arg(3))
                data = bytes(h.uc.mem_read(int(arg(4)), n))
                if ob.get('kind') == 'bytearray':
                    b = ob['bytes']
                    if start + n > len(b):
                        b = b + b'\x00' * (start + n - len(b))
                    ob['bytes'] = b[:start] + data + b[start + n:]
                    self.trace.append('SetByteArrayRegion(len=%d)' % n)
                return 0
            if name == 'GetByteArrayRegion':
                ob = self.handles.get(arg(1)) or {}
                start = int(arg(2))
                n = int(arg(3))
                data = ob.get('bytes', b'')[start:start + n]
                if data:
                    h.uc.mem_write(int(arg(4)), data)
                return 0
            if name == 'NewStringUTF':
                s = h.cstr(arg(1))
                return self.new_handle({'kind': 'string', 'value': s})
            if name == 'GetStringUTFChars':
                ob = self.handles.get(arg(1)) or {}
                ptr = h.heap.malloc(len(ob.get('value', '').encode()) + 1)
                h.write_cstr(ptr, ob.get('value', ''))
                return ptr
            if name == 'GetStringUTFLength':
                ob = self.handles.get(arg(1)) or {}
                return len(ob.get('value', '').encode())
            if name in ('ExceptionOccurred', 'ExceptionClear', 'DeleteLocalRef',
                        'NewGlobalRef', 'DeleteGlobalRef', 'ReleaseStringUTFChars',
                        'ExceptionDescribe'):
                if name == 'NewGlobalRef':
                    return arg(1)
                return 0
            self.trace.append('UNHANDLED %s(%s)' % (name, [hex(arg(i)) for i in range(4)]))
            return 0
        return handler

    def call_method(self, obj, md, va):
        """Emulate the Java methods the native code calls back into."""
        h = self.h
        name = md.get('name')
        cls = md.get('class')
        if name == 'getAssets':
            return self.new_handle({'kind': 'assetmanager',
                                    'name': 'android/content/res/AssetManager'})
        if name in ('getApplicationContext', 'getContext'):
            return self.new_handle({'kind': 'context', 'name': 'android/content/Context'})
        if name == 'getPackageManager':
            return self.new_handle({'kind': 'object',
                                    'cls': 'android/content/pm/PackageManager',
                                    'fields': {}})
        if name == 'getPackageName':
            return self.new_handle({'kind': 'string', 'value': h.package_name})
        if name == 'getPackageInfo':
            sig = self.new_handle({'kind': 'object',
                                   'cls': 'android/content/pm/Signature',
                                   'fields': {}})
            arr = self.new_handle({'kind': 'array', 'items': [sig]})
            return self.new_handle({'kind': 'object',
                                    'cls': 'android/content/pm/PackageInfo',
                                    'fields': {'signatures': arr}})
        if name == 'toByteArray':
            ob = obj if isinstance(obj, dict) else self.handles.get(obj)
            if isinstance(ob, dict) and ob.get('cls', '').endswith('Signature'):
                return self.new_handle({'kind': 'bytearray', 'bytes': h.cert_der})
            return 0
        if name == 'getEncoded':
            return self.new_handle({'kind': 'bytearray', 'bytes': h.cert_der})
        if name == 'getInstance':
            args = self._va_args(va, 1)
            algo = ''
            if args:
                a0 = self.handles.get(args[0])
                if isinstance(a0, dict):
                    algo = a0.get('value', '')
            if cls and cls.endswith('MessageDigest'):
                return self.new_handle({'kind': 'object', 'algo': algo,
                                        'cls': 'java/security/MessageDigest',
                                        'fields': {}})
            return self.new_handle({'kind': 'object',
                                    'cls': 'java/security/cert/CertificateFactory',
                                    'fields': {}})
        if name == 'generateCertificate':
            return self.new_handle({'kind': 'object',
                                    'cls': 'java/security/cert/X509Certificate',
                                    'der': h.cert_der, 'fields': {}})
        if name == 'digest':
            args = self._va_args(va, 1)
            data = b''
            if args:
                a0 = self.handles.get(args[0])
                if isinstance(a0, dict):
                    data = a0.get('bytes', b'')
            if not data:
                data = h.cert_der
            ob = obj if isinstance(obj, dict) else self.handles.get(obj)
            out = hashlib.sha256(data).digest()
            return self.new_handle({'kind': 'bytearray', 'bytes': out})
        if name == 'update':
            return 0
        if name == 'isDebuggerConnected':
            return 0
        return 0

    def _va_args(self, va, count):
        out = []
        if not va:
            return out
        for _ in range(count):
            try:
                v, _ = self.h._read_va(va)
            except Exception:
                break
            out.append(v)
        return out

    def _vm_handler(self, idx):
        h = self.h
        uc = h.uc

        def handler():
            if idx in (4, 6, 7):  # AttachCurrentThread / GetEnv / AttachAsDaemon
                penv = uc.reg_read(h.REGS[1])
                if penv:
                    uc.mem_write(penv, struct.pack('<Q', self.env))
                return 0
            return 0
        return handler


class Harness(object):
    REGS = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
            UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7]

    REGS_ALL = [getattr(A64, 'UC_ARM64_REG_X%d' % i) for i in range(31)]

    def __init__(self, sec_path, alg_path, assets=None, trace=False,
                 trace_calls=False, watch=(), watch_write=(),
                 trace_range=None, cert_der=b'',
                 package_name='com.tuya.smartlife'):
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.trace = trace
        self.log = []
        self.heap = None
        self.stubs = StubSpace(self.uc, STUB_BASE, STUB_SIZE)
        self.sec = Elf(sec_path, LIB_SEC_BASE)
        self.alg = Elf(alg_path, LIB_ALG_BASE)
        self.assets = assets or {}
        self.asset_handles = {}
        self.next_asset = 0x2000
        self.extern_data = {}
        self.return_pc = 0xDEAD0000
        self.recent = collections.deque(maxlen=64)
        self.trace_calls = trace_calls
        self.watch = set(watch)
        self.watch_write = list(watch_write)
        self.trace_range = trace_range
        self.range_hits = []
        self.write_hits = []
        self.cert_der = cert_der
        self.package_name = package_name
        self.insn = {}
        self.calls = []
        self.watch_hits = []
        self._setup()

    # ---- setup -------------------------------------------------------

    def _setup(self):
        uc = self.uc
        uc.mem_map(HEAP_BASE, HEAP_SIZE)
        self.heap = Allocator(uc, HEAP_BASE, HEAP_SIZE)
        uc.mem_map(DATA_BASE, DATA_SIZE)
        self.data_cur = DATA_BASE
        uc.mem_map(STACK_BASE, STACK_SIZE)
        uc.mem_map(TLS_BASE, PAGE * 2)
        self.tls = TLS_BASE
        uc.reg_write(UC_ARM64_REG_TPIDR_EL0, self.tls)
        uc.mem_write(self.tls + 0x28, struct.pack('<Q', 0x5AFE5AFE5AFE5AFE))
        self.sec.map_into(uc)
        self.alg.map_into(uc)
        self.strings = StdString(uc, self.heap)
        self.jni = Jni(self, self.heap)
        self.stubs.bind('__stack_chk_fail', self._stack_chk_fail)
        self._install_libc()
        self._relocate(self.sec)
        self._relocate(self.alg)
        uc.hook_add(UC_HOOK_MEM_INVALID, self._mem_invalid)
        uc.hook_add(UC_HOOK_CODE, self._code_hook,
                    begin=STUB_BASE, end=STUB_BASE + STUB_SIZE - 1)
        if self.trace:
            uc.hook_add(UC_HOOK_CODE, self._trace_hook)
        if self.watch:
            uc.hook_add(UC_HOOK_CODE, self._watch_hook,
                        begin=LIB_SEC_BASE, end=LIB_SEC_BASE + 0x40000)
            uc.hook_add(UC_HOOK_CODE, self._watch_hook,
                        begin=LIB_ALG_BASE, end=LIB_ALG_BASE + 0x20000)
        if self.trace_range:
            lo, hi = self.trace_range
            uc.hook_add(UC_HOOK_CODE, self._range_hook,
                        begin=LIB_SEC_BASE + lo, end=LIB_SEC_BASE + hi)
        if self.watch_write:
            lo = min(self.watch_write)
            hi = max(self.watch_write)
            uc.hook_add(UC_HOOK_MEM_WRITE, self._write_hook,
                        begin=lo, end=hi + 0x40)
        if self.trace_calls:
            self._build_insn_map()
            uc.hook_add(UC_HOOK_CODE, self._call_hook,
                        begin=LIB_SEC_BASE, end=LIB_SEC_BASE + 0x40000)
            uc.hook_add(UC_HOOK_CODE, self._call_hook,
                        begin=LIB_ALG_BASE, end=LIB_ALG_BASE + 0x20000)

    def _build_insn_map(self):
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.detail = True
        md.skipdata = True
        for img in (self.sec, self.alg):
            text = img.data[:0x40000] if img is self.sec else img.data[:0x20000]
            for i in md.disasm(text, img.base):
                self.insn[i.address] = (i.mnemonic, i.op_str, self._imm_of(i))

    @staticmethod
    def _imm_of(i):
        try:
            if i.operands and i.operands[-1].type == 2:
                return i.operands[-1].imm
        except Exception:
            return None
        return None

    def _range_hook(self, uc, address, size, user):
        self.range_hits.append(address - LIB_SEC_BASE)

    def _write_hook(self, uc, access, address, size, value, user):
        self.write_hits.append((address, size, value,
                                uc.reg_read(UC_ARM64_REG_PC)))

    def _watch_hook(self, uc, address, size, user):
        if address in self.watch:
            self.watch_hits.append((address,
                                    [uc.reg_read(r) for r in self.REGS],
                                    uc.reg_read(UC_ARM64_REG_LR)))

    def _call_hook(self, uc, address, size, user):
        self.hook_hits = getattr(self, 'hook_hits', 0) + 1
        nm, ops, tgt = self.insn.get(address, ('?', '', None))
        if nm == '?' and self.hook_hits < 5:
            self.log.append('CALLHOOK miss at %#x' % address)
        if nm not in ('bl', 'blr'):
            return
        target = tgt
        if nm == 'blr':
            try:
                reg = int(ops.strip().lstrip('x'))
                target = uc.reg_read(self.REGS_ALL[reg])
            except (ValueError, IndexError):
                return
        if target is None:
            return
        self.calls.append((address, target))
        if len(self.calls) > 6000:
            del self.calls[:3000]

    def _alloc_data(self, name, size=0x100):
        if name in self.extern_data:
            return self.extern_data[name]
        p = self.data_cur
        self.data_cur += align_up(size, 16)
        if self.data_cur > DATA_BASE + DATA_SIZE:
            raise RuntimeError('extern data exhausted')
        self.extern_data[name] = p
        self.uc.mem_write(p, b'\x00' * align_up(size, 16))
        return p

    def _relocate(self, img):
        other = self.alg if img is self.sec else self.sec
        for r_off, typ, sym, add in img.relocs:
            addr = img.base + r_off
            if typ == 1027:  # R_AARCH64_RELATIVE
                val = img.base + add
            elif typ in (257, 1025, 1026):
                if sym and sym in img.defined:
                    val = img.base + img.defined[sym] + add
                elif sym and sym in other.defined:
                    val = other.base + other.defined[sym] + add
                elif sym and sym in self.stubs.slots.values():
                    val = self.stubs.addr(sym) + add
                elif sym:
                    if sym.startswith('jni_') or sym.startswith('vm_'):
                        val = self.stubs.addr(sym)
                    else:
                        val = self._alloc_data(sym) + add
                else:
                    val = add
            else:
                continue
            self.uc.mem_write(addr, struct.pack('<Q', val & 0xFFFFFFFFFFFFFFFF))

    # ---- memory helpers ---------------------------------------------

    def cstr(self, addr, maxlen=4096):
        if not addr:
            return ''
        out = bytearray()
        for i in range(maxlen):
            b = self.uc.mem_read(addr + i, 1)[0]
            if b == 0:
                break
            out.append(b)
        return out.decode('latin1')

    def write_cstr(self, addr, s):
        b = s.encode('latin1') + b'\x00'
        self.uc.mem_write(addr, b)
        return len(b) - 1

    def _mem_invalid(self, uc, access, address, size, value, user):
        pc = uc.reg_read(UC_ARM64_REG_PC)
        lr = uc.reg_read(UC_ARM64_REG_LR)
        self.log.append('MEM_INVALID access=%s addr=%#x size=%d pc=%#x lr=%#x'
                        % (access, address, size, pc, lr))
        raise RuntimeError('invalid memory access %#x at pc=%#x lr=%#x'
                           % (address, pc, lr))

    def _stack_chk_fail(self):
        raise RuntimeError('__stack_chk_fail')

    # ---- libc stubs -------------------------------------------------

    def _install_libc(self):
        uc = self.uc
        b = self.stubs.bind

        def rd(a, n):
            return bytes(uc.mem_read(a, n))

        def memcpy(dst, src, n):
            n = int(n)
            if n:
                uc.mem_write(dst, rd(src, n))
            return dst

        def memset(dst, c, n):
            n = int(n)
            if n:
                uc.mem_write(dst, bytes([int(c) & 0xff]) * n)
            return dst

        def memmove(dst, src, n):
            return memcpy(dst, src, n)

        def memcmp(a, b_, n):
            x, y = rd(a, int(n)), rd(b_, int(n))
            return (x > y) - (x < y)

        def strlen(s):
            return len(self.cstr(s, 1 << 20))

        def strcmp(a, b_):
            x, y = self.cstr(a), self.cstr(b_)
            return (x > y) - (x < y)

        def strncmp(a, b_, n):
            x, y = self.cstr(a, int(n)), self.cstr(b_, int(n))
            return (x > y) - (x < y)

        def strchr(s, c):
            data = self.cstr(s, 1 << 20)
            ch = chr(int(c) & 0xff)
            i = data.find(ch)
            if i < 0:
                return 0
            return s + i

        def strcat(dst, src):
            base = self.cstr(dst, 1 << 20)
            self.write_cstr(dst + len(base), self.cstr(src))
            return dst

        def atoi(s):
            try:
                return int(self.cstr(s).strip() or '0', 10) & 0xffffffff
            except ValueError:
                return 0

        def strtod(s, endp):
            txt = self.cstr(s).strip()
            val = 0.0
            idx = 0
            try:
                for idx in range(len(txt), 0, -1):
                    try:
                        val = float(txt[:idx])
                        break
                    except ValueError:
                        continue
                else:
                    idx = 0
            except Exception:
                val = 0.0
            if endp:
                uc.mem_write(endp, struct.pack('<Q', s + idx if idx else s))
            uc.reg_write(UC_ARM64_REG_D0, struct.unpack('<Q', struct.pack('<d', val))[0])
            return 0

        b('memcpy', lambda: memcpy(self.a(0), self.a(1), self.a(2)))
        b('memmove', lambda: memmove(self.a(0), self.a(1), self.a(2)))
        b('memset', lambda: memset(self.a(0), self.a(1), self.a(2)))
        b('memcmp', lambda: memcmp(self.a(0), self.a(1), self.a(2)))
        b('strlen', lambda: strlen(self.a(0)))
        b('strcmp', lambda: strcmp(self.a(0), self.a(1)))
        b('strncmp', lambda: strncmp(self.a(0), self.a(1), self.a(2)))
        b('strchr', lambda: strchr(self.a(0), self.a(1)))
        b('strcat', lambda: strcat(self.a(0), self.a(1)))
        b('atoi', lambda: atoi(self.a(0)))
        b('strtod', lambda: (strtod(self.a(0), self.a(1)), 0)[0])
        b('abs', lambda: abs(self._s32(self.a(0))))
        b('labs', lambda: abs(self._s32(self.a(0))))
        b('pow', lambda: self._pow())
        b('__memcpy_chk', lambda: memcpy(self.a(0), self.a(1), self.a(2)))
        b('__memset_chk', lambda: memset(self.a(0), self.a(1), self.a(2)))
        b('__strlen_chk', lambda: strlen(self.a(0)))
        b('__strchr_chk', lambda: strchr(self.a(0), self.a(1)))
        b('__vsprintf_chk', lambda: self._vsprintf(self.a(0), self.a(3), self.a(4)))
        b('__vsnprintf_chk', lambda: self._vsnprintf(self.a(0), self.a(1), self.a(4), self.a(5)))
        b('printf', lambda: self._printf(self.a(0)))
        b('puts', lambda: self._puts(self.a(0)))
        b('putchar', lambda: 0)
        b('fprintf', lambda: 0)
        b('fwrite', lambda: 0)
        b('fflush', lambda: 0)
        b('malloc', lambda: self.heap.malloc(self.a(0)))
        b('calloc', lambda: self.heap.calloc(self.a(0), self.a(1)))
        b('realloc', lambda: self.heap.realloc(self.a(0), self.a(1)))
        b('free', lambda: self.heap.free(self.a(0)))
        b('_Znwm', lambda: self.heap.malloc(self.a(0)))
        b('_Znam', lambda: self.heap.malloc(self.a(0)))
        b('_ZdlPv', lambda: self.heap.free(self.a(0)))
        b('_ZdaPv', lambda: self.heap.free(self.a(0)))
        b('abort', lambda: self._abort('abort'))
        b('exit', lambda: self._abort('exit'))
        b('__cxa_atexit', lambda: 0)
        b('__cxa_finalize', lambda: 0)
        b('__cxa_allocate_exception', lambda: self.heap.malloc(self.a(0)))
        b('__cxa_free_exception', lambda: self.heap.free(self.a(0)))
        b('__cxa_throw', lambda: self._throw())
        b('__cxa_begin_catch', lambda: self.a(0))
        b('_ZSt9terminatev', lambda: self._abort('std::terminate'))
        b('__gxx_personality_v0', lambda: 0)
        b('_ZNSt11logic_errorC2EPKc', lambda: self._logic_error(self.a(0), self.a(1)))
        b('_ZNSt12length_errorD1Ev', lambda: 0)
        b('_ZNSt12out_of_rangeD1Ev', lambda: 0)
        b('_ZNSt20bad_array_new_lengthC1Ev', lambda: 0)
        b('_ZNSt20bad_array_new_lengthD1Ev', lambda: 0)
        b('pthread_mutex_lock', lambda: 0)
        b('pthread_mutex_unlock', lambda: 0)
        b('pthread_rwlock_rdlock', lambda: 0)
        b('pthread_rwlock_wrlock', lambda: 0)
        b('pthread_rwlock_unlock', lambda: 0)
        b('pthread_setspecific', lambda: 0)
        b('pthread_create', lambda: 0)
        b('_ZNSt6__ndk119__thread_local_dataEv', lambda: self._alloc_data('tls_data', 0x100))
        b('_ZNSt6__ndk115__thread_structC1Ev', lambda: 0)
        b('_ZNSt6__ndk115__thread_structD1Ev', lambda: 0)
        b('_ZNSt6__ndk16thread6detachEv', lambda: 0)
        b('_ZNSt6__ndk16threadD1Ev', lambda: 0)
        b('_ZNSt6__ndk120__throw_system_errorEiPKc', lambda: self._throw())
        b('_ZNSt6__ndk119__shared_weak_count14__release_weakEv', lambda: 0)
        b('_ZNSt6__ndk119__shared_weak_countD2Ev', lambda: 0)
        b('_ZNKSt6__ndk119__shared_weak_count13__get_deleterERKSt9type_info', lambda: 0)
        b('getpid', lambda: 4242)
        b('time', lambda: self._time(self.a(0)))
        b('clock_gettime', lambda: self._clock_gettime(self.a(0), self.a(1)))
        b('gmtime_r', lambda: self._gmtime_r(self.a(0), self.a(1)))
        b('usleep', lambda: 0)
        b('sleep', lambda: 0)
        b('kill', lambda: 0)
        b('syscall', lambda: 0xffffffff)
        b('getauxval', lambda: 0)
        b('dl_iterate_phdr', lambda: 0)
        b('__system_property_get', lambda: self._prop(self.a(0), self.a(1)))
        b('fopen', lambda: self._fopen(self.a(0), self.a(1)))
        b('fclose', lambda: 0)
        b('ferror', lambda: 0)
        b('fread', lambda: self._fread(self.a(0), self.a(1), self.a(2), self.a(3)))
        b('fgets', lambda: self._fgets(self.a(0), self.a(1), self.a(2)))
        # std::string
        b('_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEED2Ev',
          lambda: 0)
        b('_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEaSERKS5_',
          lambda: self._str_assign_str(self.a(0), self.a(1)))
        b('_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6assignEPKc',
          lambda: self._str_assign_c(self.a(0), self.a(1)))
        b('_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKc',
          lambda: self._str_append_c(self.a(0), self.a(1)))
        b('_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEPKcm',
          lambda: self._str_append_cn(self.a(0), self.a(1), self.a(2)))
        b('_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6appendEmc',
          lambda: self._str_append_nc(self.a(0), self.a(1), self.a(2)))
        b('_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6resizeEmc',
          lambda: self._str_resize(self.a(0), self.a(1), self.a(2)))
        b('_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE7reserveEm',
          lambda: 0)
        b('_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE9push_backEc',
          lambda: self._str_push_back(self.a(0), self.a(1)))
        b('_ZNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE6insertEmPKc',
          lambda: self._str_insert(self.a(0), self.a(1), self.a(2)))
        b('_ZNSt6__ndk1plIcNS_11char_traitsIcEENS_9allocatorIcEEEENS_12basic_stringIT_T0_T1_EEPKS6_RKS9_',
          lambda: self._str_plus(self.a(8), self.a(0), self.a(1)))
        # AAsset
        b('AAssetManager_fromJava', lambda: self._assetmanager())
        b('AAssetManager_open', lambda: self._asset_open(self.a(1), self.a(2)))
        b('AAsset_getLength', lambda: self._asset_len(self.a(0)))
        b('AAsset_read', lambda: self._asset_read(self.a(0), self.a(1), self.a(2)))
        b('AAsset_close', lambda: 0)

    # ---- argument helpers -------------------------------------------

    def a(self, i):
        return self.uc.reg_read(self.REGS[i])

    def _s32(self, v):
        v &= 0xffffffff
        return v - (1 << 32) if v & 0x80000000 else v

    # ---- misc stubs -------------------------------------------------

    def _pow(self):
        d0 = struct.unpack('<d', struct.pack('<Q', self.uc.reg_read(UC_ARM64_REG_D0)))[0]
        d1 = struct.unpack('<d', struct.pack('<Q', self.uc.reg_read(UC_ARM64_REG_D1)))[0]
        try:
            val = math.pow(d0, d1)
        except (OverflowError, ValueError):
            val = 0.0
        self.uc.reg_write(UC_ARM64_REG_D0, struct.unpack('<Q', struct.pack('<d', val))[0])
        return 0

    def _abort(self, why):
        raise RuntimeError('abort: %s' % why)

    def _throw(self):
        raise RuntimeError('C++ exception thrown')

    def _logic_error(self, obj, msg):
        return 0

    def _time(self, tloc):
        val = 1760000000
        if tloc:
            self.uc.mem_write(tloc, struct.pack('<q', val))
        return val

    def _clock_gettime(self, clk, ts):
        if ts:
            self.uc.mem_write(ts, struct.pack('<qq', 1760000000, 0))
        return 0

    def _gmtime_r(self, t, out):
        self.uc.mem_write(out, b'\x00' * 64)
        return out

    def _prop(self, name, buf):
        nm = self.cstr(name)
        props = {
            'ro.product.cpu.abi': 'arm64-v8a',
            'ro.product.cpu.abilist': 'arm64-v8a',
            'ro.arch': '',
            'ro.build.version.sdk': '34',
            'ro.build.version.release': '14',
            'ro.product.model': 'Pixel 6',
            'ro.product.brand': 'google',
            'ro.product.manufacturer': 'Google',
            'ro.debuggable': '0',
            'ro.secure': '1',
            'ro.hardware': 'exynos2100',
            'ro.board.platform': 'exynos2100',
            'ro.serialno': '',
        }
        val = props.get(nm, '')
        self.log.append('PROP %s = %r' % (nm, val))
        self.write_cstr(buf, val)
        return len(val)

    # ---- std::string helpers ---------------------------------------

    def _str_assign_str(self, dst, src):
        self.strings.write(dst, self.strings.read(src))
        return dst

    def _str_assign_c(self, dst, s):
        self.strings.write(dst, self.cstr(s).encode('latin1'))
        return dst

    def _str_append_c(self, dst, s):
        cur = self.strings.read(dst)
        self.strings.write(dst, cur + self.cstr(s).encode('latin1'))
        return dst

    def _str_append_cn(self, dst, s, n):
        cur = self.strings.read(dst)
        data = bytes(self.uc.mem_read(s, int(n)))
        self.strings.write(dst, cur + data)
        return dst

    def _str_append_nc(self, dst, n, c):
        cur = self.strings.read(dst)
        self.strings.write(dst, cur + bytes([int(c) & 0xff]) * int(n))
        return dst

    def _str_resize(self, dst, n, c):
        cur = self.strings.read(dst)
        n = int(n)
        if n <= len(cur):
            self.strings.write(dst, cur[:n])
        else:
            self.strings.write(dst, cur + bytes([int(c) & 0xff]) * (n - len(cur)))
        return 0

    def _str_push_back(self, dst, c):
        self.strings.write(dst, self.strings.read(dst) + bytes([int(c) & 0xff]))
        return 0

    def _str_insert(self, dst, pos, s):
        cur = self.strings.read(dst)
        self.strings.write(dst, cur[:int(pos)] + self.cstr(s).encode('latin1') + cur[int(pos):])
        return dst

    def _str_plus(self, out, s, strp):
        self.strings.write(out, self.cstr(s).encode('latin1') + self.strings.read(strp))
        return 0

    # ---- format helpers --------------------------------------------

    def _read_va(self, va_ptr):
        """Read one vararg from an aarch64 va_list."""
        uc = self.uc
        gr_off = struct.unpack('<i', uc.mem_read(va_ptr + 0x18, 4))[0]
        stackp = struct.unpack('<Q', uc.mem_read(va_ptr + 0, 8))[0]
        gr_top = struct.unpack('<Q', uc.mem_read(va_ptr + 8, 8))[0]
        if gr_off < 0:
            val = struct.unpack('<Q', uc.mem_read(gr_top + gr_off, 8))[0]
            uc.mem_write(va_ptr + 0x18, struct.pack('<i', gr_off + 8))
            return val, 'reg'
        val = struct.unpack('<Q', uc.mem_read(stackp, 8))[0]
        uc.mem_write(va_ptr + 0, struct.pack('<Q', stackp + 8))
        return val, 'stack'

    def _format(self, fmt, va_ptr):
        out = []
        i = 0
        n = len(fmt)
        while i < n:
            ch = fmt[i]
            if ch != '%':
                out.append(ch)
                i += 1
                continue
            i += 1
            if i < n and fmt[i] == '%':
                out.append('%')
                i += 1
                continue
            flags = ''
            while i < n and fmt[i] in '-+ #0':
                flags += fmt[i]
                i += 1
            width = ''
            while i < n and fmt[i].isdigit():
                width += fmt[i]
                i += 1
            prec = None
            if i < n and fmt[i] == '.':
                i += 1
                prec = ''
                while i < n and fmt[i].isdigit():
                    prec += fmt[i]
                    i += 1
                prec = int(prec or 0)
            length = ''
            while i < n and fmt[i] in 'lhLqjzt':
                length += fmt[i]
                i += 1
            conv = fmt[i] if i < n else '?'
            i += 1
            val, _ = self._read_va(va_ptr)
            if conv in 'di':
                v = val & 0xFFFFFFFF
                if v & 0x80000000:
                    v -= 1 << 32
                if length.startswith('l'):
                    sv = val
                    if sv & (1 << 63):
                        sv -= 1 << 64
                    v = sv
                txt = str(v)
            elif conv == 'u':
                txt = str(val & 0xFFFFFFFF)
            elif conv == 'o':
                txt = format(val & 0xFFFFFFFF, 'o')
            elif conv in 'xX':
                txt = format(val & 0xFFFFFFFF, conv)
            elif conv == 'c':
                txt = chr(val & 0xFF)
            elif conv == 's':
                txt = self.cstr(val)
                if prec is not None:
                    txt = txt[:prec]
            elif conv == 'p':
                txt = '0x%x' % val
            elif conv in 'feEgG':
                dv = struct.unpack('<d', struct.pack('<Q', val))[0]
                txt = ('%' + (('%d' % prec) if prec is not None else '') + conv) % dv
            else:
                txt = ''
            if width:
                w = int(width)
                if len(txt) < w:
                    if '0' in flags and '-' not in flags and conv in 'diuxXo':
                        sign = ''
                        body = txt
                        if body[:1] in '+-':
                            sign, body = body[0], body[1:]
                        txt = sign + '0' * (w - len(txt)) + body
                    elif '-' in flags:
                        txt = txt + ' ' * (w - len(txt))
                    else:
                        txt = ' ' * (w - len(txt)) + txt
            out.append(txt)
        return ''.join(out)

    def _vsprintf(self, dst, fmtp, va_ptr):
        txt = self._format(self.cstr(fmtp), va_ptr)
        self.write_cstr(dst, txt)
        return len(txt)

    def _vsnprintf(self, dst, n, fmtp, va_ptr):
        txt = self._format(self.cstr(fmtp), va_ptr)
        n = int(n)
        if n:
            self.write_cstr(dst, txt[:n - 1])
        return len(txt)

    def _printf(self, fmtp):
        txt = self._format(self.cstr(fmtp), self._va_from_regs(0))
        self.log.append('printf: %s' % txt.rstrip())
        return len(txt)

    def _va_from_regs(self, first):
        """Synthesize a va_list over the current x1..x7 registers."""
        gr_top = self.heap.malloc(8 * 8)
        vals = [self.a(i) for i in range(1, 8)]
        self.uc.mem_write(gr_top, b''.join(struct.pack('<Q', v) for v in vals))
        va = self.heap.malloc(32)
        self.uc.mem_write(va, struct.pack('<QQQii', 0, gr_top, 0, 0, 0))
        return va

    def _puts(self, s):
        self.log.append('puts: %s' % self.cstr(s).rstrip())
        return 0

    # ---- file stubs -------------------------------------------------

    def _fopen(self, path, mode):
        p = self.cstr(path)
        self.log.append('FOPEN %s' % p)
        fp = self.heap.malloc(64)
        self.uc.mem_write(fp, p.encode() + b'\x00')
        self.files = getattr(self, 'files', {})
        self.files[fp] = p
        return fp

    def _fread(self, buf, size, nmemb, fp):
        p = getattr(self, 'files', {}).get(fp, '')
        content = b''
        if p.endswith('/status'):
            content = (b'Name:\tcom.tuya.smartlife\nTracerPid:\t0\nState:\tS (sleeping)\n'
                       b'Pid:\t4242\nPPid:\t1\nUid:\t10123\t10123\t10123\t10123\n')
        total = int(size) * int(nmemb)
        data = content[:total]
        if data:
            self.uc.mem_write(buf, data)
        return len(data) // int(size) if size else 0

    def _fgets(self, buf, n, fp):
        p = getattr(self, 'files', {}).get(fp, '')
        content = b''
        if p.endswith('/status'):
            content = (b'Name:\tcom.tuya.smartlife\nTracerPid:\t0\nState:\tS (sleeping)\n'
                       b'Pid:\t4242\n')
        if not content:
            return 0
        line, _, rest = content.partition(b'\n')
        self.uc.mem_write(buf, line + b'\n')
        return buf

    # ---- asset stubs ------------------------------------------------

    def _assetmanager(self):
        return 0xA55E7

    def _asset_open(self, namep, mode):
        name = self.cstr(namep)
        self.log.append('AAssetManager_open(%r)' % name)
        if name not in self.assets:
            return 0
        hnd = self.next_asset
        self.next_asset += 1
        data = self.assets[name]
        ptr = self.heap.malloc(len(data) + 1)
        self.uc.mem_write(ptr, data)
        self.asset_handles[hnd] = [data, 0, ptr]
        return hnd

    def _asset_len(self, hnd):
        e = self.asset_handles.get(hnd)
        return len(e[0]) if e else 0

    def _asset_read(self, hnd, buf, count):
        e = self.asset_handles.get(hnd)
        if not e:
            return -1
        data, pos, _ = e
        chunk = data[pos:pos + int(count)]
        if chunk:
            self.uc.mem_write(buf, chunk)
        e[1] = pos + len(chunk)
        return len(chunk)

    # ---- execution --------------------------------------------------

    def _trace_hook(self, uc, address, size, user):
        self.recent.append(address)

    def _code_hook(self, uc, address, size, user):
        name = self.stubs.slots.get(address)
        if name is None:
            return
        hd = self.stubs.handlers.get(name)
        if hd is None:
            raise RuntimeError('unbound stub %s at %#x' % (name, address))
        uc.reg_write(UC_ARM64_REG_LR, uc.reg_read(UC_ARM64_REG_LR))
        try:
            ret = hd[1]()
        except Exception as exc:
            raise RuntimeError('stub %s raised %r (x0=%#x x1=%#x x2=%#x)'
                               % (name, exc, self.a(0), self.a(1), self.a(2)))
        lr = uc.reg_read(UC_ARM64_REG_LR)
        uc.reg_write(UC_ARM64_REG_PC, lr)
        if ret is not None:
            uc.reg_write(UC_ARM64_REG_X0, int(ret) & 0xFFFFFFFFFFFFFFFF)

    def call(self, addr, args=(), timeout=80_000_000):
        uc = self.uc
        sp = STACK_BASE + STACK_SIZE - 0x1000
        uc.mem_write(sp, b'\x00' * 0x400)
        uc.reg_write(UC_ARM64_REG_SP, sp)
        for i, v in enumerate(args):
            uc.reg_write(self.REGS[i], v & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_LR, self.return_pc)
        uc.reg_write(UC_ARM64_REG_PC, addr)
        try:
            uc.emu_start(addr, self.return_pc, count=timeout)
        except Exception as exc:
            pc = uc.reg_read(UC_ARM64_REG_PC)
            lr = uc.reg_read(UC_ARM64_REG_LR)
            raise RuntimeError('%s while running at pc=%#x (module offset %s), lr=%#x\n'
                               'recent: %s\ntrace tail: %s'
                               % (exc, pc, self.which(pc), lr,
                                  ' '.join('%#x' % a for a in list(self.recent)[-24:]),
                                  '\n  '.join(self.log[-12:] + self.jni.trace[-12:])))
        return uc.reg_read(UC_ARM64_REG_X0)

    def which(self, pc):
        for img, name in ((self.sec, 'libthing_security.so'), (self.alg, 'libthing_security_algorithm.so')):
            if img.base <= pc < img.base + 0x200000:
                off = pc - img.base
                best = None
                for sname, val in img.defined.items():
                    if val <= off and (best is None or val > best[1]):
                        best = (sname, val)
                if best and off - best[1] < 0x2000:
                    return '%s+%#x (%s)' % (name, off - best[1], best[0])
                return '%s+%#x' % (name, off)
        if STUB_BASE <= pc < STUB_BASE + STUB_SIZE:
            return 'stub %s' % self.stubs.slots.get(pc)
        return 'unknown'

    def run_until(self, addr, timeout=2_000_000):
        self.uc.emu_start(self.uc.reg_read(UC_ARM64_REG_PC), addr, count=timeout)

    # ---- native calls -----------------------------------------------

    def new_context(self):
        return self.jni.new_handle({'kind': 'context', 'name': 'android/content/Context'})

    def probe_rk(self, seed, asset='t_s.bmp'):
        """Call read_keys_from_content(seed, &out1, &out2, bmp) directly."""
        data = self.assets.get(asset)
        if data is None:
            raise RuntimeError('asset %r not loaded' % asset)
        seedp = self.heap.malloc(len(seed) + 1)
        self.uc.mem_write(seedp, seed.encode('latin1') + b'\x00')
        bmpp = self.heap.malloc(len(data) + 16)
        self.uc.mem_write(bmpp, data)
        out1 = self.heap.malloc(16)
        out2 = self.heap.malloc(16)
        self.uc.mem_write(out1, b'\x00' * 16)
        self.uc.mem_write(out2, b'\x00' * 16)
        rc = self.call(LIB_ALG_BASE + 0x4a4c, (seedp, out1, out2, bmpp))
        v1, v2 = struct.unpack('<QQ', self.uc.mem_read(out1, 16))
        i2 = struct.unpack('<I', self.uc.mem_read(out2, 4))[0]
        return rc, v1, v2, i2

    def probe_decode(self, md=1):
        """Replicate doCommandNative's prologue and return the decoded JSON blob."""
        uc = self.uc
        jni = self.jni
        ctx = self.new_context()
        obj = self.heap.malloc(0xA0)
        self.uc.mem_write(obj, struct.pack('<QQQ', LIB_SEC_BASE + 0x34bf8, 0, 0))
        self.call(LIB_SEC_BASE + 0x1a3ac, (obj + 0x18, jni.env, ctx, md))
        tmp = self.heap.malloc(24)
        self.uc.mem_write(tmp, b'\x00' * 24)
        rc = self.call(LIB_SEC_BASE + 0x1aa30, (obj + 0x18, tmp))
        try:
            text = self.strings.read(tmp)
        except Exception as exc:
            text = b'<unreadable: %s>' % str(exc).encode()
        return rc, text, obj

    def command(self, cmd, a1, a2=None, md=1, timeout=80_000_000):
        """Call doCommandNative(env, cls, ctx, cmd, byte[] a1, byte[] a2, mD)."""
        def mk(v):
            if v is None:
                return 0
            if isinstance(v, str):
                v = v.encode('latin1')
            return self.jni.new_handle({'kind': 'bytearray', 'bytes': bytes(v)})
        jni = self.jni
        ctx = self.new_context()
        arr1 = mk(a1)
        arr2 = mk(a2)
        fn = jni.natives['doCommandNative'][1]
        jni.trace.append('--- doCommandNative(cmd=%d)' % cmd)
        before = set(jni.handles)
        rc = self.call(fn, (jni.env, 0, ctx, cmd, arr1, arr2, md), timeout=timeout)
        out = None
        if rc and rc in jni.handles:
            ob = jni.handles[rc]
            if isinstance(ob, dict):
                out = ob.get('value')
        else:
            for hnd in sorted(set(jni.handles) - before):
                ob = jni.handles[hnd]
                if isinstance(ob, dict) and ob.get('kind') == 'string':
                    out = ob.get('value')
        return rc, out

    def cache_state(self):
        """Describe the global std::vector<std::string> at 0x3abf0 that cmd 1 consumes."""
        try:
            begin, end = struct.unpack('<QQ', self.uc.mem_read(LIB_SEC_BASE + 0x3abf0, 16))
        except Exception as exc:
            return '<unreadable: %s>' % exc
        if not begin:
            return 'empty'
        return '%d keys (begin=%#x end=%#x)' % ((end - begin) // 24, begin, end)

    def sign(self, payload, cmd=1, md=1, timeout=80_000_000):
        """Call doCommandNative(env, cls, ctx, cmd, byte[] payload, null, mD)."""
        if isinstance(payload, str):
            payload = payload.encode('latin1')
        jni = self.jni
        ctx = self.new_context()
        arr = jni.new_handle({'kind': 'bytearray', 'bytes': bytes(payload)})
        fn = jni.natives['doCommandNative'][1]
        self.jni.trace.append('--- doCommandNative(cmd=%d, len=%d, mD=%d)'
                              % (cmd, len(payload), md))
        before = set(jni.handles)
        rc = self.call(fn, (jni.env, 0, ctx, cmd, arr, 0, md), timeout=timeout)
        out = None
        if rc and rc in jni.handles:
            ob = jni.handles[rc]
            if isinstance(ob, dict):
                out = ob.get('value', ob)
        else:
            for hnd in sorted(set(jni.handles) - before):
                ob = jni.handles[hnd]
                if isinstance(ob, dict) and ob.get('kind') == 'string':
                    out = ob.get('value')
        return rc, out

    def native_string_arg(self, s):
        """Return a jstring handle (or 0 for None) for a native call."""
        if s is None or s == '':
            return 0
        return self.jni.new_handle({'kind': 'string', 'value': s})

    def get_encrypto_key(self, request_id, ecode, timeout=80_000_000):
        """Call the registered native getEncryptoKey(String, String) -> byte[].

        Runs against the post-cmd0 state (call `command(0, secret, appid)` first,
        matching the app's initJNI-before-any-call order). Returns the AES body
        key bytes, or None if the native returned NULL/0.
        """
        jni = self.jni
        if 'getEncryptoKey' not in jni.natives:
            raise RuntimeError('getEncryptoKey not registered')
        fn = jni.natives['getEncryptoKey'][1]
        rid = self.native_string_arg(request_id)
        ec = self.native_string_arg(ecode) if ecode is not None else 0
        jni.trace.append('--- getEncryptoKey(rid=%r, ecode=%r)' %
                         (request_id, 'null' if ecode is None else ecode))
        before = set(jni.handles)
        rc = self.call(fn, (jni.env, 0, rid, ec), timeout=timeout)
        if rc:
            ob = jni.handles.get(rc)
            if isinstance(ob, dict) and ob.get('kind') == 'bytearray':
                return bytes(ob['bytes'])
        for hnd in sorted(set(jni.handles) - before):
            ob = jni.handles[hnd]
            if isinstance(ob, dict) and ob.get('kind') == 'bytearray':
                return bytes(ob['bytes'])
        return None

    def get_ch_key(self, app_id, timeout=80_000_000):
        """Call the registered native getChKey(Context, byte[]) -> String.

        The Context is passed as an opaque handle; the observed native path makes
        no JNI callbacks through it. Returns the chKey string, or None if empty.
        """
        jni = self.jni
        if 'getChKey' not in jni.natives:
            raise RuntimeError('getChKey not registered')
        fn = jni.natives['getChKey'][1]
        if isinstance(app_id, str):
            app_id = bytes(app_id, 'latin1')
        ctx = self.new_context()
        arr = jni.new_handle({'kind': 'bytearray', 'bytes': bytes(app_id)})
        jni.trace.append('--- getChKey(appId=%r)' % app_id)
        before = set(jni.handles)
        rc = self.call(fn, (jni.env, 0, ctx, arr), timeout=timeout)
        if rc:
            ob = jni.handles.get(rc)
            if isinstance(ob, dict) and ob.get('kind') == 'string':
                return ob.get('value')
        for hnd in sorted(set(jni.handles) - before):
            ob = jni.handles[hnd]
            if isinstance(ob, dict) and ob.get('kind') == 'string':
                v = ob.get('value')
                if v:
                    return v
        return None

    @staticmethod
    def aes_gcm_encrypt_append_nonce(key, plaintext):
        """AesGcmUtil.encryptBytes2BytesAppendNonce (from the dex).

        AES/GCM/NoPadding, 12 random nonce bytes PREPENDED to the ciphertext,
        16-byte tag appended, no AAD (third argument null at the call site,
        ThingApiParams.getEncryptPostDataString).
        """
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import os as _os
        nonce = _os.urandom(12)
        blob = AESGCM(key).encrypt(nonce, plaintext, None)
        return nonce + blob

    @staticmethod
    def aes_gcm_decrypt_appended_nonce(key, blob):
        """Self-check inverse: first 12 bytes are the nonce."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return AESGCM(key).decrypt(bytes(blob[:12]), bytes(blob[12:]), None)


def load_assets(apk_path, names):
    z = zipfile.ZipFile(apk_path)
    out = {}
    for n in names:
        try:
            out[n] = z.read('assets/' + n)
        except KeyError:
            pass
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--sec', default=SEC_DEFAULT)
    ap.add_argument('--alg', default=ALG_DEFAULT)
    ap.add_argument('--apk', default=APK_DEFAULT)
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--trace', action='store_true')
    ap.add_argument('--calls', action='store_true')
    ap.add_argument('--watch', default='')
    ap.add_argument('--watch-write', default='')
    ap.add_argument('--trace-range', default='')
    ap.add_argument('--cert', default=CERT_DEFAULT)
    ap.add_argument('--package', default='com.tuya.smartlife')
    ap.add_argument('--sign', default=None)
    ap.add_argument('--probe-decode', action='store_true')
    ap.add_argument('--probe-rk', default=None)
    ap.add_argument('--init', nargs=2, metavar=('APPSECRET', 'APPID'),
                    default=None)
    ap.add_argument('--md', type=int, default=1)
    ap.add_argument('--getencryptokey', nargs=2, metavar=('REQUESTID', 'ECODE'),
                    default=None,
                    help='execute native getEncryptoKey; pass "-" for null ecode')
    ap.add_argument('--getchkey', default=None, metavar='APPID',
                    help='execute native getChKey(Context, appid bytes)')
    ap.add_argument('--enc-body', default=None, metavar='JSON',
                    help='encrypt a JSON body AES-GCM with the native key')
    ap.add_argument('--dec-body', default=None, metavar='B64',
                    help='self-check: decrypt an encrypted body back to JSON')
    args = ap.parse_args()

    assets = load_assets(args.apk, ['t_s.bmp', 't_s_daily.bmp', 'fixed_key.bmp', 'tecrkcehc_ext'])
    watch = []
    for x in args.watch.split(','):
        x = x.strip()
        if not x:
            continue
        if x.startswith('alg:'):
            watch.append(LIB_ALG_BASE + int(x[4:], 0))
        else:
            watch.append(LIB_SEC_BASE + int(x, 0))
    watch_write = [LIB_SEC_BASE + int(x, 0) for x in args.watch_write.split(',') if x.strip()]
    trace_range = None
    if args.trace_range:
        a, b = args.trace_range.split(',')
        trace_range = (int(a, 0), int(b, 0))
    cert_der = b''
    if os.path.exists(args.cert):
        cert_der = open(args.cert, 'rb').read()
    h = Harness(args.sec, args.alg, assets, trace=args.trace,
                trace_calls=args.calls, watch=watch,
                watch_write=watch_write, trace_range=trace_range,
                cert_der=cert_der,
                package_name=args.package)

    # JNI_OnLoad
    if 'JNI_OnLoad' not in h.sec.defined:
        print('JNI_OnLoad not exported')
        return 1
    jni_onload = h.sec.base + h.sec.defined['JNI_OnLoad']
    ret = h.call(jni_onload, (h.jni.vm, 0))
    print('JNI_OnLoad -> %#x' % ret)
    print('registered natives:')
    for name, (sig, fn) in sorted(getattr(h.jni, 'natives', {}).items()):
        print('  %-24s %s  fn=%#x' % (name, sig, fn))

    if args.init:
        rc0, out0 = h.command(0, args.init[0], args.init[1], md=args.md)
        print('cmd0 -> rc=%s cache=%s' % (rc0, h.cache_state()))
        init_done = (rc0 == 0 and h.cache_state() != 'empty')
    else:
        init_done = False

    key = None
    if args.getencryptokey:
        rid, ecode = args.getencryptokey
        if ecode == '-':
            ecode = None
        key = h.get_encrypto_key(rid, ecode)
        if key is None:
            print('getEncryptoKey -> NULL (init ran: %s)' % init_done)
            return 1
        print('getEncryptoKey -> %d bytes, hex=%s (ascii=%r)'
              % (len(key), key.hex(), key))
        try:
            k2 = h.get_encrypto_key(rid, ecode)
            print('  determinism check: %s' % ('same' if k2 == key else 'DIFFERS'))
        except Exception as exc:
            print('  determinism check failed: %r' % exc)

    if args.getchkey:
        ch = h.get_ch_key(args.getchkey.encode())
        print('getChKey(%r) -> %r' % (args.getchkey, ch))

    if args.enc_body:
        if key is None:
            print('--enc-body needs --getencryptokey RID ECODE (requestId seeds the key)')
            return 1
        blob = h.aes_gcm_encrypt_append_nonce(key, args.enc_body.encode())
        import base64
        b64 = base64.b64encode(blob).decode()
        print('enc-body -> base64 (%d bytes raw): %s' % (len(blob), b64))
        back = h.aes_gcm_decrypt_appended_nonce(key, blob)
        print('  self-check: %s' % ('round-trips' if back == args.enc_body.encode()
                                    else 'MISMATCH'))

    if args.dec_body:
        if key is None:
            print('--dec-body needs --getencryptokey RID ECODE')
            return 1
        import base64
        blob = base64.b64decode(args.dec_body)
        back = h.aes_gcm_decrypt_appended_nonce(key, blob)
        print('dec-body -> %r' % back.decode('utf-8', 'replace'))

    if args.probe_rk is not None:
        rc, v1, v2, cnt = h.probe_rk(args.probe_rk)
        print('read_keys_from_content rc=%s out1=%#x out2=%#x count=%d'
              % (rc, v1, v2, cnt))
        for line in h.log:
            print(' ', line)
        return 0

    if args.probe_decode:
        rc, text, obj = h.probe_decode()
        print('decode rc=%s (%d bytes)' % (rc, len(text)))
        print(repr(text))
        print('--- jni trace ---')
        for line in h.jni.trace:
            print(' ', line)
        print('--- stub log ---')
        for line in h.log:
            print(' ', line)
        return 0

    if args.sign is not None:
        if args.init and not init_done:
            rc0, out0 = h.command(0, args.init[0], args.init[1], md=args.md)
            print('cmd0 -> rc=%s cache=%s' % (rc0, h.cache_state()))
        rc, out = h.sign(args.sign, md=args.md)
        print('doCommandNative(cmd=1) -> rc=%s out=%r' % (rc, out))
        print('--- jni trace ---')
        for line in h.jni.trace:
            print(' ', line)
        if h.range_hits:
            runs = []
            for a in h.range_hits:
                if runs and runs[-1][1] == a:
                    runs[-1][1] = a + 4
                    runs[-1][2] += 1
                else:
                    runs.append([a, a + 4, 1])
            print('--- trace range (%d insns, %d runs) ---'
                  % (len(h.range_hits), len(runs)))
            for a, b, n in runs:
                print('  %#x - %#x  (%d)' % (a, b, n))
        if h.write_hits:
            print('--- watched writes (%d) ---' % len(h.write_hits))
            for addr, size, val, pc in h.write_hits[:80]:
                print('  [%#x] size=%d val=%#x pc=%s' % (addr, size, val, h.which(pc)))
        if h.watch_hits:
            print('--- watch hits ---')
            for addr, regs, lr in h.watch_hits:
                print('  %#x  w0=%#x x0=%#x x1=%#x x2=%#x x3=%#x lr=%#x'
                      % (addr, regs[0] & 0xffffffff, regs[0], regs[1], regs[2],
                         regs[3], lr))
        if args.calls:
            print('--- calls (%d, hookhits=%s, insns=%d) ---'
                  % (len(h.calls), getattr(h, 'hook_hits', 0), len(h.insn)))
            for src, dst in h.calls:
                print('  %#x  %s' % (src, h.which(src)))
                print('        -> %s' % h.which(dst))
        print('--- stub log ---')
        for line in h.log:
            print(' ', line)
        return 0

    if h.log:
        print('--- log (first 40) ---')
        for line in h.log[:40]:
            print(' ', line)
    return 0


if __name__ == '__main__':
    sys.exit(main())
