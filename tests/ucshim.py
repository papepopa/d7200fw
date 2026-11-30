"""Scratch: minimal ctypes wrapper over /usr/lib/libunicorn.so.2 (unicorn 2.x C API), exposing the
few calls tests/emutest.py needs with the same names as the official Python bindings."""
import ctypes as C

_lib = C.CDLL("libunicorn.so.2")
UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL = 1, 1 << 4, 1 << 2, 7
# uc_arm_reg values from /usr/include/unicorn/arm.h (unicorn 2.1)
UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP = 10, 11, 12
(UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
 UC_ARM_REG_R6, UC_ARM_REG_R7) = range(66, 74)

_CODE_CB = C.CFUNCTYPE(None, C.c_void_p, C.c_uint64, C.c_uint32, C.c_void_p)
_lib.uc_strerror.restype = C.c_char_p


def _ok(err, what):
    if err:
        raise RuntimeError(f"{what}: {_lib.uc_strerror(err).decode()}")


class Uc:
    def __init__(self, arch, mode):
        self._h = C.c_void_p()
        _ok(_lib.uc_open(arch, mode, C.byref(self._h)), "uc_open")
        self._keep = []

    def mem_map(self, addr, size, perms=UC_PROT_ALL):
        _ok(_lib.uc_mem_map(self._h, C.c_uint64(addr), C.c_size_t(size), C.c_uint32(perms)), "mem_map")

    def mem_write(self, addr, data):
        data = bytes(data)
        _ok(_lib.uc_mem_write(self._h, C.c_uint64(addr), data, C.c_size_t(len(data))), f"mem_write {addr:#x}")

    def mem_read(self, addr, size):
        buf = C.create_string_buffer(size)
        _ok(_lib.uc_mem_read(self._h, C.c_uint64(addr), buf, C.c_size_t(size)), f"mem_read {addr:#x}")
        return bytearray(buf.raw)

    def reg_write(self, reg, value):
        v = C.c_uint64(value & 0xFFFFFFFF)
        _ok(_lib.uc_reg_write(self._h, C.c_int(reg), C.byref(v)), "reg_write")

    def reg_read(self, reg):
        v = C.c_uint64(0)
        _ok(_lib.uc_reg_read(self._h, C.c_int(reg), C.byref(v)), "reg_read")
        return v.value & 0xFFFFFFFF

    def emu_start(self, begin, until, timeout=0, count=0):
        _ok(_lib.uc_emu_start(self._h, C.c_uint64(begin), C.c_uint64(until), C.c_uint64(timeout),
                              C.c_size_t(count)), f"emu_start {begin:#x}")

    def hook_add(self, htype, callback):
        assert htype == UC_HOOK_CODE
        cb = _CODE_CB(lambda uc, addr, size, ud: callback(self, addr, size, None))
        self._keep.append(cb)
        hh = C.c_size_t()
        _ok(_lib.uc_hook_add(self._h, C.byref(hh), C.c_int(htype), cb, C.c_void_p(0),
                             C.c_uint64(1), C.c_uint64(0)), "hook_add")
