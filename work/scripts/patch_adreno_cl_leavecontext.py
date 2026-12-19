#!/usr/bin/env python3
"""Reorder clang::LeaveContext teardown in Adreno libadreno_compiler_cl.so (E031.48.01.00, arm64).

Stock code clears the thread-local ReplacementGlobalContext *before* deleting the
LLVMContext.  On the link error path (setjmp recovery inside cl_compiler_link_program)
modules are still owned by the context, their Function destructors call
llvm::getGlobalContext() -> LLVMAssert("ReplacementGlobalContext not set?") -> abort().
Patched order: delete the context while it is still installed, then clear the TLS slot.
"""
import hashlib, struct, sys

SHA_STOCK = "7094fb0d0f3a7e09ed259c4ea34b47a81ec45a0e1e57fa949cf03fdaeecc3909"
BASE = 0x1C16320  # vaddr == file offset in the R E segment
ORIG = bytes.fromhex(
    "681641f9" "480100b4" "e0031faa" "49f9b297"
    "741641f9" "d40000b4" "e00314aa" "7f1601f9"
    "48fab297" "e00314aa" "6ae60194")
CTX_DTOR, OP_DELETE, SET_GLOBAL_CTX, DONE = 0x8D4C60, 0x1C8FCF0, 0x8D4850, 0x1C1634C


def bl(pc, target):
    return 0x94000000 | (((target - pc) >> 2) & 0x3FFFFFF)


def cbz_x(pc, target, rt):
    return 0xB4000000 | ((((target - pc) >> 2) & 0x7FFFF) << 5) | rt


def build():
    ins = []
    pc = lambda: BASE + 4 * len(ins)
    ins.append(0xF9411674)                       # ldr  x20, [x19, #0x228]
    ins.append(cbz_x(pc(), DONE, 20))            # cbz  x20, done
    ins.append(0xF901167F)                       # str  xzr, [x19, #0x228]
    ins.append(0xAA1403E0)                       # mov  x0, x20
    ins.append(bl(pc(), CTX_DTOR))               # bl   LLVMContext::~LLVMContext
    ins.append(0xAA1403E0)                       # mov  x0, x20
    ins.append(bl(pc(), OP_DELETE))              # bl   operator delete
    ins.append(0xAA1F03E0)                       # mov  x0, xzr
    ins.append(bl(pc(), SET_GLOBAL_CTX))         # bl   setOurGlobalContext(nullptr)
    ins.append(0xD503201F)                       # nop
    ins.append(0xD503201F)                       # nop
    return b"".join(struct.pack("<I", i) for i in ins)


def main(src, dst):
    data = bytearray(open(src, "rb").read())
    if hashlib.sha256(data).hexdigest() != SHA_STOCK:
        sys.exit(f"unexpected input hash for {src}")
    if data[BASE:BASE + len(ORIG)] != ORIG:
        sys.exit("original instruction bytes not found")
    new = build()
    assert len(new) == len(ORIG)
    data[BASE:BASE + len(new)] = new
    open(dst, "wb").write(data)
    print("patched", dst, hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
