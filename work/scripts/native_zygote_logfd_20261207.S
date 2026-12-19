// Keep the strict FD audit. Reconcile only an already-closed, ignored logdw
// socket whose Rust registry entry still claims it is live after native preload.
.text
.p2align 2
.global patch_entry
patch_entry:
 paciasp
 stp x29,x30,[sp,#-32]!
 stp x0,x8,[sp,#16]
 bl reconcile
 ldp x0,x8,[sp,#16]
 ldp x29,x30,[sp],#32
 b original_audit_tail

.global reconcile
reconcile:
 mov x7,x0
 ldr w9,[x7,#16]
 cmp w9,#128
 b.hi done
 mov w10,wzr
 mov x6,#560
 add x11,x7,#24
entry:
 cmp w10,w9
 b.hs done
 ldrb w12,[x11,#556]
 cbnz w12,next
 ldrb w12,[x11,#557]
 cmp w12,#3
 b.ne next
 ldr w12,[x11]
 cmp w12,#1
 b.ne next
 mov w12,wzr
 adr x14,log_path
scan:
 cmp w12,#534
 b.hi next
 mov w13,wzr
 add x15,x11,x12
compare:
 ldrb w16,[x15,x13]
 ldrb w17,[x14,x13]
 cmp w16,w17
 b.ne mismatch
 add w13,w13,#1
 cmp w13,#18
 b.lo compare
 ldr w0,[x11,#552]
 mov w1,#1
 mov x2,xzr
 mov w8,#25
 svc #0
 cmn x0,#9
 b.ne next
 // Closed in the kernel: remove this fixed-size, non-owning socket entry.
 sub w12,w9,w10
 sub w12,w12,#1
 mul x12,x12,x6
 add x13,x11,#560
 mov x14,x11
 cbz x12,removed
copy:
 ldrb w15,[x13],#1
 strb w15,[x14],#1
 subs x12,x12,#1
 b.ne copy
removed:
 sub w9,w9,#1
 str w9,[x7,#16]
 b entry
mismatch:
 add w12,w12,#1
 b scan
next:
 add w10,w10,#1
 add x11,x11,#560
 b entry
done:
 ret
log_path:
 .asciz "/dev/socket/logdw"
