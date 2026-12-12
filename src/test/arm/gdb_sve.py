from util import *

send_gdb('break breakpoint_sve')
expect_gdb('Breakpoint 1')
send_gdb('break breakpoint_sme')
expect_gdb('Breakpoint 2')
send_gdb('break breakpoint_done')
expect_gdb('Breakpoint 3')

send_gdb('c')
expect_gdb('Breakpoint 1')

send_gdb('p has_sme')
expect_gdb(r'= (\d+)')
has_sme = int(last_match().group(1))

def check_sve():
    # Bytes of the Z registers above the current vector length read as zero,
    # as do the corresponding bits of the predicates.
    send_gdb('p $svcr & 1')
    if has_sme:
        expect_gdb(r'= 0')
    else:
        expect_gdb(r'void')
    send_gdb('p/x $z0.b.u[0]')
    expect_gdb('= 0x1')
    send_gdb('p $z0.b.u[$vg * 8 - 1] == (unsigned char)($vg * 8)')
    expect_gdb('= 1')
    send_gdb('p/x $v0.b.u[15]')
    expect_gdb('= 0x10')
    send_gdb('p/x $p0[0]')
    expect_gdb('= 0xff')
    send_gdb('p/x $p0[$vg - 1]')
    expect_gdb('= 0xff')
    send_gdb('p/x $p1[0]')
    expect_gdb('= 0x0')
    send_gdb('p/x $p2[0]')
    expect_gdb('= 0x55')
    send_gdb('p/x $ffr[0]')
    expect_gdb('= 0xff')

check_sve()
# The debugger saves and restores all the registers around a call.
send_gdb('p (int)getpid() > 0')
expect_gdb('= 1')
check_sve()

send_gdb('c')
if has_sme:
    expect_gdb('Breakpoint 2')
    send_gdb('p $svcr & 3')
    expect_gdb('= 3')
    send_gdb('p $vg == $svg')
    expect_gdb('= 1')
    send_gdb('p/x $z0.b.u[0]')
    expect_gdb('= 0x0')
    send_gdb('p/x $z1.b.u[0]')
    expect_gdb('= 0x1')
    send_gdb('p $z1.b.u[$svg * 8 - 1] == (unsigned char)($svg * 8)')
    expect_gdb('= 1')
    send_gdb('p/x $p3[0]')
    expect_gdb('= 0x11')
    send_gdb('p/x $p3[$svg - 1]')
    expect_gdb('= 0x11')
    send_gdb('p/x $za[0][0]')
    expect_gdb('= 0x0')
    send_gdb('p/x $za[1][0]')
    expect_gdb('= 0x1')
    send_gdb('p $za[1][$svg * 8 - 1] == (unsigned char)($svg * 8)')
    expect_gdb('= 1')
    send_gdb('p (int)getpid() > 0')
    expect_gdb('= 1')
    send_gdb('p/x $z1.b.u[1]')
    expect_gdb('= 0x2')
    send_gdb('p/x $za[1][1]')
    expect_gdb('= 0x2')
    send_gdb('c')

expect_gdb('Breakpoint 3')
if has_sme:
    send_gdb('p $svcr & 3')
    expect_gdb('= 0')
    send_gdb('p/x $z1.b.u[0]')
    expect_gdb('= 0x0')

ok()
