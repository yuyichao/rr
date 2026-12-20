from util import *

send_gdb('break before')
expect_gdb('Breakpoint 1')
send_gdb('break after')
expect_gdb('Breakpoint 2')
send_gdb('c')
expect_gdb('Breakpoint 1')

# Step through the buffered prctl, including the replay-assist trap
# in the rr page.
send_gdb('stepi 100000')
expect_gdb('Breakpoint 2')

send_gdb('c')
expect_gdb('exited normally')

ok()
