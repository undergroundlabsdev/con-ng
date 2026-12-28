# SPDX-License-Identifier: GPL-2.0-only
# con-ng: the shell's prompt names the user and the unit, and shows where one is:
# admin@con-ng:~$  (# for root). The host name is the one the network settings give.
# At a login a line says where the commands are; "ssh UNIT COMMAND" does not come here.
if [ -n "${PS1:-}" ]; then
    PS1='\u@\h:\w\$ '
    [ ! -t 1 ] || echo "Commands: con-help"
fi
