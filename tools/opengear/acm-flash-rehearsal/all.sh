#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Everything, after testkits.sh and bases.sh: cases.out, scen-*.out, nand*.out. About an hour with 32 processors.
cd /srv/slc16/acm-flash
# (install: the trial is 1 to 771, the names of the volumes and the new ones 772 to 819, then the images, the settings, and the names at 6704 or so)
{ for i in $(seq 1 6) $(seq 252 262) 400 512 514 516 640 $(seq 764 821); do echo install $i $((i%2)); done
  for i in 776 778 788 790 800 802; do echo install $i 1; done; for i in 777 779 789 791 801 803; do echo install $i 0; done
  for i in 1271 2771 $(seq 3726 2 3734) 4771 $(seq 6455 2 6465) 6491 6571 6651 $(seq 6671 4 6693); do echo install $i $((i/2%2)); done
  for i in $(seq 6696 6720); do echo install $i 0; echo install $i 1; done
  for i in 0 $(seq 1 36); do echo update $i $((i%2)); done
  for i in 40 45 60 500 1500 2900 2950 2970; do echo update $i $((i/2%2)); done
  for i in $(seq 2976 3030); do echo update $i $((i%2)); done
  for i in $(seq 2996 3006); do echo update $i $(((i+1)%2)); done; } > list
for s in twice starts badsys badservice nonet table settings reset full remove factory newram noreserve rot account seq0; do bash scen.sh $s > scen-$s.out 2>&1 & done
./bbt.sh > bbt.out 2>&1 &
BITS=0 ./nand.sh > nand0.out 2>&1 &
BITS=20 ./nand.sh > nand20.out 2>&1 &
nice xargs -P 21 -L 1 bash cases.sh < list > cases.out 2>&1
wait
echo finished >> cases.out
