#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# The rehearsal of a new image ($1, the build's output directory): the update's cuts and the scenarios of it, and the master key
# (key.sh), with a model of the SPI chip in every machine. go3.out ends with "finished"; spi.bad is there if that chip was ever
# changed without an order, or outside the key's two places.
cd /srv/slc16/acm-flash; rm -f spi.bad key-*.out; O=$1; export RAM=$1/images/rootfs.cpio.xz
{ ./testkits.sh $O && ./mkkey.sh && ./bases.sh; echo "kits rc $?"; sha256sum kitR/acm7000-flash.img; } > kits2.out 2>&1
{ for i in 0 $(seq 1 4 36) 40 45 500 1500 2900 2950 $(seq 2976 3 3030); do echo ./cases.sh update $i $((i%2)); done
  for s in twice badservice badsys settings starts factory newram; do echo ./scen.sh $s; done
  for s in life old stuck; do echo ./key.sh $s; done
  for s in presses reset port; do echo ./button.sh $s; done
  for s in setting folders; do echo ./port1.sh $s; done
  echo ./keep.sh ram; echo ./keep.sh lost; for n in $(seq 1 4 29); do echo ./keep.sh half $(seq $n 32 200); done
  echo ./usblog.sh
  echo ./key.sh crash c; echo ./key.sh crash b
  for n in 0 1 2 3 4 5 6 7 8; do for k in 1 2 3; do echo ./key.sh cut $n $k; done; done
  for n in $(seq 0 9); do for k in 1 2; do echo ./key.sh resetcut $n $k; done; done; } > list3
nice xargs -P 24 -I{} bash -c 'set -- {}; o=go3-$(echo "$*" | tr -dc "a-z0-9 " | tr " " "-").out; bash $* > $o 2>&1; cat $o' < list3 > go3.out 2>&1
grep -q "^keep half: ok: cut at [0-9]*, late: the settings are whole" go3.out || echo "BAD: keep half: no cut was late: keep.sh ops says how many writes there are" >> go3.out
[ ! -e spi.bad ] || { echo "BAD: the SPI chip:"; cat spi.bad; } >> go3.out
echo finished >> go3.out
