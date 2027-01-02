cd /srv/slc16/acm-flash; mkdir -p st; /srv/slc16/out-acm-acm/host/bin/arm-buildroot-linux-musleabihf-gcc -marm -static -Wl,-Ttext-segment=0x40000000 -o st/stubtest stubtest.c || exit 1
for i in $*; do python3 - $i <<'P'
import sys,struct
d=open(sys.argv[1],'rb').read(); at=struct.unpack('<I',d[4:8])[0]; k=d[at:at+0x300000]; o,n,l=struct.unpack('<III',k[0x7f4:0x800])
open('st/k','wb').write(k.ljust(0x300000,b'\0')); open('st/e','wb').write(k[o:o+n] if n else b'x'); print(sys.argv[1],'early at',hex(o),n,'to',hex(l))
P
qemu-arm -B 0x100000000 st/stubtest st/k st/e; echo "exit $?"; done
