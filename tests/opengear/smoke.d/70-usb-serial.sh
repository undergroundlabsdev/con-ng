# USB consoles: exactly the drivers of the spec, as modules, no generic one and no console on them;
# modprobe finds each by an adapter's own ID; and what loads them is there.
got=$(grep -E '^CONFIG_USB_(ACM|SERIAL)[A-Z0-9_]*=' "$out/build/linux-custom/.config" | LC_ALL=C sort | tr '\n' ' ')
if [ "$got" = "CONFIG_USB_ACM=m CONFIG_USB_SERIAL=m CONFIG_USB_SERIAL_CH341=m CONFIG_USB_SERIAL_CP210X=m CONFIG_USB_SERIAL_FTDI_SIO=m CONFIG_USB_SERIAL_PL2303=m " ]
then ok "the USB serial drivers are the five"; else fail "the USB serial drivers: $got"; fi
got=$(find "$target/lib/modules" \( -path '*/usb/serial/*' -o -path '*/usb/class/*' \) -name '*.ko*' | sed 's|.*/||' | LC_ALL=C sort | tr '\n' ' ')
if [ "$got" = "cdc-acm.ko.xz ch341.ko.xz cp210x.ko.xz ftdi_sio.ko.xz pl2303.ko.xz usbserial.ko.xz " ]
then ok "their modules, compressed"; else fail "the USB serial modules: $got"; fi
# Cisco, MCP2221 (class CDC-ACM), CP2102N, FT232R, FT4232H, PL2303, PL2303GC, CH340
bad=
for w in "cdc_acm usb:v05A6p0009d0000dc02dsc00dp00ic02isc02ip01in00" "cdc_acm usb:v04D8p00DDd0100dcEFdsc02dp01ic02isc02ip01in00" \
    "cp210x usb:v10C4pEA60d0100dc00dsc00dp00icFFisc00ip00in00" "ftdi_sio usb:v0403p6001d0600dc00dsc00dp00icFFiscFFipFFin00" \
    "ftdi_sio usb:v0403p6011d0800dc00dsc00dp00icFFiscFFipFFin03" "pl2303 usb:v067Bp2303d0300dc00dsc00dp00icFFisc00ip00in00" \
    "pl2303 usb:v067Bp23A3d0605dc00dsc00dp00icFFisc00ip00in00" "ch341 usb:v1A86p7523d0264dcFFdsc00dp00icFFisc01ip02in00"; do
    m=
    while read -r _ p n; do
        # shellcheck disable=SC2254 # the file's patterns are patterns
        case "${w#* }" in $p) m="$m $n" ;; esac
    done <<A
$(grep '^alias usb:' "$target"/lib/modules/*/modules.alias)
A
    [ "$m" = " ${w%% *}" ] || bad="$bad ${w%% *}($m)"
done
if [ -z "$bad" ]; then ok "an adapter's ID finds its driver"; else fail "IDs that find no driver, or another:$bad"; fi
if [ -s "$target/usr/lib/con-ng/usb-serial" ] && grep -q '^    usb_serial$' "$target/usr/lib/con-ng/console-sync"; then ok "console-sync loads them"
else fail "no usb-serial for console-sync"; fi
