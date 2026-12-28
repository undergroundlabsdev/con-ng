# Static routes

The unit can be told that a network is behind another gateway than the default one. The routes
are for the unit's own traffic (its page, SSH, defined systems, logs, mothership): con-ng
never forwards packets between its sockets.

## The setting

`network.json`, at the top, so that a version without it ignores the name and keeps the rest:

    "routes": [{"to": "198.51.100.0/24", "via": "192.0.2.254", "dev": "eth0"}]

At most 16. IPv4 or IPv6, by `to`. The socket is always said: a socket on DHCP has no network the
check could find the gateway in, and an IPv6 gateway is often link-local. One gateway for a
network; no metrics. The default route stays the socket's gateway field.

Refused: a network with address bits set, /0, loopback, link-local and multicast networks, a
network inside one a socket has a fixed address in, the same network twice, a gateway of the other
family or outside the socket's fixed network, a socket without that family.

A request that does not name `routes` (an older script) leaves them as they are; `[]` removes them.

## Applying

`con-consoled network-files` writes `routes`, one a line, `eth0 198.51.100.0/24 192.0.2.254`, only
when there are any. `/usr/lib/con-ng/net-routes` (the same file on both makes) brings the kernel to
it: what it added before and is no longer wanted goes, what is missing is added. It runs after every
change and undoing, and every 10 s while there are routes, since a DHCP lease may come later than
the change and a link taken down loses them. It touches no route it did not add (one that was there
already is not noted as its own), and no socket. A route that cannot be set twice in a row is logged
once, and again if it was set in between.

**The unit's own networks.** The check of the settings knows only fixed addresses. A route to a
network a lease gives, or into one, would cut the people there off, perhaps weeks after it was
confirmed (while the lease is away the kernel takes it, and it then goes before the socket's own). So
net-routes does not set such a route, takes one it had set away, and logs it once; the answer to
saving says it too (`note` in the web API, a line of con-net). It is not refused: a lease is not a
setting, and an unrelated change must not fail over it.

**Nothing missed, nothing orphaned.** A run is stored as "seen" only if the kernel's routes and the settings at its
end are those from before it judged them: a lease that comes meanwhile brings another run. The
record of the routes added here is written, whole and by a rename, before any is added; if it cannot be, or
the kernel's routes cannot be read, nothing is added. What is logged is logged after the lock is given back.

**Cost.** With the settings and the kernel's routes as the last run left them, a run starts no program: the
shell reads them from /proc and compares. Everything else is done only after a change, and once a
minute while a route fails. The SLC's DHCP client runs it too (hook con-ng-routes), at a lease and
at a renewal, where its script takes away every gateway route if the lease gives routes; in the
rescue copy in RAM, which has no console-sync, that is what sets them after a late lease.

Routes are part of the network settings, so the undoing of an unconfirmed change, the backup, a
restore on either make and the SLC's rescue copy in RAM (S39ramnet) cover them.

## A fault this had to mend

BusyBox's `ip -6 route flush dev X proto ra` ignores `proto ra` and removes every IPv6 route
of the socket, the connected network's and the gateway's too. Both makes ran it where router
advertisements are not taken, so a fixed IPv6 address lost its gateway. `net-routes flush-ra X`
removes only what an advertisement gave (RTF_ADDRCONF in /proc/net/ipv6_route).

## Where

The page: Settings, Network, tab Routes. The SLC's `con-net route NETWORK GATEWAY eth0|eth1` and
`con-net route NETWORK off`; the same command on the Opengear.
