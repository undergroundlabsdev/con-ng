// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"con-ng/console/internal/audit"
	"con-ng/console/internal/cryptocfg"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/proxy"
	"con-ng/console/internal/systems"
	"con-ng/console/internal/usbport"
	"con-ng/console/internal/web"
)

// proxiedWanted keeps the file mark while a system reached through a TCP port of the unit is
// defined: root's half (console-sync) runs con-proxyd and con-proxydial while it is there.
func proxiedWanted(store *systems.Store, mark string, logf func(string, ...any)) {
	var mu sync.Mutex
	now := func() {
		mu.Lock()
		defer mu.Unlock()
		if !slices.ContainsFunc(store.Defs(), systems.Def.Proxied) {
			if err := os.Remove(mark); err != nil && !errors.Is(err, os.ErrNotExist) {
				logf("%v", err)
			}
		} else if err := os.WriteFile(mark, nil, 0o600); err != nil {
			logf("the systems' web pages and ports will not open: %v", err)
		}
	}
	store.OnChange(now)
	now()
}

// systemsPorts are the openings of the systems reached through a TCP port of the unit, by the
// programs whose sockets are in dir.
func systemsPorts(dir string, store *systems.Store, ws *web.Server, certs *certSource, live *cryptocfg.Live,
	record *audit.Audit, alert func(n int, label, text string), logf func(string, ...any)) *proxy.Manager {
	return &proxy.Manager{Dir: dir, Systems: store, Limits: proxy.SLC, Holds: ws.HoldsOpening,
		TLS:   func() (proxy.TLS, error) { return portsTLS(certs, live.Get()) },
		Audit: record.Event, Alert: alert, Logf: logf}
}

// portsTLS is the web UI's certificate and TLS settings, for the systems' ports.
func portsTLS(certs *certSource, c cryptocfg.Config) (proxy.TLS, error) {
	pair, err := certs.get(nil)
	if err != nil {
		return proxy.TLS{}, err
	}
	return tlsOf(pair, c)
}

func tlsOf(pair *tls.Certificate, c cryptocfg.Config) (proxy.TLS, error) {
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return proxy.TLS{}, fmt.Errorf("the web UI's key: %w", err)
	}
	var chain strings.Builder
	for _, der := range pair.Certificate {
		chain.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return proxy.TLS{Cert: chain.String(), Key: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
		Groups: c.Groups, AES128: slices.Contains(c.TLSCiphers, "AES-128-GCM"), TLS12: c.TLS12}, nil
}

// takenPorts says what of the unit itself has a TCP port, for the systems (systems.Store.Taken).
func takenPorts(ports *portcfg.Manager, usb *usbport.Manager, cfg config) func(n, port int) string {
	own := map[int]string{22: "the unit's own SSH", 80: "the web UI", 443: "the web UI"}
	if _, p, err := net.SplitHostPort(cfg.listen); err == nil {
		if at, err := strconv.Atoi(p); err == nil && at != 0 {
			own[at] = "the web UI"
		}
	}
	return func(n, port int) string {
		if what := own[port]; what != "" {
			return what
		}
		for m := 1; m <= ports.Count(); m++ {
			if c, _ := ports.Get(m); c.SSHAt(m) == port && port != 0 {
				return fmt.Sprintf("port %d", m)
			}
		}
		if usb != nil && usbport.SSHClash(usb.Defs(), n, port) != nil {
			return "a USB console"
		}
		return ""
	}
}
