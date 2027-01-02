// SPDX-License-Identifier: GPL-2.0-only

// Package web is the console service's web UI: a login, the list of ports, and a terminal
// on a port.
package web

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/answers"
	"con-ng/console/internal/assets"
	"con-ng/console/internal/audit"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/connlimit"
	"con-ng/console/internal/cryptocfg"
	"con-ng/console/internal/devices"
	"con-ng/console/internal/guard"
	"con-ng/console/internal/heldbody"
	"con-ng/console/internal/hub"
	"con-ng/console/internal/joined"
	"con-ng/console/internal/lowram"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/mship/srckey"
	"con-ng/console/internal/mupdate"
	"con-ng/console/internal/notice"
	"con-ng/console/internal/offbox"
	"con-ng/console/internal/portcfg"
	"con-ng/console/internal/portops"
	"con-ng/console/internal/portset"
	"con-ng/console/internal/power"
	"con-ng/console/internal/proxy"
	"con-ng/console/internal/recovery"
	"con-ng/console/internal/screens"
	"con-ng/console/internal/snapshot"
	"con-ng/console/internal/snmptrap"
	"con-ng/console/internal/supply"
	"con-ng/console/internal/sysport"
	"con-ng/console/internal/systems"
	"con-ng/console/internal/sysupdate"
	"con-ng/console/internal/ups"
	"con-ng/console/internal/usbport"
	"con-ng/console/internal/webterm"
	"con-ng/console/internal/webterm/screen"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// The gzip copies beside the static files (assets.Stale; TestStaticGzipCopies).
//go:generate go run ../../tools/gzassets static

// static is the page's files: static/ under /static/, the terminal's (webterm) under
// /static/term/. The pages name each with its version ({{.Assets}}, render).
var static = assets.New(assets.Mount{Prefix: "/static/", FS: mustSub(staticFS, "static")},
	assets.Mount{Prefix: webterm.Prefix, FS: webterm.Files()})

func mustSub(fsys fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		panic(err) // the folder is embedded above
	}
	return sub
}

var templates = template.Must(template.ParseFS(templateFS, "templates/*.html"))

// The session cookie. The "__Host-" prefix makes browsers accept it only over TLS, only
// for this exact host, and only with Path=/.
const cookieName = "__Host-con-ng"

// AllOffers is what the SLC offers, sorted: the capabilities the page's data-needs marks
// name. A unit with fewer features (the Opengear) lists only its own in Server.Offers.
// No mark uses con-crypto (the command that puts the crypto defaults back) nor fips (the web
// UI's TLS is Go's in FIPS mode) now; a "!name" mark is the wording for a unit without it. mship-systems: the unit
// offers its defined systems to a mothership (its mothership socket has them), so the setting
// for that can be set; the service leaves it out of its Offers while it does not. panel: the
// unit has the SLC's front panel (its settings, and the banner of what it is doing).
// power: Settings › Restart and reset restarts the unit and shuts it down.
// port-syslog: a port's output can go to the syslog server. snmp-traps: it sends SNMP traps.
// neighbours: it hears LLDP and CDP and can send them; a unit with too little memory for that
// (lowram) has neighbours-send in its place, which is no name of this list (see offers).
// ldap: the login servers can be an LDAP directory, and one administrator can always log in with the
// unit's own password; taken out of the list where the image has no LDAP (see offers).
// telnet: a defined system can be reached by Telnet too ("!telnet": the client was left out of
// this unit's software, which has too little memory for it).
// ups: it follows a UPS at a NUT server.
// usb-consoles: it has USB, and serves USB serial adapters as ports.
// proxy: systems can be reached through a TCP port of the unit (web pages, TLS, TCP).
var AllOffers = []string{"aaa", "accept-ra", "alerts", "backup", "bank", "con-crypto", "crypto", "devices",
	"dhcp-server", "dhcp-server-eth1", "doas", "findspeed", "fips", "fpga", "ldap", "logcard", "mothership", "mship-systems",
	"neighbours", "network", "offbox-backup", "panel", "password-policy", "port-syslog", "power", "proxy", "recovery-tftp", "snapshots", "snmp-traps", "systems", "telnet", "temperature", "update", "ups", "usb-consoles"}

// OfferErase is the offer of a unit that has an Erase button in the front panel's place: the page's words
// are the button's, and of the panel's settings there is the factory reset alone.
const OfferErase = "erase-button"

// OfferPort1 is the offer of a unit whose port 1 can be made its own console (package port1).
const OfferPort1 = "port1-console"

// OfferUpdateImage is the offer of a unit whose update is one image, as the IM4248's page calls it;
// OfferUpdateCopies: its flash has two copies of con-ng, and the one that does not run is written (the
// ACM7000). Both are in the place of "update".
const (
	OfferUpdateImage  = "update-image"
	OfferUpdateCopies = "update-copies"
)

// UpdateOffers is offers for an ACM7000 that runs from volume n of its flash; 0: from RAM, where there is
// nothing to update, and no volume to tell.
func UpdateOffers(offers []string, n int) []string {
	offers = NotOffered(offers, "update")
	if n == 0 {
		return NotOffered(offers, "bank")
	}
	return append(offers, OfferUpdateImage, OfferUpdateCopies)
}

// OfferLogDrive is the offer of a unit whose log card is a USB drive, called the log drive in the page's words.
const OfferLogDrive = "log-drive"

func (s *Server) logDrive() bool { return slices.Contains(s.Offers, OfferLogDrive) }

// NotOffered is offers without name.
func NotOffered(offers []string, name string) []string {
	return slices.DeleteFunc(slices.Clone(offers), func(o string) bool { return o == name })
}

// Server holds what the pages work on.
type Server struct {
	hashing atomic.Int32 // the password checks under way (hashSlot)
	tested  ldapTested   // the last test of an LDAP setting that went well

	// Port1 is the setting of port 1 as the unit's own console; nil: the unit has none.
	Port1 *Port1

	// JoinedFiles is where the joined network sockets' state is read (the unit's own unless set).
	JoinedFiles joined.Files

	// Offers is what this unit offers, for the page to hide the rest. nil means everything
	// (AllOffers), so every Server built without it behaves as before; only an explicitly
	// empty, non-nil list means "offers nothing".
	Offers   []string
	Hubs     *portset.Set     // the ports by number: the serial ports, then the defined systems
	Ports    *portcfg.Manager // the serial ports' names and settings, one per serial port
	Host     string           // the unit's host name, for the page's header
	Users    *auth.Store
	Sessions *auth.Sessions
	Limiter  *auth.Limiter
	// NetDir holds the network settings, the login notice and, while the unit is enrolled,
	// con-uplink's mothership.json (the service's state directory); NetTrial is the file root keeps a change on trial in ("ID DEADLINE").
	NetDir, NetTrial string
	// CryptoFailed is the file console-sync says in why the SSH servers do not have the crypto
	// choice; there only while that is so.
	CryptoFailed string
	NetGood      string     // root's copy of the confirmed network settings (none: the defaults)
	netMu        sync.Mutex // one change of the network settings at a time
	// Addresses are a socket's addresses now, "10.1.2.3/24" (tests); nil: the kernel's.
	Addresses func(dev string) []string
	// NeighboursFile is where con-neighbours says who it heard ("": neighfile.Path), and
	// MemInfo the file the unit's memory is read from ("": /proc/meminfo).
	NeighboursFile, MemInfo string
	// Audit is the record of who did what (nil: none); AuditPath is its file, for reading.
	Audit     *audit.Audit
	AuditPath string
	// Restart makes the service start again (after a settings restore); nil: nothing.
	Restart  func()
	restored atomic.Bool // the settings were, and the service is about to start again (freeze)
	// LoggedIn, if set, is told the context of each request that comes with a login that
	// holds (the listener keeps such a request's connection: connlimit).
	LoggedIn func(ctx context.Context)
	// WasLoggedIn, if set, says whether LoggedIn was told of a request's connection before
	// (connlimit.Kept): the pages' files are asked for without the proof of the login.
	WasLoggedIn func(ctx context.Context) bool
	Guard       guard.Guard // of the login's cookie; its zero value is ready (guard.go)
	guardOnce   sync.Once
	// Checking, if set, is told the context of a login whose password is about to be
	// checked, and with what it returns that this is over (connlimit.Hold).
	Checking func(ctx context.Context) (done func())
	// Offered, if set, is what the TLS client of a request's connection offered, nil if that is
	// not known (the Crypto panel's guard: putCrypto).
	Offered func(ctx context.Context) *cryptocfg.Offer
	// SysRoot is where the status line reads the system's files ("": /); LogDir the port
	// logs' storage (the log card), "" for Ports' own (Ports.LogDir).
	SysRoot, LogDir string
	// Supplies gives the power supplies' state for the status line; nil, or a nil answer:
	// the unit has no such status and /api/status leaves it out.
	Supplies func() *supply.Status
	// Checker decides logins with the outside password check (TACACS+ or RADIUS); nil:
	// the unit's own passwords only.
	Checker *aaa.Checker
	// Traps sends the unit's events as SNMP traps; nil: the unit does not.
	Traps *snmptrap.Sender
	// Crypto is the unit's choice of cryptography (the Crypto panel).
	Crypto *cryptocfg.Live
	// RecoveryFile is the recovery TFTP store's setting (recovery.json; "": the unit has
	// none, and the routes say so) and RecoveryStore its files. recoveryMu makes each
	// change of the setting one step.
	RecoveryFile  string
	RecoveryStore *recovery.Store
	recoveryMu    sync.Mutex
	// SpeedWait is how long Find speed listens at each speed (0: a second).
	SpeedWait time.Duration
	// UplinkStatus is the status file con-uplink writes ("": DefaultUplinkStatus).
	UplinkStatus string
	// Uplink is con-uplink, run for a join, a leave and the "over the Internet" setting
	// ("": /usr/bin/con-uplink); uplinkMu lets one of those run at a time.
	Uplink   string
	uplinkMu sync.Mutex
	// UplinkAccount is con-uplink's own account; nil: it has this service's.
	UplinkAccount *UplinkAccount
	// MothershipUsers keeps the users that mothership gives the unit; nil: there are none, and no
	// switch for them.
	MothershipUsers MothershipUsers
	// UplinkSocket is con-uplink's socket, through which a port's tags are set on the
	// primary ("": DefaultUplinkSocket); tagAskMu lets one such request go at
	// a time; tagCache keeps the tags last read.
	UplinkSocket string
	tagAskMu     sync.Mutex
	tagCache     tagCache
	// Recheck is how often an open terminal checks that its login still holds (the user
	// still there, the password not changed since); 0 means 10 seconds.
	Recheck time.Duration
	// Systems is the defined systems (Settings › Systems); nil: none, and their routes say
	// so. FetchHostKey fetches a system's host key as its connection would negotiate it,
	// "TYPE BASE64" (sysport's, through the outbound client; nil: keys cannot be fetched);
	// keys keeps the keys fetched until one is accepted. systemsMu makes each change of
	// the definitions one step: what it checks is still so when it changes them.
	Systems      *systems.Store
	FetchHostKey func(ctx context.Context, d systems.Def) (string, error)
	// ProbeSystem asks a system what it offers (nil: sysport.Probe); TestLogin logs in to
	// system n once through the connection's path (sysport's; nil: not here).
	ProbeSystem func(ctx context.Context, host string, port int) (sysport.Offer, error)
	TestLogin   func(ctx context.Context, n int) sysport.LoginResult
	// LogHeld says whether a system's log may hold a former system's sessions (one removed
	// whose log could not be set aside: sysport's): it is then served by no route. nil: none.
	LogHeld func(n int) bool
	// LoginRefused says whether a system is held after a refused login (nothing tried until
	// an administrator's test works, or its credentials or address change), and since when
	// (sysport's). nil: none is.
	LoginRefused func(n int) (time.Time, bool)
	// KeyChanged says whether a system showed another host key than the accepted one when it
	// was last connected to, and since when. nil: none is known to have.
	KeyChanged func(n int) (time.Time, bool)
	// LogStopped says why a system's log keeps nothing now ("for today at 09:15 UTC: more than
	// 128 MiB came"; "": it does), sysport's. nil: none is stopped.
	LogStopped func(n int) string
	keys       keyCache
	systemsMu  sync.Mutex
	// Screens is the systems' screens that are open (package screens; nil: none can be); looks
	// keeps what the devices offered last, until it is accepted.
	Screens *screens.Manager
	looks   lookCache
	// Viewers are the kinds of screen that the program has a viewer for (nil: package screen's).
	Viewers []string
	// USB is the USB consoles (nil: a unit without USB: no routes, no such ports).
	USB *usbport.Manager
	// Proxy is who has a system's TCP port open (nil: the unit has none of this; its routes say
	// so); certs keeps what the devices showed until an administrator accepts it.
	Proxy *proxy.Manager
	certs certCache
	// Snapshots keeps what a port showed around an alert (nil: none are kept); automationMu makes
	// a change of their setting one step.
	Snapshots    *snapshot.Keeper
	automationMu sync.Mutex
	// UPS follows the UPSes at NUT servers (nil: the routes say there is none); upsMu makes a change of
	// their setting one step.
	UPS   *ups.Manager
	upsMu sync.Mutex
	// Offbox sends copies of the settings to a server (nil: the routes say there is none).
	Offbox *offbox.Runner
	// Update writes the bank not running and restarts into it (nil: the routes say there is
	// none); updating is what is being written, or how the last one went.
	Update   Updater
	updating sysupdate.Place
	// FromMothership is the unit's updates from its mothership, which go through Updating too;
	// nil: none.
	FromMothership *mupdate.Unit
	// PowerRun is root's run-time folder, for the restart and the shutdown ("": /run/con-ng);
	// power asks for them (Power).
	PowerRun  string
	power     *power.Unit
	powerOnce sync.Once

	managerSaving atomic.Int32 // managers' port saves in hand (managerSaves)

	// bodies and forms bound what is held of requests' bodies: of those logged in, and of
	// the login form.
	bodies, forms heldbody.Pool
	answers       answers.Sender
	// PanelStatus is where the front panel says what it is doing ("": DefaultPanelStatus).
	PanelStatus string
	changes     auth.ChangeRate  // of the own password
	now         func() time.Time // the time (nil: time.Now); tests give their own
}

// Handler returns the whole web UI.
func (s *Server) Handler() http.Handler {
	s.bodies.Total, s.bodies.Share = bodiesAll, bodiesOne
	s.forms.Total, s.forms.Share, s.forms.Yields = formsAll, formsOne, true
	mux := http.NewServeMux()
	mux.Handle("GET /static/", static)
	mux.Handle("GET "+screen.Prefix, screen.Files())
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /password", s.loggedIn(s.passwordPage))
	mux.HandleFunc("POST /password", s.loggedIn(s.changePassword))
	mux.HandleFunc("GET /{$}", s.page(s.ports))
	mux.HandleFunc("GET /port/{n}", s.page(s.terminal))
	mux.HandleFunc("GET /api/ports", s.api(s.portsJSON))
	mux.HandleFunc("PUT /api/ports/{n}", s.api(s.putPort))
	mux.HandleFunc("GET /api/me", s.api(s.me))
	mux.HandleFunc("POST /api/ticket", s.ticket)
	mux.HandleFunc("POST /api/ports/{n}/sessions/{id}/disconnect", s.api(s.manage(s.disconnect)))
	mux.HandleFunc("POST /api/ports/{n}/findspeed", s.api(s.manageLong(s.serialOnly(s.findSpeed))))
	mux.HandleFunc("POST /api/ports/{n}/alerts/ack", s.api(s.manage(s.ackAlerts)))
	mux.HandleFunc("POST /api/ports/{n}/tags", s.api(s.ifEnrolled(s.manageLong(s.serialOnly(s.notUSB(s.setPortTags))))))
	mux.HandleFunc("GET /api/tags", s.api(s.getTags))
	mux.HandleFunc("GET /api/devices", s.api(func(w http.ResponseWriter, r *http.Request, _ string) {
		writeJSON(w, http.StatusOK, devices.Types)
	}))
	mux.HandleFunc("GET /api/ports/{n}/logs", s.api(s.logDays))
	mux.HandleFunc("GET /api/ports/{n}/logs/{day}", s.api(s.logDay))
	mux.HandleFunc("GET /api/snapshots", s.api(s.withSnapshots(s.listSnapshots)))
	mux.HandleFunc("GET /api/ports/{n}/snapshots/{id}", s.api(s.withSnapshots(s.getSnapshot)))
	mux.HandleFunc("DELETE /api/ports/{n}/snapshots/{id}", s.api(s.manage(s.withSnapshots(s.deleteSnapshot))))
	mux.HandleFunc("GET /api/automation", s.api(s.admin(s.withSnapshots(s.getAutomation))))
	mux.HandleFunc("PUT /api/automation", s.api(s.admin(s.withSnapshots(s.putAutomation))))
	mux.HandleFunc("GET /api/network", s.api(s.admin(s.getNetwork)))
	mux.HandleFunc("GET /api/neighbours", s.api(s.admin(s.getNeighbours)))
	mux.HandleFunc("PUT /api/network", s.api(s.admin(s.putNetwork)))
	mux.HandleFunc("POST /api/network/confirm", s.api(s.admin(s.confirmNetwork)))
	mux.HandleFunc("POST /api/network/router", s.api(s.admin(s.learnRouter)))
	mux.HandleFunc("GET /api/mothership", s.api(s.admin(s.getMothership)))
	mux.HandleFunc("POST /api/mothership/join", s.api(s.adminLong(s.joinMothership)))
	mux.HandleFunc("POST /api/mothership/leave", s.api(s.adminLong(s.leaveMothership)))
	mux.HandleFunc("POST /api/mothership/internet", s.api(s.adminLong(s.mothershipInternet)))
	mux.HandleFunc("GET /api/mothership/policy", s.api(s.admin(s.getMothershipPolicy)))
	mux.HandleFunc("PUT /api/mothership/policy", s.api(s.admin(s.putMothershipPolicy)))
	mux.HandleFunc("PUT /api/mothership/systems", s.api(s.admin(s.putMothershipSystems)))
	mux.HandleFunc("PUT /api/mothership/users", s.api(s.adminLong(s.putMothershipUsers)))
	for _, w := range mpolicy.Switches {
		mux.HandleFunc("PUT /api/mothership/"+w.Key, s.api(s.admin(s.putMothershipSwitch(w))))
	}
	mux.HandleFunc("PUT /api/mothership/take-updates", s.api(s.admin(s.putMothershipUpdates)))
	mux.HandleFunc("GET /api/audit", s.api(s.admin(s.readAudit)))
	mux.HandleFunc("GET /api/status", s.api(s.status))
	mux.HandleFunc("GET /api/panel", s.api(s.admin(s.getPanel)))
	mux.HandleFunc("PUT /api/panel", s.api(s.admin(s.putPanel)))
	mux.HandleFunc("GET /api/port1", s.api(s.admin(s.withPort1(s.getPort1))))
	mux.HandleFunc("PUT /api/port1", s.api(s.admin(s.withPort1(s.putPort1))))
	mux.HandleFunc("GET /api/power", s.api(s.admin(s.getPower)))
	mux.HandleFunc("POST /api/power", s.api(s.admin(s.postPower)))
	mux.HandleFunc("POST /api/power/hold", s.api(s.admin(s.holdStart)))
	mux.HandleFunc("GET /api/panel/event", s.api(s.panelEvent))
	mux.HandleFunc("GET /api/settings/backup", s.api(s.admin(s.backupSettings)))
	mux.HandleFunc("POST /api/settings/restore", s.api(s.admin(s.restoreSettings)))
	mux.HandleFunc("GET /api/notice", s.api(s.admin(s.getNotice)))
	mux.HandleFunc("PUT /api/notice", s.api(s.admin(s.putNotice)))
	mux.HandleFunc("GET /api/aaa", s.api(s.admin(s.getAAA)))
	mux.HandleFunc("PUT /api/aaa", s.api(s.admin(s.putAAA)))
	mux.HandleFunc("POST /api/aaa/test", s.api(s.adminLong(s.testAAA)))
	mux.HandleFunc("GET /api/aaa/ldap", s.api(s.admin(s.withDirectory(s.getLDAP))))
	mux.HandleFunc("POST /api/aaa/ldap", s.api(s.admin(s.withDirectory(s.postLDAP))))
	mux.HandleFunc("POST /api/aaa/request", s.api(s.admin(s.aaaRequest)))
	mux.HandleFunc("PUT /api/aaa/cert", s.api(s.admin(s.aaaCert)))
	mux.HandleFunc("PUT /api/aaa/ca", s.api(s.admin(s.aaaCA)))
	mux.HandleFunc("GET /api/snmp", s.api(s.admin(s.withTraps(s.getSNMP))))
	mux.HandleFunc("PUT /api/snmp", s.api(s.admin(s.withTraps(s.putSNMP))))
	mux.HandleFunc("POST /api/snmp/test", s.api(s.adminLong(s.withTraps(s.testSNMP))))
	mux.HandleFunc("GET /api/crypto", s.api(s.admin(s.getCrypto)))
	mux.HandleFunc("PUT /api/crypto", s.api(s.admin(s.putCrypto)))
	mux.HandleFunc("GET /api/recovery", s.api(s.admin(s.withRecovery(s.getRecovery))))
	mux.HandleFunc("PUT /api/recovery", s.api(s.admin(s.withRecovery(s.putRecovery))))
	mux.HandleFunc("PUT /api/recovery/sftp-password", s.api(s.adminLong(s.withRecovery(s.putRecoveryPassword))))
	mux.HandleFunc("PUT /api/recovery/sftp-keys", s.api(s.admin(s.withRecovery(s.putRecoveryKeys))))
	mux.HandleFunc("GET /api/recovery/files", s.api(s.admin(s.withRecovery(s.listRecoveryFiles))))
	mux.HandleFunc("POST /api/recovery/files", s.api(s.adminLong(s.withRecovery(s.postRecoveryFile))))
	mux.HandleFunc("GET /api/recovery/files/{name}", s.api(s.admin(s.withRecovery(s.getRecoveryFile))))
	mux.HandleFunc("DELETE /api/recovery/files/{name}", s.api(s.admin(s.withRecovery(s.deleteRecoveryFile))))
	mux.HandleFunc("GET /api/backup/offbox", s.api(s.admin(s.withOffbox(s.getOffbox))))
	mux.HandleFunc("PUT /api/backup/offbox", s.api(s.admin(s.withOffbox(s.putOffbox))))
	mux.HandleFunc("PUT /api/backup/offbox/password", s.api(s.admin(s.withOffbox(s.putOffboxPassword))))
	mux.HandleFunc("POST /api/backup/offbox/key", s.api(s.admin(s.withOffbox(s.makeOffboxKey))))
	mux.HandleFunc("DELETE /api/backup/offbox/key", s.api(s.admin(s.withOffbox(s.removeOffboxKey))))
	mux.HandleFunc("POST /api/backup/offbox/hostkey", s.api(s.adminLong(s.withOffbox(s.fetchOffboxHostKey))))
	mux.HandleFunc("POST /api/backup/offbox/run", s.api(s.admin(s.withOffbox(s.runOffbox))))
	mux.HandleFunc("GET /api/ups", s.api(s.admin(s.withUPS(s.getUPS))))
	mux.HandleFunc("PUT /api/ups", s.api(s.admin(s.withUPS(s.putUPS))))
	mux.HandleFunc("PUT /api/ups/{n}/password", s.api(s.admin(s.withUPS(s.putUPSPassword))))
	mux.HandleFunc("POST /api/ups/{n}/test", s.api(s.adminLong(s.withUPS(s.testUPS))))
	mux.HandleFunc("POST /api/ups/{n}/accept", s.api(s.admin(s.withUPS(s.acceptUPS))))
	mux.HandleFunc("POST /api/ups/shutdown/stop", s.api(s.admin(s.withUPS(s.stopUPS))))
	mux.HandleFunc("POST /api/ups/shutdown/allow", s.api(s.admin(s.withUPS(s.allowUPS))))
	mux.HandleFunc("GET /api/update", s.api(s.admin(s.withUpdate(s.getUpdate))))
	mux.HandleFunc("GET /api/update/back", s.api(s.admin(s.withUpdate(s.getUpdateBack))))
	mux.HandleFunc("PUT /api/update/{kind}", s.api(s.adminLong(s.withUpdate(s.putUpdate))))
	mux.HandleFunc("GET /api/update/image", s.api(s.admin(s.withUpdate(s.getUpdateImage))))
	mux.HandleFunc("POST /api/update/image/write", s.api(s.adminLong(s.withUpdate(s.startUpdateImage))))
	mux.HandleFunc("DELETE /api/update/mothership", s.api(s.admin(s.withUpdate(s.dropMothershipUpdate))))
	mux.HandleFunc("POST /api/update/restart", s.api(s.adminLong(s.withUpdate(s.restartUpdate))))
	mux.HandleFunc("GET /api/password-policy", s.api(s.admin(s.getPolicy)))
	mux.HandleFunc("PUT /api/password-policy", s.api(s.admin(s.putPolicy)))
	mux.HandleFunc("GET /api/ssh", s.api(s.admin(s.getSSH)))
	mux.HandleFunc("PUT /api/ssh", s.api(s.admin(s.putSSH)))
	mux.HandleFunc("GET /api/users", s.api(s.admin(s.listUsers)))
	mux.HandleFunc("POST /api/users", s.api(s.adminLong(s.createUser)))
	mux.HandleFunc("PUT /api/users/{name}", s.api(s.adminLong(s.changeUser)))
	mux.HandleFunc("DELETE /api/users/{name}", s.api(s.admin(s.deleteUser)))
	mux.HandleFunc("GET /api/systems", s.api(s.admin(s.withSystems(s.listSystems))))
	mux.HandleFunc("GET /api/systems/catalogue", s.api(s.admin(s.systemsCatalogue)))
	mux.HandleFunc("POST /api/systems", s.api(s.admin(s.withSystems(s.createSystem))))
	mux.HandleFunc("PUT /api/systems/{n}", s.api(s.admin(s.withSystems(s.changeSystem))))
	mux.HandleFunc("DELETE /api/systems/{n}", s.api(s.admin(s.withSystems(s.removeSystem))))
	mux.HandleFunc("PUT /api/systems/{n}/secret", s.api(s.admin(s.withSystems(s.setSystemSecret))))
	mux.HandleFunc("POST /api/systems/{n}/hostkey/fetch", s.api(s.adminLong(s.withSystems(s.fetchHostKey))))
	mux.HandleFunc("POST /api/systems/{n}/hostkey/accept", s.api(s.adminLong(s.withSystems(s.acceptHostKey))))
	mux.HandleFunc("POST /api/systems/{n}/cert/fetch", s.api(s.adminLong(s.withSystems(s.withProxy(s.fetchCert)))))
	mux.HandleFunc("POST /api/systems/{n}/cert/accept", s.api(s.adminLong(s.withSystems(s.withProxy(s.acceptCert)))))
	mux.HandleFunc("GET /open/{n}", s.page(s.openPage))
	mux.HandleFunc("GET /api/ports/{n}/open", s.api(s.withProxy(s.openable(s.getOpen))))
	mux.HandleFunc("POST /api/ports/{n}/open", s.api(s.withProxy(s.openable(s.postOpen))))
	mux.HandleFunc("DELETE /api/ports/{n}/open", s.api(s.withProxy(s.openable(s.deleteOpen))))
	mux.HandleFunc("POST /api/ports/{n}/open/allow", s.api(s.withProxy(s.openable(s.allowOpen))))
	mux.HandleFunc("POST /api/systems/{n}/connect", s.api(s.adminLong(s.withSystems(s.connectSystem))))
	mux.HandleFunc("POST /api/systems/{n}/test", s.api(s.adminLong(s.withSystems(s.testSystem))))
	mux.HandleFunc("GET /api/usb-consoles", s.api(s.admin(s.withUSB(s.listUSB))))
	mux.HandleFunc("POST /api/usb-consoles", s.api(s.admin(s.withUSB(s.setupUSB))))
	mux.HandleFunc("PUT /api/usb-consoles/{n}/adapter", s.api(s.admin(s.withUSB(s.assignUSB))))
	mux.HandleFunc("DELETE /api/usb-consoles/{n}", s.api(s.admin(s.withUSB(s.forgetUSB))))
	mux.HandleFunc("GET /api/system-keys", s.api(s.admin(s.withSystems(s.listKeys))))
	mux.HandleFunc("POST /api/system-keys", s.api(s.admin(s.withSystems(s.addKey))))
	mux.HandleFunc("DELETE /api/system-keys/job", s.api(s.admin(s.withSystems(s.cancelKeyJob))))
	mux.HandleFunc("DELETE /api/system-keys/{name}", s.api(s.admin(s.withSystems(s.removeKey))))
	mux.HandleFunc("GET /ws/port/{n}", s.api(s.socket))
	mux.HandleFunc("GET /screen/{n}", s.page(s.screenPage))
	mux.HandleFunc("POST /api/ports/{n}/screen", s.api(s.withScreens(s.openScreen)))
	mux.HandleFunc("POST /api/ports/{n}/screen/end", s.api(s.withScreens(s.endScreen)))
	mux.HandleFunc("POST /api/systems/{n}/screen/look", s.api(s.adminLong(s.withScreens(s.lookAtScreen))))
	mux.HandleFunc("POST /api/systems/{n}/screen/accept", s.api(s.adminLong(s.withScreens(s.acceptScreen))))
	mux.HandleFunc("GET /ws/screen/{n}", s.api(s.withScreens(s.screenSocket)))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.user(r); !ok {
			s.refused(w, r)
			return
		}
		http.NotFound(w, r)
	})
	s.answers = answers.Sender{Direct: direct, Known: s.known, Cut: connlimit.Cut,
		Strangers: answers.Pool{Total: strangersAll, Share: strangersOne},
		People:    answers.Pool{Total: peopleAll, Share: peopleOne}}
	// The headers inside: an answer refused for want of room is empty and goes without them. Outside
	// they cost 6 MiB more in a flood (TestFlood, pages and files).
	return s.guarded(s.answers.Handler(headers(timed(mux))))
}

// The answers that wait for their browsers: what all of them may take, and those of one
// source (srckey). The unit has 128 MB. The longest answer, the activity record, is 512 KB.
const (
	strangersAll = 2560 << 10 // more than the logins whose forms are being taken in (formsAll)
	strangersOne = 640 << 10
	peopleAll    = 4 << 20
	peopleOne    = 1280 << 10 // two of the longest
)

// known says whether a request is that of someone logged in. It does not count as use of the
// login. The cookie alone is not enough, unless the proof came on the same connection before.
func (s *Server) known(r *http.Request) bool {
	if !guard.Proved(r) && (s.WasLoggedIn == nil || !s.WasLoggedIn(r.Context())) {
		return false
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return false
	}
	name, stamp, ok := s.Sessions.Peek(c.Value)
	if !ok {
		return false
	}
	if u, ok := s.Users.Lookup(name); !ok || u.Stamp() != stamp {
		return false
	}
	if s.LoggedIn != nil {
		s.LoggedIn(r.Context()) // one that asks for files only too
	}
	return true
}

// direct says which requests are answered while their handler runs (answers.Sender): the
// terminals, and what is sent in pieces rather than held whole.
func direct(r *http.Request) (piece int) {
	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, "/ws/"):
		return -1
	case strings.HasPrefix(p, "/static/"):
		return assets.Piece
	case strings.HasPrefix(p, "/api/recovery/files/") && reads(r),
		strings.HasPrefix(p, "/api/ports/") && strings.Contains(p, "/logs/"):
		return answers.Step
	}
	return 0
}

// PagePolicy is the Content-Security-Policy of every answer but the locked frame's files, which
// have their own (package screen). Everything comes from this box: "default-src 'self'" also
// keeps that frame from sending itself elsewhere, and "frame-ancestors 'none'" from showing one
// of these pages. The terminal component writes its own style rules into the page, which is
// the one thing "inline" is allowed for.
const PagePolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// headers puts the same protective headers on every response.
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", PagePolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		// Nothing about where a request came from goes to another site. Within this
		// site it must: under "no-referrer" a browser sends "Origin: null" with its own
		// forms, and the check that a form comes from our pages would refuse them all
		// (found with a real browser, 2026-12-03).
		h.Set("Referrer-Policy", "same-origin")
		guard.Headers(h)
		if len(r.URL.Path) < 8 || r.URL.Path[:8] != "/static/" {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// user returns the logged-in user of a request: its cookie is a session's, and it has the proof
// that the session is this browser's own (package guard).
func (s *Server) user(r *http.Request) (string, bool) {
	if !guard.Proved(r) {
		return "", false
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return "", false
	}
	name, ok := s.valid(c.Value)
	if ok && s.LoggedIn != nil {
		s.LoggedIn(r.Context())
	}
	if ok && s.Proxy != nil {
		if a, valid := addressOf(r); valid {
			s.Proxy.Seen(c.Value, a)
		}
	}
	return name, ok
}

// valid returns the user of a session, if the session still holds: the user is still
// there, the same person, with the password that was used to log in. A password changed since (here, or by
// the root command), or a user removed and perhaps made again under the same name, ends
// the session.
func (s *Server) valid(token string) (string, bool) {
	name, stamp, ok := s.Sessions.Get(token)
	if !ok {
		return "", false
	}
	if u, ok := s.Users.Lookup(name); !ok || u.Stamp() != stamp {
		s.Sessions.End(token)
		return "", false
	}
	return name, true
}

// startSession logs a user in on this browser and returns the session's token (begin).
func (s *Server) startSession(w http.ResponseWriter, u auth.User) (string, error) {
	tok, err := s.Sessions.New(u.Name, u.Stamp())
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode})
	if u.Outside {
		s.Sessions.SetOutside(tok)
	}
	return tok, nil
}

// account is the user of a request's session, with how the session was let in (Outside).
func (s *Server) account(r *http.Request, name string) auth.User {
	u, _ := s.Users.Lookup(name)
	if c, err := r.Cookie(cookieName); err == nil {
		u.Outside = s.Sessions.Outside(c.Value)
	}
	return u
}

// mustChange says whether a user must change the password before anything else: it is the
// default or a reset one, or it has expired.
func (s *Server) mustChange(r *http.Request, name string) bool {
	return s.account(r, name).MustRenew()
}

// loggedIn wraps a handler for people that a user who must change the password may use:
// without a login, or its proof, they get the loader page (refused).
func (s *Server) loggedIn(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name, ok := s.user(r)
		if !ok {
			s.refused(w, r)
			return
		}
		h(w, r, name)
	}
}

// page wraps a handler for people: without a login they are sent to the login page, and
// with the default password to the page that changes it.
func (s *Server) page(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return s.loggedIn(func(w http.ResponseWriter, r *http.Request, name string) {
		if s.mustChange(r, name) {
			http.Redirect(w, r, "/password", http.StatusSeeOther)
			return
		}
		h(w, r, name)
	})
}

// api wraps a handler for scripts: without a login they get 401 and nothing else, with the
// default password 403.
func (s *Server) api(h func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name, ok := s.user(r)
		if !ok {
			s.refused(w, r)
			return
		}
		if s.mustChange(r, name) {
			http.Error(w, "the password must be changed first", http.StatusForbidden)
			return
		}
		h(w, r, name)
	}
}

// sameOrigin says whether a request that changes something comes from our own pages:
// its Origin header must name this very host, over TLS.
func sameOrigin(r *http.Request) bool {
	return r.Header.Get("Origin") == "https://"+r.Host
}

// render draws a page. Every page is given Assets, the static files' version, which it puts
// on each file it names ("/static/app.css?v={{.Assets}}").
func render(w http.ResponseWriter, status int, name string, data map[string]any) {
	data["Assets"] = static.Version()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	answers.Make(w, func() { templates.ExecuteTemplate(w, name, data) })
}

// loginView draws the login page: the login notice, an error if there is one, the form.
func (s *Server) loginView(w http.ResponseWriter, status int, errText string) {
	render(w, status, "login.html", map[string]any{"Error": errText, "Notice": notice.Read(s.NetDir)})
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.loginView(w, http.StatusOK, "")
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		http.Error(w, "this form must be sent from the SLC16's own login page", http.StatusForbidden)
		return
	}
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	done, ok := received(w, r, &s.forms, srckey.Of(addr), formBody)
	if !ok {
		return
	}
	defer done()
	r.Body = http.MaxBytesReader(w, r.Body, formBody)
	name, password := r.PostFormValue("name"), r.PostFormValue("password")
	if !s.hashSlot() {
		s.loginView(w, http.StatusTooManyRequests, "The unit is busy. Try again in a moment.")
		return
	}
	defer s.busy(-1)
	if !s.Limiter.Try(name, addr) {
		s.loginView(w, http.StatusTooManyRequests, "Too many attempts. Wait half a minute.")
		return
	}
	defer s.checking(r)()
	u, ok, how, busy := s.checkLogin(r.Context(), name, password, addr)
	if busy {
		s.loginView(w, http.StatusTooManyRequests, "The unit is busy. Try again in a moment.")
		return
	}
	if !ok {
		who := "?" // never what was typed (a password in the wrong field, a forged line)
		if _, exists := s.Users.Lookup(name); exists {
			who = name
		}
		s.Audit.Refused(who, addr, addr, "web login refused")
		s.loginView(w, http.StatusUnauthorized, "Wrong user name or password.")
		return
	}
	s.Limiter.Success(name, addr)
	next := "/"
	if u.MustRenew() {
		next = "/password"
	}
	if !s.begin(w, u, next, "cannot start a session") {
		return
	}
	if s.LoggedIn != nil {
		s.LoggedIn(r.Context())
	}
	s.Audit.Login(u.Role == auth.RoleAdmin, name, addr, addr, "web login ("+how+")")
}

// checking tells the listener that r's login is being checked, until done.
func (s *Server) checking(r *http.Request) (done func()) {
	if s.Checking == nil {
		return func() {}
	}
	return s.Checking(r.Context())
}

func (s *Server) passwordPage(w http.ResponseWriter, r *http.Request, user string) {
	s.passwordView(w, r, http.StatusOK, user, "")
}

// passwordView draws the password page: why the password must be changed, if it must, what
// the policy asks of the new one, an error if there is one, the form.
func (s *Server) passwordView(w http.ResponseWriter, r *http.Request, status int, user, errText string) {
	u := s.account(r, user)
	if u.PushedID != "" {
		errText = notHere(u)
	}
	p, _ := s.Users.Policy()
	render(w, status, "password.html", map[string]any{"User": user, "Must": u.MustRenew(), "Expired": u.MustRenew() && !u.MustChange,
		"Min": p.MinLength, "Rules": p.Rules(), "Error": errText})
}

// notHere is why a user that mothership gave cannot change the password on the unit.
func notHere(u auth.User) string {
	return "Your password is set on mothership " + u.From + ": change it there."
}

// changePassword changes the logged-in user's own password: the current one, then the new
// one twice.
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, user string) {
	if !sameOrigin(r) {
		http.Error(w, "this form must be sent from the SLC16's own pages", http.StatusForbidden)
		return
	}
	done, ok := received(w, r, &s.bodies, user, formBody)
	if !ok {
		return
	}
	defer done()
	if s.account(r, user).PushedID != "" {
		s.passwordView(w, r, http.StatusForbidden, user, "")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, formBody)
	current, n1, n2 := r.PostFormValue("current"), r.PostFormValue("new"), r.PostFormValue("again")
	again := func(status int, msg string) { s.passwordView(w, r, status, user, msg) }
	policy, _ := s.Users.Policy()
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !s.hashSlot() {
		again(http.StatusTooManyRequests, "The unit is busy. Try again in a moment.")
		return
	}
	defer s.busy(-1)
	if policy.History > 0 {
		if !lookingBack.TryLock() {
			again(http.StatusTooManyRequests, "The unit is busy. Try again in a moment.")
			return
		}
		defer lookingBack.Unlock()
	}
	often := func() {
		again(http.StatusTooManyRequests, fmt.Sprintf("The password was changed %d times within 10 minutes. Try again later.", auth.OwnChanges))
	}
	if s.changes.Full(user) { // before the limiter, which holds off others at this address too
		often()
		return
	}
	if !s.Limiter.Try(user, addr) {
		again(http.StatusTooManyRequests, "Too many attempts. Wait half a minute.")
		return
	}
	switch {
	case n1 != n2:
		again(http.StatusBadRequest, "The two new passwords are not the same.")
		return
	case len(n1) < policy.MinLength:
		again(http.StatusBadRequest, "The new password is too short.")
		return
	case n1 == current:
		again(http.StatusBadRequest, "The new password must not be the current one.")
		return
	}
	if err := policy.Check(n1); err != nil {
		again(http.StatusBadRequest, newPasswordError(err))
		return
	}
	// Logged out, or the password reset, meanwhile: whoever this is logs in again.
	ended := func() {
		s.loginView(w, http.StatusUnauthorized, "You are not logged in any more: the password was not changed.")
	}
	if !s.changes.Take(user) {
		often()
		return
	}
	known, ok := s.Users.Check(user, current)
	if s.still(r, user, nil) != nil {
		ended()
		return
	}
	if !ok {
		s.changes.Give(user)
		again(http.StatusUnauthorized, "The current password is wrong.")
		return
	}
	s.Limiter.Success(user, addr)
	outside := s.account(r, user).Outside
	// Only the password just shown is replaced: a reset by an administrator while this one
	// is made ready (a second and more) stands, and has ended this login.
	var u auth.User
	release := func() {}
	ready, err := s.Users.Prepare(user, known.Hash, n1)
	if err == nil {
		if r, release, err = s.hold(r, user, nil); err == nil {
			u, err = s.users(r).Give(user, ready, false)
		}
	}
	defer release()
	if err != nil {
		release()
		var no *noRight
		if errors.As(err, &no) || errors.Is(err, auth.ErrPasswordChanged) {
			ended()
			return
		}
		var refused *auth.PolicyError
		if errors.As(err, &refused) {
			again(http.StatusBadRequest, newPasswordError(err))
			return
		}
		again(http.StatusInternalServerError, "The password was not changed: "+err.Error())
		return
	}
	s.record(r, audit.OwnPassword, user, "changed their password")
	// Every login made with the old password has now ended (valid sees the new hash);
	// this browser gets a new one.
	s.Sessions.EndUser(user)
	u.Outside = outside
	s.begin(w, u, "/", "the password was changed, but a new session could not be started: log in again")
}

// newPasswordError is the policy's refusal ("the password ...") as the password page says it.
func newPasswordError(err error) string {
	return "The new " + strings.TrimPrefix(err.Error(), "the ") + "."
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.user(r); ok && !sameOrigin(r) {
		http.Error(w, "this must be sent from the SLC16's own pages", http.StatusForbidden)
		return
	}
	// Without the proof the session goes on (a device's page that has the cookie may not end
	// it): only the browser that asks from our own page loses the cookie.
	if guard.Proved(r) {
		s.Sessions.End(s.Guard.Token(r))
		if s.Proxy != nil {
			s.Proxy.SessionEnded(s.Guard.Token(r), "logged out")
		}
	} else if !sameOrigin(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) ports(w http.ResponseWriter, r *http.Request, user string) {
	u, _ := s.Users.Lookup(user)
	host := s.hostName()
	if strings.EqualFold(host, "con-ng") { // the default name says nothing the brand does not
		host = ""
	}
	render(w, http.StatusOK, "console.html", map[string]any{"User": user, "Role": u.Role, "Host": host, "Enrolled": s.enrolled(),
		"Offers": strings.Join(s.offers(), " "), "LogDrive": s.logDrive()})
}

// hostName is the unit's name now (it can change in the network settings); Host, if set,
// stands for it (tests).
func (s *Server) hostName() string {
	if s.Host != "" {
		return s.Host
	}
	h, _ := os.Hostname()
	return h
}

// portJSON is one port as the API gives it: as the mothership socket gives it too
// (portops.Port), and while the unit is enrolled with its tags' ids (none: []), by the
// tags' names, into the tag table (GET /api/tags).
type portJSON struct {
	portops.Port
	Tags *[]uint16 `json:"tags,omitempty"`
	// Screen: how a system shown as a screen is reached, and who has it open.
	Screen *portScreen `json:"screen,omitempty"`
}

type portScreen struct {
	Sec  string         `json:"sec"` // the accepted login, "" for none yet
	TLS  string         `json:"tls"`
	View bool           `json:"view_only"`
	Open []screens.Info `json:"open"`
	// CertEnds: the accepted certificate's last day, when that is soon (systems.Def.CertEnds).
	CertEnds string `json:"cert_ends,omitempty"`
}

// writePort answers with port n as it is now (after a change to it); 404 if the port has
// gone meanwhile (a system removed).
func (s *Server) writePort(w http.ResponseWriter, n int) {
	ut, _ := s.unitTags()
	p, ok := s.portWith(n, ut)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such port"})
		return
	}
	writeJSON(w, http.StatusOK, p)
}

// portWith is port n with its tags in ut (nil: the unit is not enrolled); false if the
// unit has no port n.
func (s *Server) portWith(n int, ut *unitTags) (portJSON, bool) {
	op, ok := s.portOf(n)
	if !ok {
		return portJSON{}, false
	}
	s.withDefinition(&op)
	s.alertSnapshot(n, &op.Alert)
	p := portJSON{Port: op}
	if s.Systems != nil && op.Kind == portops.System {
		if d, ok := s.Systems.Def(n); ok && d.IsScreen() {
			p.Screen = &portScreen{Sec: d.Screen.Sec, TLS: d.Screen.TLS, View: d.Screen.ViewOnly, Open: []screens.Info{}, CertEnds: d.CertEnds(time.Now())}
			if s.Screens != nil {
				p.Screen.Open = s.Screens.Of(n)
			}
		}
	}
	if ut != nil {
		on := ut.idsOn(n)
		p.Tags = &on
	}
	return p, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	answers.Make(w, func() { json.NewEncoder(w).Encode(v) })
}

func (s *Server) portsJSON(w http.ResponseWriter, r *http.Request, user string) {
	u, _ := s.Users.Lookup(user)
	ut, _ := s.unitTags()
	if ut != nil {
		w.Header().Set(TagsVersionHeader, ut.version)
	}
	list := s.portList(u, ut, s.Hubs.Numbers())
	s.markOpened(r, user, list)
	writeJSON(w, http.StatusOK, list)
}

// portList is the ports numbered (Numbers' snapshot) that u may see; a port gone since the
// snapshot (a system removed) is left out.
func (s *Server) portList(u auth.User, ut *unitTags, numbers []int) []portJSON {
	out := []portJSON{}
	for _, n := range numbers {
		if !u.MayWatch(n) {
			continue
		}
		if p, ok := s.portWith(n, ut); ok {
			p.Access = u.Access(n).String()
			out = append(out, p)
		}
	}
	return out
}

// mayUse says whether a user may use (type on) port n now; mayWatch whether the user may
// see it.
func (s *Server) mayUse(user string, n int) bool {
	u, ok := s.Users.Lookup(user)
	return ok && u.MayUse(n)
}

func (s *Server) mayWatch(user string, n int) bool {
	u, ok := s.Users.Lookup(user)
	return ok && u.MayWatch(n)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request, user string) {
	u, _ := s.Users.Lookup(user)
	out := map[string]any{"user": user, "role": u.Role, "host": s.hostName(), "ports": s.Hubs.Serial(),
		"offers": s.offers(), "screens": s.screenKinds()}
	if u := s.account(r, user); !u.Expires.IsZero() && !u.Outside {
		out["password_expires"] = u.Expires.Unix()
	}
	writeJSON(w, http.StatusOK, out)
}

// offers is Offers, or AllOffers for nil; never nil, so the JSON is a list. A unit with too
// little memory offers neighbours-send for neighbours.
func (s *Server) offers() []string {
	o := s.Offers
	if o == nil {
		o = AllOffers
	}
	if i := slices.Index(o, "neighbours"); i >= 0 && !lowram.Enough(s.MemInfo) {
		o = slices.Clone(o)
		o[i] = neighSend
	}
	if !s.hasLDAP() {
		o = NotOffered(o, ldapOffer)
	}
	if kinds := s.screenKinds(); len(kinds) > 0 {
		o = slices.Clone(o)
		for _, k := range kinds {
			o = append(o, "screen-"+k)
		}
	}
	return o
}

// neighSend is offered by a unit that sends LLDP and CDP and does not listen (con-announce).
const neighSend = "neighbours-send"

// offersNeighbours says whether the unit has the neighbours' settings, listening or not.
func (s *Server) offersNeighbours() bool {
	o := s.offers()
	return slices.Contains(o, "neighbours") || slices.Contains(o, neighSend)
}

// managerSaves is the most saves of ports' settings in hand at once of those who are no
// administrators, all together.
const managerSaves = 2

// putPort changes a port's settings: administrators only, from our own pages only.
func (s *Server) putPort(w http.ResponseWriter, r *http.Request, user string) {
	if !sameOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "not from the SLC16's own pages"})
		return
	}
	// A system's settings are its definition's (Settings › Systems), not a serial port's.
	n, _, ok := s.hubOf(r)
	if !ok || s.Hubs.IsSystem(n) || s.hidden(user, n) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such port"})
		return
	}
	const refusal = "only someone who manages the port may change it"
	if !s.mayManage(user, n) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": refusal})
		return
	}
	done, ok := s.whole(w, r, user, portops.MaxSettings, manageRight(n, refusal))
	if !ok {
		return
	}
	defer done()
	// Every change waits its turn behind the saves before it, each a write to the disk: of
	// those who are no administrators only managerSaves are in hand at once, so that an
	// administrator's change does not wait behind all a port's manager sends.
	if u, _ := s.Users.Lookup(user); u.Role != auth.RoleAdmin {
		defer s.managerSaving.Add(-1)
		if s.managerSaving.Add(1) > managerSaves {
			fail(w, http.StatusTooManyRequests, "The unit is busy. Try again in a moment.")
			return
		}
	}
	if s.Hubs.IsUSB(n) {
		s.putUSBPort(w, r, user, n, manageRight(n, refusal))
		return
	}
	r, release, err := s.hold(r, user, manageRight(n, refusal))
	if err != nil {
		notHeld(w, err)
		return
	}
	defer release()
	now, _ := s.Ports.Get(n) // what the request leaves out stays as it is at the change
	c, err := portops.DecodeSettings(http.MaxBytesReader(w, r.Body, portops.MaxSettings), now)
	if err != nil {
		release()
		notSettings(w, err)
		return
	}
	if err := s.clashWithSystems(n, c.SSHAt(n)); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := s.Ports.Set(n, c, user); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	s.recordChange(r, user, portops.SettingsRecord(n, c), n)
	release()
	s.writePort(w, n)
}

// notSettings answers a body that is no port settings (portops.DecodeSettings's error).
func notSettings(w http.ResponseWriter, err error) {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "too large"})
		return
	}
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": "not port settings: " + err.Error()})
}

// hubOf returns the port a request's path names, by its number; false if the unit has no
// such port.
func (s *Server) hubOf(r *http.Request) (int, *hub.Hub, bool) {
	n, err := strconv.Atoi(r.PathValue("n"))
	if err != nil || strconv.Itoa(n) != r.PathValue("n") {
		return 0, nil, false
	}
	h, ok := s.Hubs.Get(n)
	if !ok {
		return 0, nil, false
	}
	return n, h, true
}

func (s *Server) terminal(w http.ResponseWriter, r *http.Request, user string) {
	n, h, ok := s.hubOf(r)
	if !ok || !s.mayWatch(user, n) {
		http.NotFound(w, r)
		return
	}
	cfg, _ := s.settingsOf(n)
	if s.Systems != nil {
		if d, ok := s.Systems.Def(n); ok {
			if d.IsWeb() && s.Proxy != nil {
				http.Redirect(w, r, "/open/"+strconv.Itoa(n), http.StatusSeeOther)
				return
			}
			if d.IsScreen() {
				http.Redirect(w, r, "/screen/"+strconv.Itoa(n), http.StatusSeeOther)
				return
			}
			cfg.Name = d.Name
		}
	}
	u, _ := s.Users.Lookup(user)
	var tags []tagJSON
	if ut, ok := s.unitTags(); ok {
		tags = ut.on(n)
	}
	name := portcfg.Label(n, cfg)
	if s.Hubs.IsUSB(n) {
		name = s.USB.Label(n)
	}
	render(w, http.StatusOK, "port.html", map[string]any{"User": user, "N": n, "Label": portset.Label(n), "Called": portset.Called(n), "Name": name,
		"Settings": h.Settings().String(), "Access": u.Access(n).String(), "Tags": tags, "System": s.Hubs.IsSystem(n), "Break": s.hasBreak(n), "DTR": s.hasDTR(n)})
}

// hasBreak says whether a break can be sent to port n: not to a system reached by SSH.
func (s *Server) hasBreak(n int) bool {
	if !s.Hubs.IsSystem(n) {
		return true
	}
	if s.Systems == nil {
		return false
	}
	d, ok := s.Systems.Def(n)
	return ok && d.Protocol == systems.Telnet
}

// hasDTR says whether port n has a DTR line to drop: no system, and of the USB consoles
// those whose adapter is there and has it.
func (s *Server) hasDTR(n int) bool {
	if s.Hubs.IsUSB(n) && s.USB != nil {
		u, _, ok := s.USB.Status(n, "")
		return ok && u.DTR
	}
	return !s.Hubs.IsSystem(n)
}

// socket is the terminal's connection: binary frames are bytes to and from the device;
// the text frame "break" sends a break, "dtr" drops the line's DTR.
func (s *Server) socket(w http.ResponseWriter, r *http.Request, user string) {
	n, h, ok := s.hubOf(r)
	if !ok || s.hidden(user, n) {
		http.NotFound(w, r)
		return
	}
	if !s.mayWatch(user, n) {
		http.Error(w, "you may not use this port", http.StatusForbidden)
		return
	}
	watching := !s.mayUse(user, n)
	via := "web"
	if watching {
		via = "web, watching"
	}
	if !sameOrigin(r) {
		http.Error(w, "not from the SLC16's own pages", http.StatusForbidden)
		return
	}
	token := ""
	if c, err := r.Cookie(cookieName); err == nil {
		token = c.Value
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{guard.Subprotocol}}) // it checks the Origin against the host once more
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(64 * 1024)
	cl, err := h.Attach(user, s.Users.ViaOf(user, via))
	if err != nil {
		c.Close(websocket.StatusTryAgainLater, err.Error())
		return
	}
	defer cl.Close()
	what := "terminal on " + portset.Called(n)
	s.recordEvent(r, user, what, audit.AboutWith(n, what))

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	// A terminal left open does not outlive its login, even with nobody typing.
	every := s.Recheck
	if every == 0 {
		every = 10 * time.Second
	}
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if _, ok := s.valid(token); !ok {
					c.Close(websocket.StatusPolicyViolation, "logged out")
					cancel()
					return
				}
				if !s.mayWatch(user, n) {
					c.Close(websocket.StatusPolicyViolation, "you may no longer use this port")
					cancel()
					return
				}
				if !watching && !s.mayUse(user, n) {
					c.Close(websocket.StatusPolicyViolation, "you may now only watch this port: reconnect")
					cancel()
					return
				}
			}
		}
	}()
	// Device to browser.
	go func() {
		defer cancel()
		for {
			data, err := cl.Recv()
			if err != nil {
				if !errors.Is(err, hub.ErrClosed) {
					c.Close(websocket.StatusPolicyViolation, err.Error())
				}
				return
			}
			wctx, done := context.WithTimeout(ctx, 30*time.Second)
			err = c.Write(wctx, websocket.MessageBinary, data)
			done()
			if err != nil {
				return
			}
		}
	}()
	// Browser to device.
	for {
		typ, data, err := c.Read(ctx)
		if err != nil {
			return
		}
		// A terminal left open does not outlive its login.
		if _, ok := s.valid(token); !ok {
			c.Close(websocket.StatusPolicyViolation, "logged out")
			return
		}
		if watching { // what a watcher sends goes nowhere
			continue
		}
		if typ == websocket.MessageText {
			switch string(data) {
			case "break":
				h.SendBreak()
			case "dtr":
				h.DropDTR(hub.Ask{By: cl.User})
			}
			continue
		}
		if _, err := cl.Write(data); err != nil && !errors.Is(err, hub.ErrNotOpen) {
			return
		}
	}
}

// hashSlots is the most password checks at once: each costs about a second of the unit's
// CPU, and more at once would stall the ports.
const hashSlots = 2

// lookingBack is held while a new password is compared with former ones: up to eleven
// seconds of hashing. One at a time, so that the other place stays free for logins.
var lookingBack sync.Mutex

// hashSlot takes one of the password checks' places; false if they are all in use.
func (s *Server) hashSlot() bool {
	if s.hashing.Add(1) > hashSlots {
		s.hashing.Add(-1)
		return false
	}
	return true
}

// busy gives back (n < 0) or takes (n > 0) places, without a check (tests).
func (s *Server) busy(n int32) { s.hashing.Add(n) }

// record adds an event to the audit record, from the request's address.
func (s *Server) record(r *http.Request, k audit.Kind, who, what string) {
	s.recordMarked(r, k, who, what, audit.Mark{})
}

// recordMarked is record for a line with a mark (audit.Mark): what the line is about, for
// mothership's copy of the activity.
func (s *Server) recordMarked(r *http.Request, k audit.Kind, who, what string, m audit.Mark) {
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	s.Audit.RecordMarked(k, who, addr, what, m)
}

// recordEvent is recordMarked for what may come in any number (audit.Event).
func (s *Server) recordEvent(r *http.Request, who, what string, m audit.Mark) {
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	s.Audit.Event(who, addr, what, m)
}

// recordChange is record for a change of port n (audit.Change).
func (s *Server) recordChange(r *http.Request, who, what string, n int) {
	addr, _, _ := net.SplitHostPort(r.RemoteAddr)
	u, _ := s.Users.Lookup(who)
	s.Audit.Change(u.Role == auth.RoleAdmin, n, who, addr, what, audit.About(n))
}

// short keeps a name someone typed to a sensible length for the record.
func short(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

func (s *Server) readAudit(w http.ResponseWriter, r *http.Request, user string) {
	var err error
	answers.Make(w, func() {
		var text string
		if text, err = audit.Tail(s.AuditPath, 2000, r.URL.Query().Get("q")); err == nil {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, text)
		}
	})
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
	}
}
