// SPDX-License-Identifier: GPL-2.0-only

package settings

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"con-ng/console/internal/aaa"
	"con-ng/console/internal/auth"
	"con-ng/console/internal/mpolicy"
	"con-ng/console/internal/netcfg"
	"con-ng/console/internal/panelcfg"
	"con-ng/console/internal/port1"
	"con-ng/console/internal/portlabel"
	"con-ng/console/internal/safefile"
	"con-ng/console/internal/sysport"
	"con-ng/console/internal/systems"
	"con-ng/console/internal/ups"
	"con-ng/console/internal/usbport"
)

// What a restore takes of the devices behind the ports that are not the unit's own serial
// ones is chosen: the defined systems and the USB consoles, of each the settings and the
// access rights, none unless asked for. The rule: a right goes only to the device it was
// given for. (docs/superpowers/specs/2026-12-24-restore-choices-contract.md)

// Pick is what is taken of one kind.
type Pick struct{ Settings, Rights bool }

func (p Pick) any() bool { return p.Settings || p.Rights }

// Choices are a restore's.
type Choices struct{ Systems, USB Pick }

// by is the choice's name in a request ("systems_rights"), and as a word ("systems-rights").
func (c *Choices) by() map[string]*bool {
	return map[string]*bool{"systems_settings": &c.Systems.Settings, "systems_rights": &c.Systems.Rights,
		"usb_settings": &c.USB.Settings, "usb_rights": &c.USB.Rights}
}

// ChoicesOf are the choices in a request's query.
func ChoicesOf(q url.Values) (Choices, error) {
	var c Choices
	names := c.by()
	for _, k := range slices.Sorted(maps.Keys(names)) {
		v := q[k]
		if len(v) > 1 || len(v) == 1 && v[0] != "1" && v[0] != "0" && v[0] != "" {
			return Choices{}, fmt.Errorf("%s: 1 or 0", k)
		}
		*names[k] = len(v) == 1 && v[0] == "1"
	}
	return c, nil
}

// ChoicesIn are the choices given as words.
func ChoicesIn(words []string) (Choices, error) {
	var c Choices
	names := c.by()
	for _, w := range words {
		p, ok := names[strings.ReplaceAll(w, "-", "_")]
		if !ok || strings.Contains(w, "_") {
			return Choices{}, fmt.Errorf("%q: what else is restored is systems-settings, systems-rights, usb-settings, usb-rights", w)
		}
		*p = true
	}
	return c, nil
}

// File is one to be written into the unit's settings.
type File struct {
	Name string
	Data []byte
}

// Plan is a restore, checked and made up: nothing of it is written yet.
type Plan struct {
	Restored int      // how many of the backup's files are
	Notes    []string // what was left out or skipped, for people
	forget   bool     // what the login servers gave goes
	held     []File   // written first, forget after them: the lists
	rule     []File   // the login servers' rule without the numbers that change, after the lists; or their check, now on
	consoles []File   // the USB consoles, with the rights on them, after both
	first    []File
	files    []File
}

// Write writes the plan by put, in the order that leaves nobody a right on another device
// wherever it is cut short. forget drops what the login servers gave the users.
func (p *Plan) Write(put func(name string, data []byte) error, forget func() error) error {
	for _, f := range slices.Concat(p.held, p.rule, p.consoles) {
		if err := put(f.Name, f.Data); err != nil {
			return err
		}
	}
	if p.forget {
		if err := forget(); err != nil {
			return err
		}
	}
	for _, f := range slices.Concat(p.first, p.files) {
		if err := put(f.Name, f.Data); err != nil {
			return err
		}
	}
	return nil
}

// Make checks the files of a backup (Prepare) and makes the plan of their restore into dir,
// as chosen by c. usb: the unit has USB consoles; without, those choices are as not made.
func Make(files map[string][]byte, dir string, ports int, trial string, c Choices, usb bool) (*Plan, error) {
	some := maps.Clone(files)
	delete(some, Manifest)
	if len(some) == 0 {
		return nil, errors.New("the backup holds no settings")
	}
	delete(some, usbport.File) // usb's
	if !c.Systems.any() {      // not looked at: a damaged one hinders nobody
		for _, f := range []string{systems.File, systems.KeysFile, mpolicy.SystemsFile} {
			delete(some, f)
		}
	}
	if _, ok := some[systems.File]; !ok { // the keys' names are nothing without it
		delete(some, systems.KeysFile)
	}
	// Who always logs in with the unit's own password is one of the backup's users. Without them it
	// would be whoever has that name and number here: every unit's first user has the same.
	noOwn := false
	if _, ok := some["users.json"]; !ok {
		if data, ok := some[aaa.File]; ok {
			some[aaa.File], noOwn = aaa.WithoutOwn(data)
		}
	}
	out := map[string][]byte{}
	if len(some) > 0 {
		var err error
		if out, err = Prepare(some, dir, ports, trial); err != nil {
			return nil, err
		}
	}
	p := &Plan{Restored: len(out)}
	_, p.forget = out["users.json"]
	mine, its := UnitID(dir), unitOf(files[Manifest])
	foreign := mine == "" || mine != its
	if data, ok := out[ups.File]; ok && foreign {
		c, err := ups.Parse(data)
		if err != nil {
			return nil, err
		}
		if c.Shutdown {
			p.Notes = append(p.Notes, "The UPS: the safe shutdown at a low battery is off, for this is another unit's setting. Switch it on again if the UPS feeds this unit")
		}
		if out[ups.File], err = ups.Foreign(data); err != nil {
			return nil, err
		}
	}
	r := ruleOf(some, dir)
	if err := p.systems(files, out, dir, c.Systems, foreign, r); err != nil {
		return nil, err
	}
	if !usb {
		c.USB = Pick{}
	}
	if err := p.usb(files, out, dir, c.USB, usb, foreign, r); err != nil {
		return nil, err
	}
	start, end, err := r.files()
	if err != nil {
		return nil, err
	}
	if start != nil {
		p.rule = []File{{aaa.File, start}}
	}
	if end != nil {
		out[aaa.File] = end
	}
	if len(p.first) > 0 {
		early, err := r.checkOn()
		if err != nil {
			return nil, err
		}
		if early != nil {
			p.rule = nil
			for _, name := range []string{"aaa-ca.pem", "aaa-client.pem"} {
				if data, ok := out[name]; ok {
					p.rule = append(p.rule, File{name, data})
					delete(out, name) // once is enough
				}
			}
			p.rule = append(p.rule, File{aaa.File, early})
		}
	}
	p.Notes = slices.Concat(p.whole(out, dir, mine, its), p.Notes)
	if note := joinedNote(files["network.json"], netcfg.Offers); note != "" {
		p.Notes = append(p.Notes, note)
	}
	if noOwn && aaa.LDAPOn {
		p.Notes = append(p.Notes, "The login servers: nobody always logs in with the unit's own password now, since the backup has no users. Choose an administrator again")
	}
	setting, ca := out[aaa.File], out[aaa.CAFile]
	if setting == nil && ca != nil { // the unit's own setting, beside another CA
		setting, _ = safefile.Read(filepath.Join(dir, aaa.File))
	} else if ca == nil {
		ca, _ = safefile.Read(filepath.Join(dir, aaa.CAFile))
	}
	for _, l := range aaa.LostIn(setting, ca, out["aaa-client.pem"]) {
		p.Notes = append(p.Notes, "The login servers: "+l+". Enter it again; until then the unit's own passwords count")
	}
	// The rights last; the check's three files one after the other, for they are of one server.
	last := []string{"aaa-ca.pem", "aaa-client.pem", aaa.File, "users.json", mpolicy.SystemsFile}
	for _, name := range Files {
		if data, ok := out[name]; ok && !slices.Contains(last, name) {
			p.files = append(p.files, File{name, data})
		}
	}
	if data := panelRestartOf(files[Manifest]); data != nil {
		p.files = append(p.files, File{panelcfg.RestartFile, data})
	}
	// A restore turns a switch off, never on: that is an administrator's, for the mothership joined.
	for _, w := range mpolicy.Switches {
		was, there := switchOf(files[Manifest], w)
		switch is, _ := w.Load(dir); {
		case there && is && !was:
			data, err := w.Encode(dir, false)
			if err != nil {
				return nil, err
			}
			p.files = append(p.files, File{w.File, data})
		case was && !is:
			p.Notes = append(p.Notes, "Mothership may "+w.What+": on in the backup, but it stays off. Turn it on by hand if you want it")
		}
	}
	if was := usersOf(files[Manifest]); was != "" {
		data, err := mpolicy.LowerUsers(dir, was)
		if err != nil {
			return nil, err
		}
		if data != nil {
			p.files = append(p.files, File{mpolicy.UsersFile, data})
		}
		is := mpolicy.UsersOff
		if u, err := mpolicy.LoadUsers(dir); err == nil && u != nil {
			is = u.Level
		}
		if mpolicy.UsersRank(was) > mpolicy.UsersRank(is) {
			p.Notes = append(p.Notes, "People from mothership may log in: "+was+" in the backup, but it stays "+is+". Change it by hand if you want it")
		}
	}
	if was, there := updatesOf(files[Manifest]); there {
		is, _ := mpolicy.LoadUpdates(dir)
		switch much := func(v string) int { return slices.Index(mpolicy.UpdateValues, v) }; {
		case much(was) < much(is):
			data, err := mpolicy.EncodeUpdates(dir, was)
			if err != nil {
				return nil, err
			}
			p.files = append(p.files, File{mpolicy.UpdatesFile, data})
		case much(was) > much(is):
			p.Notes = append(p.Notes, "Updates of con-ng from mothership: "+was+" in the backup, but it stays "+is+". Set it by hand if you want it")
		}
	}
	for _, name := range last {
		if data, ok := out[name]; ok {
			p.files = append(p.files, File{name, data})
		}
	}
	return p, nil
}

// Port1 adds port 1 as the unit's console to the plan, as the backup (files) has it; offered: this unit has
// that setting. It is turned on only from this unit's own backup: what is wired to another unit's port
// 1 says nothing of this one's, and a device there would get a login prompt. Without it in the backup
// the unit's own stays.
func (p *Plan) Port1(files map[string][]byte, dir string, offered bool) {
	was, there := port1Of(files[Manifest])
	is, err := port1.Load(dir)
	if !there || was == is && err == nil {
		return
	}
	mine := UnitID(dir)
	switch {
	case !offered:
		if was {
			p.Notes = append(p.Notes, "Not restored: port 1 as the unit's own console, which this unit does not offer")
		}
		return
	case was && (mine == "" || mine != unitOf(files[Manifest])):
		p.Notes = append(p.Notes, "Port 1 is the unit's own console in the backup, but that is another unit's setting, or from before a factory reset: port 1 stays a device port. Turn it on by hand if no device is on it")
		return
	case was:
		p.Notes = append(p.Notes, "From the next restart of the unit on, port 1 is its own console: a device on it would get a login prompt")
	case is:
		p.Notes = append(p.Notes, "From the next restart of the unit on, port 1 is a device port again")
	}
	p.files = slices.Insert(p.files, 0, File{port1.File, port1.Encode(was)})
}

// whole says what the restore means for the unit as a whole: whose backup it is (mine and its:
// the ids), and who is gone.
func (p *Plan) whole(out map[string][]byte, dir, mine, its string) (notes []string) {
	switch {
	case mine == "" || its == "":
		notes = append(notes, "It cannot be told which unit this backup is from: check the users and their access rights")
	case mine != its:
		notes = append(notes, "This backup is from another unit, or from before a factory reset of this one: check the users and their access rights")
	}
	if data, ok := out["users.json"]; ok {
		units, _ := auth.UsersAt(filepath.Join(dir, "users.json"))
		after, _ := auth.UsersIn(data)
		gone := 0
		for name, u := range units {
			if a, ok := after[name]; !ok || a.UID != u.UID {
				gone++
			}
		}
		if gone > 0 {
			notes = append(notes, fmt.Sprintf("Users who are not in the backup are gone, and their access rights with them: %d", gone))
		}
	}
	if data, ok := out["users.json"]; ok {
		after, _ := auth.UsersIn(data)
		for _, name := range slices.Sorted(maps.Keys(after)) {
			if auth.LeftOut(name) {
				notes = append(notes, "After the restore, "+auth.LeftOutText(name))
			}
		}
	}
	if p.forget {
		if _, err := os.Lstat(filepath.Join(dir, auth.RightsFile)); err == nil {
			notes = append(notes, "What the login servers gave is gone: it comes back at each user's next login")
		}
	}
	return notes
}

// table is who has a right where after the restore, for one kind.
type table struct {
	settings, rights bool           // what is taken of the backup, which has both
	foreign          bool           // the backup is not known to be this unit's
	now, then        map[int]device // by number: the unit's and the backup's
}

func (t table) same(n int) bool {
	a, here := t.now[n]
	b, there := t.then[n]
	return here && there && a.is(b) && !t.strange(n)
}

// strange: the backup's device at n is told by what every unit has, and it is of another one.
func (t table) strange(n int) bool { return t.foreign && t.then[n].loose }

// right is the right at number n, of the unit's now and the backup's ("" for none).
func (t table) right(n int, unit, backup string) string {
	switch {
	case t.settings && t.rights:
		if _, there := t.then[n]; there && !t.strange(n) {
			return backup
		}
		return ""
	case t.settings:
		if t.same(n) {
			return unit
		}
		return ""
	case t.rights && t.same(n):
		return backup
	}
	return unit
}

// changed are the numbers whose device is another after the restore.
func (t table) changed() (ns []int) {
	if !t.settings {
		return nil
	}
	all := maps.Clone(t.now)
	maps.Copy(all, t.then)
	for _, n := range slices.Sorted(maps.Keys(all)) {
		if !t.same(n) {
			ns = append(ns, n)
		}
	}
	return ns
}

// weak are the numbers with the same device as far as its address tells, where that decides.
func (t table) weak() (ns []int) {
	for _, n := range slices.Sorted(maps.Keys(t.then)) {
		if t.settings != t.rights && t.same(n) && (t.now[n].key == "" || t.then[n].key == "") {
			ns = append(ns, n)
		}
	}
	return ns
}

// news are the numbers with a device that was not there before.
func (t table) news() (ns []int) {
	for _, n := range slices.Sorted(maps.Keys(t.then)) {
		if !t.same(n) {
			ns = append(ns, n)
		}
	}
	return ns
}

func labels(ns []int) string {
	var l []string
	for _, n := range ns {
		l = append(l, portlabel.Label(n))
	}
	return strings.Join(l, ", ")
}

// counted is "1 defined system", "4 defined systems".
func counted(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

// note says what was not taken and why: left what the backup has and nobody chose, noRights
// the numbers of a right the backup has for another device. has: the backup has the kind,
// and users.
func (p *Plan) note(left []string, chosen Pick, has, hasUsers bool, kind string, t table, noRights []int) {
	if len(left) > 0 {
		p.Notes = append(p.Notes, "Not restored: "+strings.Join(left, ", "))
	}
	if chosen.any() && !has {
		p.Notes = append(p.Notes, "The backup has no "+kind+": nothing was changed there")
	}
	if chosen.Rights && has && !hasUsers {
		p.Notes = append(p.Notes, "The backup has no users: no access rights to "+kind+" were restored")
	}
	if len(noRights) > 0 {
		p.Notes = append(p.Notes, "Access rights not restored, as another device is at the number now: "+labels(noRights))
	}
	if ns := t.news(); t.settings && !t.rights && len(ns) > 0 {
		p.Notes = append(p.Notes, "Nobody but administrators has a right now to: "+labels(ns))
	}
}

func (p *Plan) lost(ns []int) {
	if len(ns) > 0 {
		p.Notes = append(p.Notes, "The login servers give no right any more to: "+labels(ns))
	}
}

// systems makes up the systems' part: out (Prepare's) becomes what is to be written in the
// end.
func (p *Plan) systems(files, out map[string][]byte, dir string, c Pick, foreign bool, r *rule) (err error) {
	// The backup's, as far as anyone wants them; the unit's: none it can be sure of, if
	// their file cannot be read.
	_, has := files[systems.File]
	then, bad := defsIn(files)
	if bad != nil && c.any() {
		return fmt.Errorf("the systems: %w", bad)
	}
	nowDefs, _ := systems.LoadDefs(dir)
	users, hasUsers := files["users.json"]
	t := table{settings: c.Settings && has, rights: c.Rights && has && hasUsers, foreign: foreign,
		now: byNumber(nowDefs, systemAt), then: byNumber(then, systemAt)}

	backups := map[string]auth.User{}
	if hasUsers {
		if backups, err = auth.UsersIn(users); err != nil {
			return fmt.Errorf("the users: %w", err)
		}
	}
	given := map[int]bool{} // where the backup gives a right
	for _, u := range backups {
		for k, l := range u.Systems {
			if n, _ := strconv.Atoi(k); portlabel.IsSystem(n) && l != "" {
				given[n] = true
			}
		}
	}

	for n := range t.then {
		if r.gives(n) {
			given[n] = true
		}
	}

	if !c.Settings { // the keys go with them
		if _, ok := out[systems.KeysFile]; ok {
			delete(out, systems.KeysFile)
			p.Restored--
		}
		if _, ok := out[systems.File]; ok {
			delete(out, systems.File)
			p.Restored--
		}
	}
	if data, ok := out[systems.File]; ok {
		if out[systems.File], err = systems.RestoredIDs(data, then, dir); err != nil {
			return fmt.Errorf("the systems: %w", err)
		}
	}
	changed := t.changed()

	// The users, each with the rights the table gives.
	base, restored := out["users.json"]
	if !restored && len(changed) > 0 {
		if base, err = os.ReadFile(filepath.Join(dir, "users.json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("the unit's users: %w", err)
		}
	}
	if len(base) > 0 {
		units, err := auth.UsersAt(filepath.Join(dir, "users.json"))
		if err != nil {
			units = nil // nobody the rights could be known of
		}
		rights := func(may func(n int) bool) ([]byte, bool, error) {
			return auth.WithSystems(base, func(u auth.User) map[string]string {
				unit, backup := units[u.Name], backups[u.Name]
				if unit.UID != u.UID {
					unit.Systems = nil // another one of that name
				}
				var g map[string]string
				for n := portlabel.FirstSystem; n <= portlabel.LastSystem; n++ {
					k := strconv.Itoa(n)
					if l := t.right(n, unit.Systems[k], backup.Systems[k]); l != "" && may(n) {
						if g == nil {
							g = map[string]string{}
						}
						g[k] = l
					}
				}
				return g
			})
		}
		end, differs, err := rights(func(int) bool { return true })
		if err != nil {
			return fmt.Errorf("the users: %w", err)
		}
		if restored || differs {
			out["users.json"] = end
		}
		if len(changed) > 0 { // until the systems are there, only on what stays as it is
			start, _, err := rights(t.same)
			if err != nil {
				return fmt.Errorf("the users: %w", err)
			}
			p.first = append(p.first, File{"users.json", start})
		}
	}
	mothership, skipped, err := p.mothership(files, out, dir, t)
	if err != nil {
		return err
	}
	if len(changed) > 0 {
		held := map[string][]byte{}
		addHeld(held, dir, sysport.LogsHeldFile, portlabel.FirstSystem, changed)
		p.held = append(p.held, File{sysport.LogsHeldFile, held[sysport.LogsHeldFile]})
		p.forget = true // the servers' rights go by number
		none, err := mpolicy.EncodeSystems("none")
		if err != nil {
			return err
		}
		p.first = append(p.first, File{mpolicy.SystemsFile, none})
		if out[mpolicy.SystemsFile], err = mpolicy.EncodeSystems(mothership); err != nil {
			return err
		}
	}

	var left []string
	switch {
	case c.Settings:
	case bad != nil:
		left = append(left, "the defined systems (their file is damaged)")
	case len(then) > 0:
		left = append(left, counted(len(then), "defined system"))
	}
	if !c.Rights && len(given) > 0 {
		left = append(left, "the access rights to defined systems")
	}
	var noRights []int
	if t.rights && !t.settings {
		for _, n := range slices.Sorted(maps.Keys(given)) {
			if !t.same(n) {
				noRights = append(noRights, n)
			}
		}
	}
	lost := r.part(t, portlabel.FirstSystem, portlabel.LastSystem)
	p.note(left, c, has, hasUsers, "defined systems", t, noRights)
	if skipped {
		p.Notes = append(p.Notes, "The mothership's right to the systems was not restored: it is for all of them, and not all are the same")
	}
	p.lost(lost)
	if ns := t.weak(); len(ns) > 0 {
		p.Notes = append(p.Notes, "Taken for the same device by address alone, as a host key is not known: "+labels(ns))
	}
	return nil
}

// mothership makes up how far a mothership may go on the systems, all of them at once: value
// is what holds after the restore. skipped: the backup's was wanted, and is another.
func (p *Plan) mothership(files, out map[string][]byte, dir string, t table) (value string, skipped bool, err error) {
	unit, _ := mpolicy.LoadSystems(filepath.Join(dir, mpolicy.SystemsFile)) // damaged: none
	unit = mpolicy.EffectiveSystems(unit)
	backup := "none"
	if data, ok := out[mpolicy.SystemsFile]; ok {
		v, err := systemsSetting(data)
		if err != nil {
			return "", false, err
		}
		backup = mpolicy.EffectiveSystems(v)
	}
	drop := func() {
		if _, ok := out[mpolicy.SystemsFile]; ok {
			delete(out, mpolicy.SystemsFile)
			p.Restored--
		}
	}
	value = unit
	switch {
	case t.settings && t.rights:
		value = backup
	case t.settings:
		drop()
		if len(t.news()) > 0 {
			value = "none"
		}
	case t.rights:
		all := len(t.now) > 0
		for n := range t.now {
			all = all && t.same(n)
		}
		if all {
			value = backup
		} else {
			skipped = backup != unit
			drop()
		}
	default:
		drop()
	}
	if _, ok := out[mpolicy.SystemsFile]; !ok && value != unit {
		if out[mpolicy.SystemsFile], err = mpolicy.EncodeSystems(value); err != nil {
			return "", false, err
		}
	}
	return value, skipped, nil
}

// usbAt is a USB console's number, and what tells its adapter, by which its port knows it.
func usbAt(d usbport.Def) (int, device) {
	id := fmt.Sprintf("%s %s:%s %q %s", d.By, d.ID.Vendor, d.ID.Product, d.ID.Serial, d.ID.Iface)
	if d.By == usbport.BySocket {
		id += " " + d.ID.Path
	}
	return d.N, device{at: id, loose: d.By == usbport.BySocket}
}

// usb makes up the USB consoles' part, their rights with it: one file. has: the unit has any.
// out is what else is written.
func (p *Plan) usb(files, out map[string][]byte, dir string, c Pick, has, foreign bool, r *rule) error {
	data, there := files[usbport.File]
	users, hasUsers := files["users.json"]
	var then []usbport.Def
	var bad error
	if there {
		if then, bad = usbport.Parse(data); bad != nil && c.any() {
			return fmt.Errorf("the USB consoles: %w", bad)
		}
	}
	now, broken := usbport.Load(dir) // none it can be sure of, if the file cannot be read
	t := table{settings: c.Settings && there, rights: c.Rights && there && hasUsers, foreign: foreign,
		now: byNumber(now, usbAt), then: byNumber(then, usbAt)}

	// Whose a right is: of the unit's, of who is there now and afterwards; of the backup's, of
	// who is there in the backup and afterwards.
	units, unknown := auth.UsersAt(filepath.Join(dir, "users.json"))
	if errors.Is(unknown, os.ErrNotExist) {
		unknown = nil
	}
	after, err := units, error(nil)
	if data, ok := out["users.json"]; ok {
		after, err = auth.UsersIn(data)
	}
	var backups map[string]auth.User
	if err == nil && hasUsers {
		backups, err = auth.UsersIn(users)
	}
	if err != nil {
		return fmt.Errorf("the users: %w", err)
	}
	is := func(list map[string]auth.User, r usbport.Right) bool {
		u, ok := list[r.User]
		return ok && u.UID == r.UID
	}
	given := map[int]bool{} // where the backup gives a right
	backup := map[int]map[string]usbport.Right{}
	for _, d := range then {
		backup[d.N] = map[string]usbport.Right{}
		for _, r := range d.Rights {
			given[d.N] = true
			if is(backups, r) && is(after, r) {
				backup[d.N][r.User] = r
			}
		}
	}
	for n := range t.then {
		if r.gives(n) {
			given[n] = true
		}
	}
	unit := map[int]map[string]usbport.Right{}
	for _, d := range now {
		unit[d.N] = map[string]usbport.Right{}
		for _, r := range d.Rights {
			if (unknown != nil || is(units, r)) && is(after, r) {
				unit[d.N][r.User] = r
			}
		}
	}

	defs := slices.Clone(now)
	if t.settings {
		defs = slices.Clone(then)
		usbport.RestoredIDs(dir, defs)
	}
	for i, d := range defs {
		all := maps.Clone(unit[d.N])
		if all == nil {
			all = map[string]usbport.Right{}
		}
		maps.Copy(all, backup[d.N])
		var rights []usbport.Right
		for _, name := range slices.Sorted(maps.Keys(all)) {
			if l := t.right(d.N, unit[d.N][name].Level, backup[d.N][name].Level); l != "" {
				rights = append(rights, usbport.Right{User: name, UID: all[name].UID, Level: l})
			}
		}
		defs[i].Rights = rights
	}
	if changed := t.changed(); len(changed) > 0 {
		lists := map[string][]byte{}
		addHeld(lists, dir, usbport.LogsHeldFile, portlabel.FirstUSB, changed)
		p.held = append(p.held, File{usbport.LogsHeldFile, lists[usbport.LogsHeldFile]})
		p.forget = true
	}
	if has && (t.settings || broken == nil && len(now) > 0) {
		end, err := usbport.Encode(defs)
		if err != nil {
			return err
		}
		if was, err := usbport.Encode(now); t.settings || err != nil || string(was) != string(end) {
			if len(end) > MaxFile {
				return errors.New("the USB consoles, with the rights on them, are too many")
			}
			p.consoles = append(p.consoles, File{usbport.File, end})
		}
	}

	var left []string
	switch {
	case c.Settings:
	case bad != nil:
		left = append(left, "the USB consoles (their file is damaged)")
	case len(then) > 0:
		left = append(left, counted(len(then), "USB console"))
	}
	if !c.Rights && len(given) > 0 {
		left = append(left, "the access rights to USB consoles")
	}
	var noRights, bySocket []int
	for _, n := range slices.Sorted(maps.Keys(given)) {
		switch {
		case !t.rights:
		case t.strange(n):
			bySocket = append(bySocket, n)
		case !t.settings && !t.same(n):
			noRights = append(noRights, n)
		}
	}
	lost := r.part(t, portlabel.FirstUSB, portlabel.LastUSB)
	p.note(left, c, there, hasUsers, "USB consoles", t, noRights)
	if len(bySocket) > 0 {
		p.Notes = append(p.Notes, "Access rights not restored, as these are told by their socket alone and the backup is not known to be from this unit: "+labels(bySocket))
	}
	p.lost(lost)
	return nil
}

// defsIn are the systems in a backup's files.
func defsIn(files map[string][]byte) (defs []systems.Def, err error) {
	data, ok := files[systems.File]
	if !ok {
		return nil, nil
	}
	err = inFolder(systems.File, data, func(dir string) (err error) {
		defs, err = systems.LoadDefs(dir)
		return err
	})
	return defs, err
}

func systemsSetting(data []byte) (v string, err error) {
	err = inFolder(mpolicy.SystemsFile, data, func(dir string) (err error) {
		v, err = mpolicy.LoadSystems(filepath.Join(dir, mpolicy.SystemsFile))
		return err
	})
	return v, err
}

// inFolder has read read data as the file name in a folder of its own.
func inFolder(name string, data []byte, read func(dir string) error) error {
	tmp, err := os.MkdirTemp("", "con-settings-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := os.WriteFile(filepath.Join(tmp, name), data, 0o600); err != nil {
		return err
	}
	return read(tmp)
}
