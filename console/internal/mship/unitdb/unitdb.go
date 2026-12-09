// SPDX-License-Identifier: GPL-2.0-only

// Package unitdb makes the two documents mothership decides for its units (design 10,
// 11), and signs each with the CA, under a context of its own, so that any mothership may
// hand a unit the primary's copy and none can alter it unnoticed: the unit's database
// (Build, Sign: its motherships and its ports' tags) and the tag database (BuildTags,
// SignTags: every tag, the same for every unit). Each carries its content hash
// (ContentHash, TagsHash), by which mothership sends a unit only a document it does not
// hold.
//
// A unit database's version is Meta.UnitDBVersion: any update that changes what Build
// returns for a unit (the Mothership records, a device's port tags) must raise it in the
// same Update; the tag database's is Meta.TagDBVersion, raised by any change of the tags.
// Generation is Meta.Generation. A unit keeps the copy of each with the highest
// (generation, version).
package unitdb

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"con-ng/console/internal/mship/ca"
	"con-ng/console/internal/mship/link"
	"con-ng/console/internal/mship/store"
)

// Build returns the unit database for the device: its id, the motherships in the database
// and the tags of every port of the device that has some (PortTags, whatever the unit's
// number of ports: a unit shows its own). Tags and Ports stay empty, for units of
// test13-16 (link.UnitDB). It carries no hash: the caller sets one (ContentHash).
func Build(v *store.View, deviceID string, now time.Time) link.UnitDB {
	meta := v.Meta()
	ms := v.Motherships()
	out := link.UnitDB{
		Version:     meta.UnitDBVersion,
		Generation:  meta.Generation,
		Device:      deviceID,
		Issued:      now.UTC(),
		Motherships: make([]link.MothershipEntry, 0, len(ms)),
		Tags:        []link.Tag{},
		Ports:       map[string][]string{},
		PortTags:    map[string][]uint16{},
	}
	for _, m := range ms {
		out.Motherships = append(out.Motherships, link.MothershipEntry{ID: m.ID, Name: m.Name, Address: m.Address, Role: m.Role})
	}
	if d, ok := v.Device(deviceID); ok {
		for p, ids := range d.PortTags {
			if len(ids) > 0 {
				out.PortTags[strconv.Itoa(p)] = ids
			}
		}
	}
	return out
}

// BuildTags returns the tag database: every tag, by name.
func BuildTags(v *store.View, now time.Time) link.TagDB {
	meta := v.Meta()
	tags := v.Tags()
	out := link.TagDB{Version: meta.TagDBVersion, Generation: meta.Generation, Issued: now.UTC(),
		TagList: make([]link.Tag, 0, len(tags))}
	for _, t := range tags {
		out.TagList = append(out.TagList, link.Tag{ID: t.ID, Name: t.Name, Color: t.Color, Comment: t.Comment})
	}
	return out
}

// WithoutTags is db as a unit whose hello's can lacks "db" gets it: port_tags empty (and
// no tag database). Such a unit cannot show tags, and its database must fit in a control
// message (64 KiB).
func WithoutTags(db link.UnitDB) link.UnitDB {
	db.PortTags = map[string][]uint16{}
	return db
}

// ErrTooLarge: a document would be over link.MaxUnitDB bytes; it is not signed.
var ErrTooLarge = errors.New("over 1 MiB")

// ContentHash is db's content hash: SHA-384 of its JSON as Sign encodes it, with the
// version, the time of issue and the hash field left out (zero), in lower-case hex. Two
// databases of the same content (generation, device, motherships and port tags) have the
// same hash whatever their version, so mothership sends a unit a database only when the
// unit holds another content. "" only if db cannot be encoded, which a database Build
// makes always can: an empty hash is never taken as a match.
func ContentHash(db link.UnitDB) string {
	db.Version, db.Issued, db.ContentHash = 0, time.Time{}, ""
	return hashOf(db)
}

// TagsHash is the tag database's content hash, as ContentHash is the unit database's:
// SHA-384 of its JSON as SignTags encodes it, without version, time of issue and hash.
func TagsHash(db link.TagDB) string {
	db.Version, db.Issued, db.ContentHash = 0, time.Time{}, ""
	return hashOf(db)
}

func hashOf(doc any) string {
	b, err := encode(doc)
	if err != nil {
		return ""
	}
	h := sha512.Sum384(b)
	return hex.EncodeToString(h[:])
}

// ShortHash is the first 12 hex digits of a content hash, as people are shown it.
func ShortHash(h string) string {
	return h[:min(len(h), 12)]
}

// encode is a document's JSON as it is signed: <, > and & kept as they are (escaped, each
// would take six bytes, and 1024 tags at the limits of design 10 would no longer fit).
func encode(doc any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Sign marshals db (encode) and signs those exact bytes with the CA, under the context
// link.UnitDBContext; SignedDB.DB is the bytes signed. A database over link.MaxUnitDB is
// ErrTooLarge.
func Sign(c *ca.CA, db link.UnitDB) (link.SignedDB, error) {
	return sign(c, db, link.UnitDBContext, "the unit's database")
}

// SignTags is Sign for the tag database, under the context link.TagDBContext.
func SignTags(c *ca.CA, db link.TagDB) (link.SignedDB, error) {
	return sign(c, db, link.TagDBContext, "the tag database")
}

func sign(c *ca.CA, doc any, context, what string) (link.SignedDB, error) {
	b, err := encode(doc)
	if err != nil {
		return link.SignedDB{}, err
	}
	if len(b) > link.MaxUnitDB {
		return link.SignedDB{}, fmt.Errorf("%s would be %w (%d bytes)", what, ErrTooLarge, len(b))
	}
	sig, err := c.Sign(context, b)
	if err != nil {
		return link.SignedDB{}, err
	}
	return link.SignedDB{DB: b, Sig: sig}, nil
}
