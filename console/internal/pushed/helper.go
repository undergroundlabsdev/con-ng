// SPDX-License-Identifier: GPL-2.0-only

package pushed

import (
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// The helper: con-uplink's program with "pushed-new" or "pushed-open", which the console service
// runs under its own account, for a key pair and for each list. (The service itself does not
// check signatures: on the Opengear it has no OpenSSL.) All goes through pipes, nothing is an
// argument or a file.
//
// pushed-open reads four parts, each after its length in four bytes, big-endian: the CA's
// certificate (DER), the seed, where the list in use stands (40 bytes: generation, epoch, run,
// position; none at a start), the block. It writes "ok\n" and the list, or "refused: REASON\n".
// pushed-new writes the seed and the public key.

const (
	mostCert   = 32 << 10
	headerSize = kemAt - genAt
)

// WriteQuestion writes what pushed-open reads.
func WriteQuestion(w io.Writer, cert, seed []byte, inUse *Header, block []byte) error {
	var at []byte
	if inUse != nil {
		at = binary.BigEndian.AppendUint64(at, inUse.Generation)
		at = binary.BigEndian.AppendUint64(at, inUse.Epoch)
		at = append(at, inUse.Run[:]...)
		at = binary.BigEndian.AppendUint64(at, inUse.Position)
	}
	for _, p := range [][]byte{cert, seed, at, block} {
		if _, err := w.Write(binary.BigEndian.AppendUint32(nil, uint32(len(p)))); err != nil {
			return err
		}
		if _, err := w.Write(p); err != nil {
			return err
		}
	}
	return nil
}

func readPart(r io.Reader, most int) ([]byte, error) {
	var n [4]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, fmt.Errorf("the question ends early: %w", err)
	}
	size := binary.BigEndian.Uint32(n[:])
	if size > uint32(most) {
		return nil, fmt.Errorf("a part of %d bytes, at most %d", size, most)
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, fmt.Errorf("the question ends early: %w", err)
	}
	return b, nil
}

// HelpOpen is pushed-open.
func HelpOpen(in io.Reader, out io.Writer) error {
	der, err := readPart(in, mostCert)
	if err != nil {
		return err
	}
	seed, err := readPart(in, SeedSize)
	if err != nil {
		return err
	}
	at, err := readPart(in, headerSize)
	if err != nil {
		return err
	}
	block, err := readPart(in, MostList+Overhead)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return errors.New("the CA's certificate cannot be read")
	}
	var inUse *Header
	switch len(at) {
	case 0:
	case headerSize:
		inUse = &Header{Generation: binary.BigEndian.Uint64(at), Epoch: binary.BigEndian.Uint64(at[8:]), Position: binary.BigEndian.Uint64(at[32:])}
		copy(inUse.Run[:], at[16:])
	default:
		return fmt.Errorf("a place of %d bytes", len(at))
	}
	list, err := Open(cert, seed, block, inUse)
	if err != nil {
		_, err = fmt.Fprintf(out, "refused: %v\n", err)
		return err
	}
	if _, err := io.WriteString(out, "ok\n"); err != nil {
		return err
	}
	_, err = out.Write(list)
	return err
}

// HelpNew is pushed-new.
func HelpNew(out io.Writer) error {
	seed, public, err := NewPair()
	if err != nil {
		return err
	}
	_, err = out.Write(append(seed, public...))
	return err
}
