// The issuer and the gateway share a private directory on the Linux node.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"bebes.local/protocol/profile"
	"bebes.local/protocol/wire"
)

type account struct {
	User string `json:"user"`
	Slot byte   `json:"slot"`
	Link string `json:"invite,omitempty"`
}

type roster []account

func validUser(id string) bool {
	n, err := strconv.ParseUint(id, 10, 63)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == id
}

func privateDir(dir string, create bool) error {
	if create {
		if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errors.New("registry directory must be private (0700)")
	}
	return nil
}

func loadAccounts(dir string) (roster, error) {
	if err := privateDir(dir, false); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "users.json")
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 1<<20 {
		return nil, errors.New("invalid private registry file")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rows roster
	if json.Unmarshal(b, &rows) != nil || rows == nil {
		return nil, errors.New("invalid registry")
	}
	seenID := map[string]bool{}
	seenSlot := map[byte]bool{}
	tokens := map[[32]byte]bool{}
	for _, a := range rows {
		if !validUser(a.User) || a.Slot < 2 || a.Slot == 255 || seenID[a.User] || seenSlot[a.Slot] {
			return nil, errors.New("invalid or duplicate account")
		}
		seenID[a.User] = true
		seenSlot[a.Slot] = true
		if a.Link != "" {
			p, err := profile.Parse(a.Link)
			if err != nil || tokens[p.Token] {
				return nil, errors.New("invalid or duplicate credential")
			}
			tokens[p.Token] = true
		}
	}
	return rows, nil
}

// Install a complete fsynced file. A client export never overwrites a different file.
func writePrivate(path string, data []byte, replace bool) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".bebes-write-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(data); err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if replace {
		err = os.Rename(tmp.Name(), path)
	} else {
		err = os.Link(tmp.Name(), path)
	}
	if err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func exportAccount(path string, p profile.Profile) error {
	if st, err := os.Lstat(path); err == nil {
		if st.Mode().IsRegular() {
			if old, e := loadProfile(path); e == nil && old == p {
				return nil
			}
		}
		return errors.New("destination already exists with other contents; choose a new private output file")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return writePrivate(path, []byte(p.Link()+"\n"), false)
}

func changeAccount(dir, id, endpoint, out string, revoke bool) error {
	return changeAccountMode(dir, id, endpoint, out, revoke, false)
}
func changeAccountMode(dir, id, endpoint, out string, revoke, quic bool) error {
	if dir == "" || !validUser(id) {
		return errors.New("supply a private -users directory and a numeric -user ID")
	}
	if !revoke && (endpoint == "" || out == "") {
		return errors.New("issue requires -endpoint and -profile output filename")
	}
	if err := privateDir(dir, !revoke); err != nil {
		return err
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".issuer.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	rows, err := loadAccounts(dir)
	if errors.Is(err, os.ErrNotExist) && !revoke {
		rows = roster{}
	} else if err != nil {
		return err
	}
	pos := -1
	for i := range rows {
		if rows[i].User == id {
			pos = i
			break
		}
	}
	var invite profile.Profile
	if revoke {
		if pos < 0 {
			return errors.New("unknown user")
		}
		if rows[pos].Link == "" {
			return nil
		}
		rows[pos].Link = ""
	} else {
		invite, err = profile.New(endpoint)
		invite.QUIC = quic
		if err != nil {
			return err
		}
		if pos >= 0 && rows[pos].Link != "" {
			old, _ := profile.Parse(rows[pos].Link)
			if old.Endpoint != invite.Endpoint || old.QUIC != quic {
				return errors.New("active account has another endpoint; revoke explicitly to change it")
			}
			return exportAccount(out, old)
		}
		if _, err = os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
			return errors.New("use a new output filename for a new credential")
		}
		if pos < 0 {
			var used [256]bool
			for _, a := range rows {
				used[a.Slot] = true
			}
			slot := 2
			for slot < 255 && used[slot] {
				slot++
			}
			if slot == 255 {
				return errors.New("address pool exhausted")
			}
			rows = append(rows, account{User: id, Slot: byte(slot)})
			pos = len(rows) - 1
		}
		rows[pos].Link = invite.Link()
	}
	data, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	if err = writePrivate(filepath.Join(dir, "users.json"), append(data, '\n'), true); err != nil {
		return err
	}
	if revoke {
		return nil
	}
	if err = exportAccount(out, invite); err != nil {
		return fmt.Errorf("registered; retry issue to export: %w", err)
	}
	return nil
}

func (rows roster) credentials() map[[32]byte]byte {
	result := make(map[[32]byte]byte, len(rows))
	for _, a := range rows {
		if a.Link == "" {
			continue
		}
		p, _ := profile.Parse(a.Link)
		if !p.QUIC {
			result[sha256.Sum256(p.Token[:])] = a.Slot
		}
	}
	return result
}

func readCredential(r io.Reader) ([32]byte, error) {
	token, err := wire.ReadHelloToken(r)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(token[:]), nil
}
