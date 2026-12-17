package mimic

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// The keychains' file (ADR 0057's durable store, as a file): passkeys.store names it, on a volume that only mimic
// writes. It holds every keychain's credentials as they are in memory: the public part in the clear and the private key
// sealed under the passkey key (keys.secret), bound to its keychain and credential id. A restart reads it back, so a
// passkey that a person registered at a hub still signs in after mimic is updated. Each change is written whole, to a
// temporary file in the same folder that then replaces the old one, so a crash leaves the old file or the new one. The
// plugs are not kept: a session plugs its keychain in again after a restart.

const keychainsSchema = 1

type storedCredential struct {
	ID         string    `json:"id"`
	RPID       string    `json:"rp_id"`
	UserHandle string    `json:"user_handle"`
	UserName   string    `json:"user_name"`
	Counter    uint32    `json:"counter"`
	Created    time.Time `json:"created"`
	Public     string    `json:"public_key"`
	Sealed     string    `json:"sealed_private_key"`
}

type storedKeychains struct {
	Schema    int                           `json:"schema"`
	Keychains map[string][]storedCredential `json:"keychains"`
}

// load reads the keychains' file, when the config names one. A missing file is an empty store (the first start); a file
// that cannot be read is an error, so mimic does not start and overwrite it. It also proves that the folder takes a new
// file, so a volume that is read-only fails the start and not the first registration.
func (pk *passkeys) load() (int, error) {
	if pk.cfg.Store == "" {
		return 0, nil
	}
	raw, err := os.ReadFile(filepath.Clean(pk.cfg.Store))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return 0, fmt.Errorf("passkeys.store: %w", err)
	default:
		var f storedKeychains
		if err := json.Unmarshal(raw, &f); err != nil {
			return 0, fmt.Errorf("passkeys.store: %s is not the keychains' file: %w", pk.cfg.Store, err)
		}
		if f.Schema != keychainsSchema {
			return 0, fmt.Errorf("passkeys.store: %s has schema %d, not %d", pk.cfg.Store, f.Schema, keychainsSchema)
		}
		for chain, list := range f.Keychains {
			for i, sc := range list {
				c, err := sc.credential()
				if err != nil {
					return 0, fmt.Errorf("passkeys.store: %s, keychain %q, credential %d: %w", pk.cfg.Store, chain, i, err)
				}
				pk.chains[chain] = append(pk.chains[chain], c)
			}
		}
	}
	probe, err := os.CreateTemp(filepath.Dir(pk.cfg.Store), ".keychains-probe-*")
	if err != nil {
		return 0, fmt.Errorf("passkeys.store: the folder of %s takes no new file: %w", pk.cfg.Store, err)
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())
	n := 0
	for _, list := range pk.chains {
		n += len(list)
	}
	return n, nil
}

func (sc storedCredential) credential() (*credential, error) {
	var c credential
	var err error
	if c.ID, err = b64(sc.ID); err != nil || len(c.ID) == 0 {
		return nil, errors.New("id is not base64url")
	}
	if c.UserHandle, err = b64(sc.UserHandle); err != nil {
		return nil, errors.New("user_handle is not base64url")
	}
	if c.Public, err = b64(sc.Public); err != nil || len(c.Public) != 65 {
		return nil, errors.New("public_key is not an uncompressed P-256 point")
	}
	if c.sealed, err = b64(sc.Sealed); err != nil || len(c.sealed) == 0 {
		return nil, errors.New("sealed_private_key is not base64url")
	}
	if sc.RPID == "" {
		return nil, errors.New("no rp_id")
	}
	c.RPID, c.UserName, c.Counter, c.Created = sc.RPID, sc.UserName, sc.Counter, sc.Created
	return &c, nil
}

// persistLocked writes every keychain to the file. The caller holds pk.mu. With no file in the config it does nothing.
func (pk *passkeys) persistLocked() error {
	if pk.cfg.Store == "" {
		return nil
	}
	f := storedKeychains{Schema: keychainsSchema, Keychains: map[string][]storedCredential{}}
	for chain, list := range pk.chains {
		if len(list) == 0 {
			continue
		}
		for _, c := range list {
			f.Keychains[chain] = append(f.Keychains[chain], storedCredential{
				ID: enc(c.ID), RPID: c.RPID, UserHandle: enc(c.UserHandle), UserName: c.UserName, Counter: c.Counter,
				Created: c.Created.UTC(), Public: enc(c.Public), Sealed: enc(c.sealed),
			})
		}
	}
	raw, err := json.MarshalIndent(f, "", " ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(pk.cfg.Store), ".keychains-*")
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			_ = os.Remove(tmp.Name())
		}
	}()
	if _, err := tmp.Write(append(raw, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), pk.cfg.Store); err != nil {
		return err
	}
	done = true
	return nil
}
