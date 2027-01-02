package daemon

import (
	"errors"
	"fmt"
	"math"
	"os"
	"reflect"
	"sort"
	"strings"
	"time"

	"scuro/internal/credential"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

func (d *Daemon) typedSecretOperation(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	allowed := helperipc.Request{Op: req.Op}
	switch req.Op {
	case helperipc.OpSecretSetTyped:
		allowed.Name, allowed.Credential, allowed.SecretRevision = req.Name, req.Credential, req.SecretRevision
		allowed.SecretCreateOnly = req.SecretCreateOnly
	}
	if !reflect.DeepEqual(req, allowed) {
		return fail(errors.New("unexpected fields for typed secret operation"))
	}
	if req.Op == helperipc.OpSecretListTyped {
		list, unread, err := d.listTypedSecrets(uid)
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{TypedSecrets: list, Unread: unread, SecretsLocked: d.Secrets.Locked()}
	}
	var err error
	if req.Credential == nil {
		err = errors.New("typed credential payload required")
	} else {
		err = d.writeTypedSecret(uid, req.Name, *req.Credential, req.SecretRevision, req.SecretCreateOnly)
	}
	if err != nil {
		return fail(err)
	}
	d.Log.Info("typed secret updated", "secret", req.Name, "operation", req.Op, "by_uid", uid)
	return helperipc.Response{}
}

// writeTypedSecret checks create-only and revision guards under the store lock.
// Existing CLI sets retain their unconditional replacement behavior by default.
func (d *Daemon) writeTypedSecret(uid int, name string, payload credential.Record, expectedRevision uint64, createOnly bool) error {
	if d.Secrets == nil {
		return errors.New("secrets are unavailable on this daemon")
	}
	if !policy.ValidName(name) {
		return errors.New("invalid secret name")
	}
	if err := payload.Validate(); err != nil {
		return err
	}
	if createOnly && expectedRevision != 0 {
		return errors.New("a new secret cannot have a revision to replace")
	}
	s := d.Secrets
	s.mu.Lock()
	defer s.mu.Unlock()
	owner, revision := uid, uint64(1)
	old, err := s.read(name)
	switch {
	case err == nil:
		if !d.secretAllowed(uid, old.Owner) {
			return fmt.Errorf("secret %s belongs to another user", name)
		}
		if createOnly {
			return errors.New("a secret with that name already exists. Open it to change its value")
		}
		if old.Type != payload.Type {
			return errors.New("the type of a secret cannot change. Make a new secret, and name it in the policies that use this one")
		}
		if expectedRevision != 0 && expectedRevision != old.Revision {
			return errors.New("the secret changed at the same time. Check it with scuro secret ls before the next try")
		}
		if old.Revision == math.MaxUint64 {
			return errors.New("the secret was changed too often. Remove it and set it again")
		}
		owner, revision = old.Owner, old.Revision+1
	case errors.Is(err, os.ErrNotExist):
		if expectedRevision != 0 {
			return errors.New("secret revision does not exist")
		}
		n, err := s.count()
		if err != nil {
			return err
		}
		if n >= MaxSecrets {
			return fmt.Errorf("there are already %d secrets", MaxSecrets)
		}
		own, err := s.countOwner(owner)
		if err != nil {
			return err
		}
		if own >= MaxSecretsPerOwner {
			return fmt.Errorf("this user already has %d secrets", MaxSecretsPerOwner)
		}
	default:
		return s.forUser(uid, name, err)
	}
	return s.write(storedSecret{Name: name, Owner: owner, Set: time.Now().Unix(),
		Version: typedSecretVersion, Type: payload.Type, Schema: payload.Schema,
		Revision: revision, Bytes: payload.Bytes(), Payload: &payload})
}

// namesLocked only enumerates metadata names; callers hold s.mu.
func (s *Secrets) namesLocked() ([]string, error) {
	var names []string
	if s.dir == "" {
		for name := range s.mem {
			names = append(names, name)
		}
	} else {
		entries, err := os.ReadDir(s.dir)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if n, ok := strings.CutSuffix(e.Name(), ".json"); ok && e.Type().IsRegular() {
				names = append(names, n)
			}
		}
	}
	sort.Strings(names)
	return names, nil
}

func (d *Daemon) listTypedSecrets(uid int) ([]helperipc.TypedSecretInfo, []helperipc.Unread, error) {
	if d.Secrets == nil {
		return nil, nil, errors.New("secrets are unavailable on this daemon")
	}
	s := d.Secrets
	s.mu.Lock()
	defer s.mu.Unlock()
	names, err := s.namesLocked()
	if err != nil {
		return nil, nil, err
	}
	users := d.secretUsage()
	locked := s.locked
	var out []helperipc.TypedSecretInfo
	var unread []helperipc.Unread
	for _, name := range names {
		v, err := s.meta(name)
		if err != nil {
			if owner := savedOwner(s.path(name)); d.secretAllowed(uid, owner) {
				unread = append(unread, helperipc.Unread{Name: name, Problem: err.Error()})
			}
			continue
		}
		if !d.secretAllowed(uid, v.Owner) {
			continue
		}
		out = append(out, helperipc.TypedSecretInfo{
			SecretInfo: helperipc.SecretInfo{Name: name, OwnerUID: v.Owner, Bytes: v.publicBytes(),
				Set: v.Set, Sealed: v.sealedOnDisk, Locked: locked && v.sealedOnDisk, UsedBy: users[secretKey{v.Owner, name}]},
			Type: v.kind(), Schema: credential.Schema, Revision: v.Revision,
			Fields: v.kind().FieldNames(),
		})
	}
	return out, unread, nil
}
