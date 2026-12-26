package daemon

import "scuro/internal/credential"

// setSecret stores a General value, as `scuro secret set NAME` does.
func (d *Daemon) setSecret(uid int, name, value string) error {
	p, err := credential.NewScalar(credential.Opaque, value)
	if err != nil {
		return err
	}
	return d.writeTypedSecret(uid, name, p, 0, false)
}

func (d *Daemon) setTypedSecret(uid int, name string, payload credential.Record, expectedRevision uint64) error {
	return d.writeTypedSecret(uid, name, payload, expectedRevision, false)
}
