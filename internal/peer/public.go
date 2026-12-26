package peer

import (
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"scuro/internal/channelkey"
)

// PublicIdentityFile is published by the helper, not supplied by the daemon.
const PublicIdentityFile = "peer-identity.pub"

func PublishIdentity(dir string, key channelkey.PublicKey) error {
	if len(key) != channelkey.PublicKeySize {
		return errors.New("invalid peer public key")
	}
	return writePublicFile(dir, PublicIdentityFile, []byte(hex.EncodeToString(key)+"\n"))
}

// ReadIdentity is for the pairing CLI. Only root may publish its input; a
// daemon-supplied identity would let that daemon substitute a key at pairing.
func ReadIdentity(dir string) (channelkey.PublicKey, error) {
	f, err := os.OpenFile(filepath.Join(dir, PublicIdentityFile), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, errors.New("peer public identity must be a root-owned regular file, not writable by others")
	}
	b, err := io.ReadAll(io.LimitReader(f, channelkey.PublicKeySize*2+2))
	if err != nil {
		return nil, err
	}
	return parsePublicIdentity(b)
}

func parsePublicIdentity(b []byte) (channelkey.PublicKey, error) {
	if len(b) != channelkey.PublicKeySize*2+1 || b[len(b)-1] != '\n' {
		return nil, errors.New("invalid peer public identity")
	}
	key, err := hex.DecodeString(string(b[:len(b)-1]))
	if err != nil || len(key) != channelkey.PublicKeySize {
		return nil, errors.New("invalid peer public identity")
	}
	return channelkey.PublicKey(key), nil
}
