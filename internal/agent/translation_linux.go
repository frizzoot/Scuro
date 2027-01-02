package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"scuro/internal/translation"
)

// translators is where the kernel keeps its list of translators.
const translators = "/proc/sys/fs/binfmt_misc"

// SetupTranslation lets the kernel run the programs of an image that are for
// another processor. It must come before the first program of the image. Most
// images have programs for this VM, and nothing happens.
func SetupTranslation() error {
	f, err := readTranslation("/"+translation.Path, translation.Interpreter)
	if f == nil || err != nil {
		return err
	}
	err = syscall.Mount("binfmt_misc", translators, "binfmt_misc", nosuidNodevNoexec, "")
	if errors.Is(err, syscall.ENODEV) || errors.Is(err, syscall.ENOENT) {
		return fmt.Errorf("the programs of this image are for %s, and its kernel cannot run them. Build the image again with a newer kernel", f.Programs)
	}
	if err != nil {
		return fmt.Errorf("mount %s: %w", translators, err)
	}
	entry := translation.Registration + f.Interpreter + translation.Flags
	if err := os.WriteFile(translators+"/register", []byte(entry), 0); err != nil {
		return fmt.Errorf("register the translator: %w", err)
	}
	// The kernel uses its list only while the file system is mounted. Nobody has to
	// change it after this.
	if err := syscall.Mount("", translators, "", syscall.MS_REMOUNT|syscall.MS_RDONLY|nosuidNodevNoexec, ""); err != nil {
		return fmt.Errorf("protect %s: %w", translators, err)
	}
	translationEnv = []string{translation.Env}
	Logf("the programs of this image are for %s. %s translates them", f.Programs, f.Interpreter)
	return nil
}

// readTranslation reads what the host wrote about the translator of the image, and
// checks that the image has exactly this one. Without the file it returns nil.
func readTranslation(path, interpreter string) (*translation.File, error) {
	marker, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer marker.Close()
	data, err := io.ReadAll(io.LimitReader(marker, translation.MaxSize+1))
	if err != nil {
		return nil, err
	}
	f, err := translation.Parse(data)
	if err != nil {
		return nil, err
	}
	program, err := os.Open(interpreter)
	if err != nil {
		return nil, fmt.Errorf("the image has no translator for its %s programs: %w", f.Programs, err)
	}
	defer program.Close()
	st, err := program.Stat()
	if err != nil {
		return nil, err
	}
	sum, err := translation.Digest(program, st.Size())
	if err != nil {
		return nil, err
	}
	if sum != f.SHA256 {
		return nil, fmt.Errorf("the translator %s does not match the signed image", interpreter)
	}
	return f, nil
}
