package imagebuild

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// The NVIDIA driver's user space comes from NVIDIA's own Debian archive,
// since Debian carries only an older driver branch. Its signing key is
// checked against a fixed fingerprint before apt is given it, and every
// driver package is installed at exactly the driver's version; the rest of
// the image still comes from the pinned Debian snapshot.

// nvidiaArchiveURL is NVIDIA's flat Debian archive for each release.
var nvidiaArchiveURL = map[string]string{
	"trixie": "https://developer.download.nvidia.com/compute/cuda/repos/debian13/x86_64",
}

// nvidiaKeyFile is the archive's public key, beside its index.
const nvidiaKeyFile = "8793F200.pub"

// nvidiaKeyFingerprint is the fingerprint of NVIDIA's archive signing key.
var nvidiaKeyFingerprint = "02182E60104FCDC26EAE1B8597A5D4CB8793F200"

// nvidiaPackages are the driver's user space and firmware, all at the
// driver's version. libcuda1 comes first: its version is the one looked up.
var nvidiaPackages = []string{"libcuda1", "nvidia-smi", "firmware-nvidia-gsp"}

// What Debian allows in a package name and in a version.
var (
	debNameRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)
	debVersionRE = regexp.MustCompile(`^[0-9][A-Za-z0-9.+~:-]*$`)
)

// prepareNVIDIA finds NVIDIA's build of driver version ver for release,
// writes a sandbox tree under dir that adds NVIDIA's archive to apt with
// its checked key, and returns the mkosi flags that use the tree and
// install the driver packages at exactly that build.
func (b *Builder) prepareNVIDIA(dir, release, ver string) ([]string, error) {
	base, ok := nvidiaArchiveURL[release]
	if !ok {
		return nil, fmt.Errorf("NVIDIA's archive has no repository for Debian %s", release)
	}
	b.Log.step("Looking up NVIDIA %s in NVIDIA's Debian archive", ver)
	key, err := b.download(base + "/" + nvidiaKeyFile)
	if err != nil {
		return nil, err
	}
	if key, err = checkedKey(key, nvidiaKeyFingerprint); err != nil {
		return nil, fmt.Errorf("cannot use NVIDIA's archive key: %w", err)
	}
	idx, err := b.downloadGzip(base + "/Packages.gz")
	if err != nil {
		return nil, err
	}
	debv := snapshotVersion([][]byte{idx}, nvidiaPackages[0], ver)
	if debv == "" {
		return nil, fmt.Errorf("NVIDIA's archive has no driver %s (%s). Use a version it lists", ver, nvidiaPackages[0])
	}
	// The names and the version go into apt's configuration. apt checks the
	// archive's signature itself, but only after it has read that.
	if !debVersionRE.MatchString(debv) {
		return nil, fmt.Errorf("NVIDIA's archive lists the driver version %q, which is not valid", debv)
	}
	names := packagesAt(idx, debv)
	for _, n := range names {
		if !debNameRE.MatchString(n) {
			return nil, fmt.Errorf("NVIDIA's archive lists the package name %q, which is not valid", n)
		}
	}
	flags := []string{"--sandbox-tree=" + dir}
	for _, pkg := range nvidiaPackages {
		if snapshotVersion([][]byte{idx}, pkg, ver) != debv {
			return nil, fmt.Errorf("%s %s is not in NVIDIA's archive", pkg, debv)
		}
		flags = append(flags, "--package="+pkg+"="+debv)
	}

	files := map[string]string{
		"etc/apt/keyrings/scuro-nvidia.asc":           string(key),
		"etc/apt/sources.list.d/scuro-nvidia.sources": "Types: deb\nURIs: " + base + "/\nSuites: /\nSigned-By: /etc/apt/keyrings/scuro-nvidia.asc\n",
		// Only this driver build comes from NVIDIA. Everything else in the
		// archive (CUDA toolkits, other drivers) ranks below Debian's.
		"etc/apt/preferences.d/scuro-nvidia": "Package: *\nPin: origin developer.download.nvidia.com\nPin-Priority: 100\n\n" +
			// apt takes a version pin only for named packages, so name every
			// package of this driver build.
			"Package: " + strings.Join(names, " ") + "\nPin: version " + debv + "\nPin-Priority: 990\n",
	}
	if err := os.RemoveAll(dir); err != nil {
		return nil, err
	}
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			return nil, err
		}
	}
	b.Log.note("NVIDIA user space %s from NVIDIA's archive (key %s)", debv, nvidiaKeyFingerprint)
	return flags, nil
}

// checkedKey returns the OpenPGP key in data, ASCII-armored, when it is
// exactly the one key with the fingerprint want. apt trusts every key of a
// key file, so a file that holds another key as well is refused.
func checkedKey(data []byte, want string) ([]byte, error) {
	if bytes.Contains(data, []byte(pgpBegin)) {
		var err error
		if data, err = pgpDearmor(data); err != nil {
			return nil, err
		}
	}
	packets, err := pgpPackets(data)
	if err != nil {
		return nil, err
	}
	if len(packets) == 0 || packets[0].tag != pgpPublicKey {
		return nil, errors.New("the file does not start with a public key")
	}
	fp, err := packets[0].fingerprint()
	if err != nil {
		return nil, err
	}
	if fp != want {
		return nil, fmt.Errorf("the fingerprint is %s, not the expected %s", fp, want)
	}
	for _, p := range packets[1:] {
		switch p.tag {
		case pgpSignature, pgpUserID, pgpSubkey, pgpUserAttribute:
			// A subkey counts only with a signature of the key; apt checks it.
		case pgpPublicKey:
			return nil, errors.New("the file holds more than one key")
		default:
			return nil, fmt.Errorf("the file holds an unexpected packet of type %d", p.tag)
		}
	}
	return pgpArmor(data), nil
}

// The OpenPGP packet types of a public key file (RFC 9580, section 5).
const (
	pgpSignature     = 2
	pgpPublicKey     = 6
	pgpUserID        = 13
	pgpSubkey        = 14
	pgpUserAttribute = 17
)

type pgpPacket struct {
	tag  int
	body []byte
}

// pgpPackets splits a binary key file into its packets. Every byte must
// belong to one.
func pgpPackets(data []byte) ([]pgpPacket, error) {
	var out []pgpPacket
	for len(data) > 0 {
		head := data[0]
		if head&0x80 == 0 || len(data) < 2 {
			return nil, errors.New("not an OpenPGP packet")
		}
		tag, size := int(head&0x3f), 0 // size counts the length bytes
		if head&0x40 != 0 {            // new format
			switch l := data[1]; {
			case l < 192:
				size = 1
			case l < 224:
				size = 2
			case l == 255:
				size = 5
			default:
				return nil, errors.New("partial-length key packet")
			}
		} else {
			tag >>= 2
			if head&3 == 3 {
				return nil, errors.New("unsupported packet length")
			}
			size = 1 << (head & 3)
		}
		if len(data) < 1+size {
			return nil, errors.New("short packet")
		}
		n, length := uint64(0), data[1:1+size]
		if head&0x40 != 0 && size == 5 {
			length = length[1:]
		}
		for _, c := range length {
			n = n<<8 | uint64(c)
		}
		if head&0x40 != 0 && size == 2 {
			n -= 192<<8 - 192
		}
		data = data[1+size:]
		if n > uint64(len(data)) {
			return nil, errors.New("short packet")
		}
		out = append(out, pgpPacket{tag, data[:n]})
		data = data[n:]
	}
	return out, nil
}

// fingerprint returns the v4 fingerprint of a key packet in upper-case hex.
func (p pgpPacket) fingerprint() (string, error) {
	if len(p.body) == 0 || p.body[0] != 4 {
		return "", errors.New("not a version 4 key")
	}
	if len(p.body) > 0xffff {
		return "", errors.New("key packet too long")
	}
	h := sha1.New()
	h.Write([]byte{0x99, byte(len(p.body) >> 8), byte(len(p.body))})
	h.Write(p.body)
	return strings.ToUpper(hex.EncodeToString(h.Sum(nil))), nil
}

const (
	pgpBegin = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
	pgpEnd   = "-----END PGP PUBLIC KEY BLOCK-----"
)

// pgpDearmor decodes the one ASCII-armored block in data.
func pgpDearmor(data []byte) ([]byte, error) {
	if bytes.Count(data, []byte(pgpBegin)) != 1 {
		return nil, errors.New("the file holds more than one key block")
	}
	_, rest, _ := strings.Cut(string(data), pgpBegin)
	block, _, ok := strings.Cut(rest, pgpEnd)
	if !ok {
		return nil, errors.New("unterminated armored key")
	}
	var b64, sum string
	headers, summed := true, false
	for i, l := range strings.Split(block, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "":
			headers = headers && i == 0 // what follows the BEGIN line on its own line
		case headers && strings.Contains(l, ":"):
		case summed:
			return nil, errors.New("data after the checksum of the armored key")
		case strings.HasPrefix(l, "="):
			sum, summed = l[1:], true
		default:
			headers = false
			b64 += l
		}
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("armored key: %w", err)
	}
	if summed && sum != pgpChecksum(raw) {
		return nil, errors.New("the armored key does not match its checksum")
	}
	return raw, nil
}

// pgpArmor writes a binary key as one ASCII-armored block.
func pgpArmor(raw []byte) []byte {
	var out bytes.Buffer
	out.WriteString(pgpBegin + "\n\n")
	for b64 := base64.StdEncoding.EncodeToString(raw); b64 != ""; {
		n := min(64, len(b64))
		out.WriteString(b64[:n] + "\n")
		b64 = b64[n:]
	}
	out.WriteString("=" + pgpChecksum(raw) + "\n" + pgpEnd + "\n")
	return out.Bytes()
}

// pgpChecksum is the CRC-24 of an armored block (RFC 9580, section 6.1).
func pgpChecksum(raw []byte) string {
	crc := uint32(0xb704ce)
	for _, c := range raw {
		crc ^= uint32(c) << 16
		for range 8 {
			if crc <<= 1; crc&0x1000000 != 0 {
				crc ^= 0x1864cfb
			}
		}
	}
	return base64.StdEncoding.EncodeToString([]byte{byte(crc >> 16), byte(crc >> 8), byte(crc)})
}

// packagesAt lists the packages in a Packages index that have exactly
// version v, sorted.
func packagesAt(idx []byte, v string) []string {
	var out []string
	cur := ""
	sc := bufio.NewScanner(bytes.NewReader(idx))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 2 {
			continue
		}
		switch f[0] {
		case "Package:":
			cur = f[1]
		case "Version:":
			if f[1] == v && cur != "" && !slices.Contains(out, cur) {
				out = append(out, cur)
			}
		}
	}
	sort.Strings(out)
	return out
}
