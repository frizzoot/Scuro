package app

import (
	"os"
	"path/filepath"

	"scuro/internal/helperipc"
)

func DefaultKeyDir() string {
	if d := os.Getenv("XDG_CONFIG_HOME"); d != "" {
		return filepath.Join(d, "scuro")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "scuro")
}

// Manifest mirrors helper.Manifest. It is repeated here so the CLI does
// not import the privileged helper package; the helper rejects anything
// that does not match its own definition, so a drift fails loudly.
type Manifest struct {
	Version         int    `json:"version"`
	Release         uint64 `json:"release,omitempty"`
	Tier            string `json:"tier"`
	Kernel          string `json:"kernel"`
	KernelSHA256    string `json:"kernel_sha256,omitempty"`
	InventorySHA256 string `json:"inventory_sha256,omitempty"`
	AgentSHA256     string `json:"agent_sha256,omitempty"`
	Root            string `json:"root"`
	Verity          struct {
		DataBlocks uint64 `json:"data_blocks"`
		RootHash   string `json:"root_hash"`
		Salt       string `json:"salt"`
	} `json:"verity"`
	// Boot and Disk are set for an imported disk image (see import.go).
	Boot  string `json:"boot,omitempty"`
	Needs *struct {
		Vault   bool     `json:"vault,omitempty"`
		Scratch bool     `json:"scratch,omitempty"`
		Sources []string `json:"sources,omitempty"`
		Login   bool     `json:"login,omitempty"`
	} `json:"needs,omitempty"`
	Disk *struct {
		File     string `json:"file"`
		Size     uint64 `json:"size"`
		SHA256   string `json:"sha256"`
		Firmware string `json:"firmware"`
		Bus      string `json:"bus"`
		Agent    string `json:"agent"`
	} `json:"disk,omitempty"`
	Architecture string `json:"architecture,omitempty"`
	Programs     string `json:"programs,omitempty"`
}

const DefaultImagesDir = helperipc.DefaultImagesDir

// ImageTier is the tier of an image for a table, with the processor of its programs
// if the VM must translate them.
func ImageTier(im helperipc.ImageInfo) string {
	if im.Programs != "" {
		return im.Tier + ", " + im.Programs
	}
	return Dash(im.Tier)
}

// ProgramsText describes the programs of an image that are not for the processor of
// the VM.
func ProgramsText(programs string) string { return programs + ", translated in the VM" }

// PruneCandidates returns the images that cannot start.
func PruneCandidates(imgs []helperipc.ImageInfo) []string {
	var out []string
	for _, im := range imgs {
		if im.Error != "" {
			out = append(out, im.Name)
		}
	}
	return out
}
