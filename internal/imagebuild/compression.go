package imagebuild

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strings"

	"scuro/internal/kernelstore"
)

// KernelInfo describes the verified managed kernel used by this build.
func (r *Resolved) KernelInfo() *kernelstore.Info {
	if r.kernelInfo == nil {
		return nil
	}
	info := *r.kernelInfo
	info.EROFSZip = slices.Clone(info.EROFSZip)
	return &info
}

func kernelAllowsCompression(target *kernelstore.Info, codec string) bool {
	return target != nil && slices.Contains(target.EROFSZip, codec)
}

// PreviewCompression applies the signed-kernel check without running the
// host tools. Assembly also checks the actual tool before enabling compression.
func (r *Resolved) PreviewCompression(codec string) string {
	if codec == "" {
		codec = "lz4"
	}
	if kernelAllowsCompression(r.kernelInfo, codec) {
		return codec
	}
	return "none"
}

func (b *Builder) erofsFlags(target *kernelstore.Info) ([]string, error) {
	codec := b.Compression
	var compressor string
	switch codec {
	case "", "lz4":
		codec, compressor = "lz4", "lz4hc"
	case "zstd":
		compressor = "zstd"
	case "none":
	default:
		return nil, errors.New("compression must be none, lz4 or zstd")
	}
	if compressor != "" && !kernelAllowsCompression(target, codec) {
		b.Log.note("Using uncompressed EROFS. The selected kernel has no verified %s support", codec)
		compressor = ""
	}
	if b.RootTar == nil && compressor == "" && os.Getpagesize() == 4096 {
		return nil, nil
	}

	var help bytes.Buffer
	// Some versions exit nonzero for --help. Use the options it reports.
	_ = b.Run.Run(Cmd{Argv: []string{"mkfs.erofs", "--help"}, Sudo: b.RootTar == nil, Stdout: &help, Stderr: &help, Quiet: true})
	if b.RootTar != nil && !strings.Contains(help.String(), "--tar") {
		return nil, errors.New("ownership preservation needs mkfs.erofs with --tar support (erofs-utils 1.7 or newer)")
	}
	var flags []string
	// Scuro kernels use 4 KiB pages on both architectures. Newer mkfs
	// versions default to the host page size, which can be 16 KiB on ARM.
	// Older versions without -b used a fixed 4 KiB block.
	for line := range strings.SplitSeq(help.String(), "\n") {
		if optionToken(strings.TrimSpace(line)) == "-b#" {
			flags = append(flags, "-b4096")
			break
		}
	}
	if compressor != "" && !hasEROFSCompressor(help.String(), compressor) {
		b.Log.note("Using uncompressed EROFS. Host mkfs.erofs does not list %s", compressor)
		return flags, nil
	}
	if compressor != "" {
		b.Log.note("Using EROFS compression with %s", compressor)
		flags = append(flags, "-z"+compressor)
	}
	return flags, nil
}

// compressionOf is the -compress mode that the options of mkfs.erofs give.
func compressionOf(flags []string) string {
	for _, f := range flags {
		if name, ok := strings.CutPrefix(f, "-z"); ok {
			return strings.TrimSuffix(name, "hc")
		}
	}
	return "none"
}

// mkfs.erofs lists each compiled-in compressor on an indented line under
// -z, and 1.9 has an empty line inside that list. The next option ends it.
// Older versions list the compiled-in names on one line.
func hasEROFSCompressor(help, name string) bool {
	inOptions := false
	for line := range strings.SplitSeq(help, "\n") {
		trimmed := strings.TrimSpace(line)
		if list, ok := strings.CutPrefix(trimmed, "Available compressors are:"); ok {
			for word := range strings.SplitSeq(list, ",") {
				if strings.TrimSpace(word) == name {
					return true
				}
			}
		}
		if strings.HasPrefix(trimmed, "-z") && !strings.HasPrefix(trimmed, "--") {
			inOptions = true
			continue
		}
		if strings.HasPrefix(trimmed, "-") {
			inOptions = false
		}
		if inOptions && optionToken(trimmed) == name {
			return true
		}
	}
	return false
}

func optionToken(line string) string {
	if i := strings.IndexAny(line, " \t"); i >= 0 {
		return line[:i]
	}
	return line
}
