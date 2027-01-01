package imagebuild

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"scuro/internal/digest"
	"scuro/internal/kernelstore"
)

func TestEROFSCompressionRequiresKernelAndTool(t *testing.T) {
	const modern = " -b#\tset block size\n -zX    X=compressor\n    lz4\n    lz4hc level 0-12\n    zstd\tlevel 1-19\n --tar=f\n"
	// erofs-utils 1.9 explains the LZMA options after an empty line, before zstd.
	const modern19 = " -b#\tset block size\n -zX[,level=Y]    X=compressor\n    [:...]    supported compressors and their option ranges are:\n" +
		"    lz4\n    lz4hc\n      [,level=<0-12>]\t\t(default=9)\n    lzma\n      [,level=<0-9,100-109>]\n\n" +
		"      LZMA advanced options (do not specify if unsure):\n      [,lc=<n>]  n = number of literal context bits\n" +
		"    deflate\n    zstd\n      [,level=<0-22>]\t\t(default=3)\n -C#    cluster size\n --tar=X\n"
	const legacy = " -zX    X=compressor\n --all-root\n\nAvailable compressors are: lz4, lz4hc\n"
	for _, tc := range []struct {
		name, mode, help string
		kernel           *kernelstore.Info
		tar              bool
		want             string
	}{
		{name: "default", help: modern, kernel: &kernelstore.Info{EROFSZip: []string{"lz4"}}, want: "lz4hc"},
		{name: "legacy help", help: legacy, kernel: &kernelstore.Info{EROFSZip: []string{"lz4"}}, want: "lz4hc"},
		{name: "zstd tar", mode: "zstd", help: modern, kernel: &kernelstore.Info{EROFSZip: []string{"zstd"}}, tar: true, want: "zstd"},
		{name: "zstd in the list of 1.9", mode: "zstd", help: modern19, kernel: &kernelstore.Info{EROFSZip: []string{"zstd"}}, tar: true, want: "zstd"},
		{name: "zstd lacks kernel support", mode: "zstd", help: modern, kernel: &kernelstore.Info{EROFSZip: []string{"lz4"}}},
		{name: "tool lacks zstd", mode: "zstd", help: legacy, kernel: &kernelstore.Info{EROFSZip: []string{"zstd"}}},
		{name: "tool lists lz4 but lacks lz4hc", help: " -zX    X=compressor\n    lz4\n --lz4hc-test\n", kernel: &kernelstore.Info{EROFSZip: []string{"lz4"}}},
		{name: "older kernel", help: modern, kernel: &kernelstore.Info{}},
		{name: "custom kernel", help: modern},
		{name: "opt out", mode: "none", help: modern, kernel: &kernelstore.Info{EROFSZip: []string{"lz4"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &Builder{Compression: tc.mode, Run: runnerFunc(func(c Cmd) error {
				if !slices.Equal(c.Argv, []string{"mkfs.erofs", "--help"}) || c.Sudo == tc.tar {
					t.Fatalf("unexpected probe %+v", c)
				}
				fmt.Fprint(c.Stderr, tc.help)
				return nil
			})}
			if tc.tar {
				b.RootTar = func(io.Writer) error { return nil }
			}
			want := []string(nil)
			if strings.Contains(tc.help, "-b#") && (tc.want != "" || tc.tar || os.Getpagesize() != 4096) {
				want = append(want, "-b4096")
			}
			if tc.want != "" {
				want = append(want, "-z"+tc.want)
			}
			if got, err := b.erofsFlags(tc.kernel); err != nil || !slices.Equal(got, want) {
				t.Fatalf("flags %q, want %q: %v", got, want, err)
			}
		})
	}
}

func TestAssemblyCompressionUsesVerifiedKernelBytes(t *testing.T) {
	for _, replace := range []bool{false, true} {
		root, kernel := newTree(t)
		hash, err := digest.FileHex(kernel)
		if err != nil {
			t.Fatal(err)
		}
		target := &kernelstore.Info{Manifest: kernelstore.Manifest{KernelSHA256: hash}, EROFSZip: []string{"lz4"}}
		fake := &fakeRunner{t: t, root: root}
		var signed bool
		b := &Builder{Root: root, Sign: func(dir, name string) error {
			signed = true
			return fakeSign(dir, name)
		}, Run: runnerFunc(func(c Cmd) error {
			if slices.Equal(c.Argv, []string{"mkfs.erofs", "--help"}) {
				fmt.Fprint(c.Stdout, " -zX    X=compressor\n    lz4hc\n")
				return nil
			}
			return fake.Run(c)
		})}
		if replace {
			if err := os.WriteFile(kernel, []byte("changed kernel"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		err = b.assembleInto(root, "demo", kernel, nil, "", "", target)
		if replace {
			if err == nil || !strings.Contains(err.Error(), "kernel changed") || signed {
				t.Fatalf("changed kernel signed: %t, error: %v", signed, err)
			}
		} else if err != nil || !signed || !strings.Contains(strings.Join(fake.cmds, "\n"), "-zlz4hc --all-root") {
			t.Fatalf("assembly: %v, signed: %t, commands: %s", err, signed, fake.cmds)
		}
	}
}
