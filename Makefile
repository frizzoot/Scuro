# Reproducible builds: no cgo, no paths, deterministic provenance in the ELF build ID.
# Pin the toolchain with GOTOOLCHAIN so every builder uses the same compiler.
# Keep it on a supported Go release and take each patch release: Go fixes
# security problems only in the two newest minor releases.
GO        ?= go
GOFLAGS   := -trimpath -buildvcs=false -mod=readonly
LDFLAGS   := -s -w
export CGO_ENABLED := 0
GOTOOLCHAIN ?= go1.27.5
export GOTOOLCHAIN

# Every directory under cmd/ is a binary, so adding one needs no Makefile edit.
BINS := $(notdir $(wildcard cmd/*))
.PHONY: all build check test race mac mac-vm sbom clean FORCE

all: build

build: $(addprefix bin/,$(BINS)) build/image-defaults.json

# The pinned versions of the image builds, which an installation has beside its
# recipes. This runs on the build host, whatever GOARCH says.
build/image-defaults.json: images/mkosi/mkosi.conf FORCE
	@mkdir -p build
	@GOOS= GOARCH= $(GO) run $(GOFLAGS) ./tools/release/image-defaults $< >$@.new
	@mv $@.new $@

bin/%: build/stamp
	@mkdir -p bin
	id=$$(cat build/stamp) && \
	$(GO) build $(GOFLAGS) -ldflags="$(LDFLAGS) -buildid=$$id -X scuro/internal/buildinfo.stamp=$$id" -o $@ ./cmd/$*

# The build stamp ends with the hash of the guest agent built without a stamp.
# scuro upgrade compares images by that hash, so a new revision with the same
# agent code does not make an image out of date.
build/stamp: FORCE
	@mkdir -p build
	@$(GO) build $(GOFLAGS) -ldflags='$(LDFLAGS) -buildid=' -o build/agent-unstamped ./cmd/scuro-agent
	@agent=$$(sha256sum <build/agent-unstamped | cut -d' ' -f1) && \
	sh tools/release/build-stamp.sh "$$agent" >build/stamp.new
	@mv build/stamp.new build/stamp

# Trusted-path fixtures must reject group/other writes. Use a predictable
# mask only in test subprocesses, even on hosts whose login mask is 0002.
TEST_GO = umask 022 && $(GO) test $(GOFLAGS)
TEST_RACE = umask 022 && CGO_ENABLED=1 $(GO) test $(GOFLAGS) -race

# check: everything a change must pass before review. No hardware, root or
# network is needed; tests that need them skip themselves.
check: build
	@test -z "$$(gofmt -l cmd internal tools)" || { gofmt -l cmd internal tools; echo "Run gofmt -w on the files above" >&2; exit 1; }
	$(GO) vet $(GOFLAGS) ./...
	$(TEST_GO) ./...
	$(TEST_RACE) ./...
	@for f in $$(git ls-files '*.sh'); do sh -n "$$f" || exit 1; done

test:
	$(TEST_GO) ./...

race:
	$(TEST_RACE) ./...

# mac: compile everything, with its tests, for a Mac with Apple Silicon. Any
# system can do this. A Mac also runs the tests of what a client shares with a
# host. Scuro has no release for a Mac.
MAC_TESTS := arch chansec credential digest firewall helperipc httphead imagesig netrules \
	packageinventory policy proto strictjson textsafe tpm trust upgrade vaultbackup vaultformat workload
mac:
	GOOS=darwin GOARCH=arm64 $(GO) vet $(GOFLAGS) ./...
	@if [ "$$(uname -s)" = Darwin ]; then \
		$(TEST_GO) $(MAC_TESTS:%=./internal/%) && $(TEST_GO) -run TestOtherSystems ./internal/cli; \
	else echo "The tests need a Mac"; fi

# mac-vm: the tests of VMs on a Mac with Apple Silicon, for a Mac with Xcode or its
# command line tools. The signature "-" needs no account at Apple. See
# tools/mac/README.md.
VZ := tools/mac/scuro-vz
mac-vm:
	@mkdir -p bin/mac
	$(GO) build $(GOFLAGS) -o bin/mac/mac ./tools/mac
	swiftc -O -swift-version 5 -target arm64-apple-macos14.0 -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __info_plist \
		-Xlinker $(VZ)/Info.plist $(VZ)/main.swift -o bin/mac/scuro-vz
	cp bin/mac/scuro-vz bin/mac/scuro-vz-sandboxed
	codesign --force --sign - --entitlements $(VZ)/plain.entitlements bin/mac/scuro-vz
	codesign --force --sign - --entitlements $(VZ)/sandboxed.entitlements bin/mac/scuro-vz-sandboxed

# SBOM: embedded module info and checksums of the binaries, plus a CycloneDX
# document (bin/sbom.cdx.json) covering the host tools and the Debian image.
# It fails without that image. SBOM_FLAGS names other images or a local build.
# See docs/supply-chain.md.
sbom: build
	@for b in bin/scuro bin/scuro-helper bin/scuro-agent; do $(GO) version -m $$b; done > bin/SBOM.txt
	@sha256sum bin/scuro bin/scuro-helper bin/scuro-agent > bin/SHA256SUMS
	$(GO) run $(GOFLAGS) ./tools/release/sbom $(SBOM_FLAGS) -o bin/sbom.cdx.json

clean:
	rm -rf bin

FORCE:
