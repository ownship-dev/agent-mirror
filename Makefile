# Releases are tags from v2.0.0, above every monorepo build (1.<commits>), so the downgrade guard holds.
VERSION ?= $(shell git describe --tags --exact-match --match 'v*' 2>/dev/null | sed 's/^v//' | grep . || echo dev)
# Base64 ed25519 public key that signs releases. The real one is the compiled-in
# default in updater.go — leave this EMPTY unless you run your own release bucket
# signed with a different key. It must stay conditional below: an unconditional
# -X with an empty value would blank the default and disable update verification.
RELEASE_PUBKEY ?=
# The hosted control plane, baked into official builds. Overridden here only to
# point release builds at prod vs staging — never a user-facing knob.
CONTROL_PLANE_URL ?= https://gateway.ownship.dev
# Reproducible: no paths, build id or VCS stamp, and no host C toolchain, so the same commit and
# the Go in go.mod give the same bytes.
export CGO_ENABLED := 0
GOBUILD := go build -trimpath -buildvcs=false
LDFLAGS := -s -w -buildid= \
	-X github.com/ownship/agent/internal/config.Version=$(VERSION) \
	-X github.com/ownship/agent/internal/config.ControlPlaneURL=$(CONTROL_PLANE_URL)
ifneq ($(strip $(RELEASE_PUBKEY)),)
LDFLAGS += -X github.com/ownship/agent/internal/updater.ReleasePublicKey=$(RELEASE_PUBKEY)
endif
BIN := ownship-agent
# Release artifact basename, matching the bucket object <REL>-<os>-<arch> at
# assets.ownship.dev/agent/releases/<version>/.
REL := agent
DIST := dist

.PHONY: build install build-all clean test

# Build for the host platform.
build:
	$(GOBUILD) -ldflags "$(LDFLAGS)" -o $(BIN) .

# Build + install to /usr/local/bin (run on the machine host).
install: build
	install -m 0755 $(BIN) /usr/local/bin/$(BIN)

# Cross-compile release binaries the install script downloads.
build-all:
	@mkdir -p $(DIST)
	GOOS=linux  GOARCH=amd64 $(GOBUILD) -ldflags "$(LDFLAGS)" -o $(DIST)/$(REL)-linux-amd64 .
	GOOS=linux  GOARCH=arm64 $(GOBUILD) -ldflags "$(LDFLAGS)" -o $(DIST)/$(REL)-linux-arm64 .
	GOOS=darwin GOARCH=arm64 $(GOBUILD) -ldflags "$(LDFLAGS)" -o $(DIST)/$(REL)-darwin-arm64 .
	@echo "$(VERSION)" > $(DIST)/version.txt
	@cd $(DIST) && shasum -a 256 $(REL)-* version.txt > checksums.txt

test:
	go test ./...

clean:
	rm -rf $(BIN) $(DIST)
