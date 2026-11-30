# Recipes for mimic: what CI and people run. Run them inside the devbox shell (`devbox shell`, or `devbox run -- just <recipe>`).

set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

# Everything CI runs.
check: lint build test check-example vuln

# Build the executable into bin/mimic. MIMIC_VERSION sets the version `mimic version` prints; without it, 0.0.0-dev.
# CGO is off: the binary is static.
build:
    mkdir -p bin
    CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/truvity/mimic/internal/version.Version=${MIMIC_VERSION:-0.0.0-dev}" -o bin/mimic ./cmd/mimic

# The executable of the image for one architecture: dist/image/linux/<arch>/mimic, with its version, a semantic version.
# The image workflow runs it for amd64 and arm64.
build-image arch version:
    #!/usr/bin/env bash
    set -euo pipefail
    [[ "{{ version }}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "build-image: {{ version }} is not a semantic version" >&2; exit 1; }
    out="dist/image/linux/{{ arch }}"
    mkdir -p "$out"
    CGO_ENABLED=0 GOOS=linux GOARCH="{{ arch }}" go build -trimpath -ldflags "-s -w -X github.com/truvity/mimic/internal/version.Version={{ version }}" -o "$out/mimic" ./cmd/mimic

# The unit tests, with the race detector: no container, no network. Verbose, so that a skip shows its reason.
test:
    go test -race -count=1 -v ./... 2>&1 \
      | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/' ; test "${PIPESTATUS[0]}" -eq 0

# The example config is one that `mimic check` accepts, given its secrets.
check-example: build
    #!/usr/bin/env bash
    set -euo pipefail
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl pkcs8 -topk8 -nocrypt -out "$dir/signing.pem"
    sed "s|file:/run/mimic/signing.pem|file:$dir/signing.pem|" mimic.example.yaml > "$dir/mimic.yaml"
    MIMIC_SECRET=$(head -c 32 /dev/urandom | base64) MIMIC_SLUIS_CLIENT_SECRET=x \
      MIMIC_CLIENT_STAFF_EXAMPLE_A=x MIMIC_CLIENT_STAFF_EXAMPLE_B=x bin/mimic check -config "$dir/mimic.yaml"

# Format check, vet and lint of the Go code, and the workflows.
lint:
    #!/usr/bin/env bash
    set -euo pipefail
    unformatted=$(find . -name '*.go' -not -path './.devbox/*' -print0 | xargs -0 gofmt -l)
    if [ -n "$unformatted" ]; then echo "not gofmt'ed:"; echo "$unformatted"; exit 1; fi
    go vet ./...
    golangci-lint run ./...
    actionlint

# Known vulnerabilities in the dependencies.
vuln:
    govulncheck ./...
