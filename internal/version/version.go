// Package version holds mimic's version. The build sets Version with
//
//	-ldflags "-X github.com/truvity/mimic/internal/version.Version=<version>"
//
// and a development build keeps the default. It is a copy of sluis's kits/go/version, so that mimic does not depend
// on the sluis module.
package version

import "runtime"

// Version is the version, or "0.0.0-dev" for a development build.
var Version = "0.0.0-dev"

// String returns the version and the Go runtime that built the binary, for a version command.
func String() string {
	return Version + " (" + runtime.Version() + ")"
}
