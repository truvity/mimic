package mimic

import (
	"archive/zip"
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/truvity/mimic/internal/version"
)

// extensionFS is the browser extension of extension/, the connector of ADR 0057, as this build of mimic ships it.
//
//go:embed extension
var extensionFS embed.FS

// The extension as a person installs it, served at GET /passkeys/extension.zip with no session: the files of
// extension/ without its tests and README, a config.json that names this mimic, and mimic's own origin among the
// manifest's host permissions, so that the worker may read the allow-list and carry the calls under the person's mimic
// session. A person then only grants the hosts of the allow-list on the options page. Nothing in it is a secret. It is
// built once, the same bytes for every request.

// extensionStamp is the time of every file in the zip, so that the same build gives the same bytes.
var extensionStamp = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

func (s *Server) extensionZip() ([]byte, error) {
	s.extOnce.Do(func() { s.extZip, s.extErr = buildExtensionZip(s.cfg.PublicURL) })
	return s.extZip, s.extErr
}

func buildExtensionZip(publicURL string) ([]byte, error) {
	u, err := url.Parse(publicURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("the extension: public_url %q is not an absolute URL", publicURL)
	}
	origin := u.Scheme + "://" + u.Host + "/*"
	entries, err := fs.ReadDir(extensionFS, "extension")
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, b []byte) error {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: extensionStamp})
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	}
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || strings.HasSuffix(n, ".test.js") || n == "README.md" || n == "config.json" {
			continue
		}
		b, err := extensionFS.ReadFile(path.Join("extension", n))
		if err != nil {
			return nil, err
		}
		if n == "manifest.json" {
			if b, err = withHostPermission(b, origin); err != nil {
				return nil, err
			}
		}
		if err := add(n, b); err != nil {
			return nil, err
		}
	}
	cfg, err := json.MarshalIndent(map[string]string{"mimic": strings.TrimRight(publicURL, "/")}, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := add("config.json", append(cfg, '\n')); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// withHostPermission adds an origin to a manifest's required host permissions.
func withHostPermission(manifest []byte, origin string) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(manifest, &m); err != nil {
		return nil, fmt.Errorf("the extension's manifest: %w", err)
	}
	var hosts []any
	if v, ok := m["host_permissions"]; ok {
		if hosts, ok = v.([]any); !ok {
			return nil, errors.New("the extension's manifest: host_permissions is not a list")
		}
	}
	if !slices.Contains(hosts, any(origin)) {
		hosts = append(hosts, origin)
	}
	m["host_permissions"] = hosts
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// handleExtensionZip serves the extension for a person's install.
func (s *Server) handleExtensionZip(w http.ResponseWriter, _ *http.Request) {
	if s.pk == nil {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "passkeys_off", "error_description": passkeysOff})
		return
	}
	b, err := s.extensionZip()
	if err != nil {
		s.log.Error("mimic: the extension zip", "error", err.Error())
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error", "error_description": "internal error"})
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="mimic-extension-%s.zip"`, version.Version))
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(b)
}
