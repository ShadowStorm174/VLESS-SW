// Package decoy serves the real website exposed to unauthenticated TLS clients.
package decoy

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Site serves static files and consistent web error pages.
type Site struct {
	root    string
	handler http.Handler
}

func New(root string) (*Site, error) {
	absolute, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return nil, fmt.Errorf("open decoy root: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("decoy root %s is not a directory", absolute)
	}
	return &Site{root: absolute, handler: http.FileServer(http.Dir(absolute))}, nil
}

func (s *Site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	if _, err := r.Cookie("session"); err != nil {
		var random [16]byte
		if _, err := rand.Read(random[:]); err == nil {
			http.SetCookie(w, &http.Cookie{
				Name: "session", Value: hex.EncodeToString(random[:]), Path: "/",
				HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
			})
		}
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.Error(w, http.StatusMethodNotAllowed)
		return
	}
	clean := path.Clean("/" + r.URL.Path)
	relative := strings.TrimPrefix(clean, "/")
	filename := filepath.Join(s.root, filepath.FromSlash(relative))
	info, err := os.Stat(filename)
	if err != nil {
		s.Error(w, http.StatusNotFound)
		return
	}
	if info.IsDir() {
		index := filepath.Join(filename, "index.html")
		if _, err := os.Stat(index); err != nil {
			s.Error(w, http.StatusNotFound)
			return
		}
	}
	s.handler.ServeHTTP(w, r)
}

func (s *Site) Error(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, "<!doctype html><html><head><title>%d %s</title></head><body><main><h1>%d %s</h1><p>The request could not be completed.</p></main></body></html>\n", status, html.EscapeString(http.StatusText(status)), status, html.EscapeString(http.StatusText(status)))
}
