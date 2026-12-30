package relay

import (
	"embed"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

//go:embed ui/*
var webAssets embed.FS

type webEndpoint struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

// Only the fields displayed in the UI belong here. Never expose SSH keys or
// turn this into a general proxy for management operations.
type webNode struct {
	ID        string    `json:"id"`
	Alias     string    `json:"alias"`
	Claimed   bool      `json:"claimed"`
	Platform  string    `json:"platform"`
	Version   string    `json:"version"`
	Connected time.Time `json:"connected"`
}

// WebHandler is for a private Unix socket behind an authenticating HTTPS
// reverse proxy. It must not be mounted on either network listener.
func (server *Server) WebHandler(public, lan string) (http.Handler, error) {
	if server.config.RelayCertificatePin == "" {
		return nil, errors.New("web pairing requires a TLS node certificate")
	}
	var endpoints []webEndpoint
	for _, ep := range []webEndpoint{{"Интернет", public}, {"Локальная сеть", lan}} {
		if ep.Address == "" {
			continue
		}
		// Addresses appear in copyable shell commands, so accept only IP literals.
		addr, err := netip.ParseAddrPort(ep.Address)
		if err != nil || addr.Port() == 0 || addr.Addr().Zone() != "" || addr.Addr().IsUnspecified() {
			return nil, fmt.Errorf("expected a web connector IP:port, got %q", ep.Address)
		}
		endpoints = append(endpoints, ep)
	}
	if len(endpoints) == 0 {
		return nil, errors.New("web UI requires --web-public or --web-lan")
	}
	mux := http.NewServeMux()
	for path, name := range map[string]string{"/{$}": "index.html", "/app.css": "app.css", "/app.js": "app.js"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) { http.ServeFileFS(w, r, webAssets, "ui/"+name) })
	}
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		list := server.onlineNodes()
		nodes := make([]webNode, 0, len(list))
		for _, n := range list {
			nodes = append(nodes, webNode{n.ID, n.Alias, n.AliasClaimed, n.Platform + "/" + n.Architecture, n.ConnectorVersion, n.ConnectedAt})
		}
		now := time.Now().UTC()
		expiry, attempts := server.pairing.Status(now)
		writeJSON(w, http.StatusOK, map[string]any{
			"nodes": nodes, "endpoints": endpoints, "now": now,
			"expires_at": expiry, "remaining_attempts": attempts,
		})
	})
	mux.HandleFunc("POST /api/pair", func(w http.ResponseWriter, r *http.Request) {
		// keep-host on reproxy preserves the browser's external authority.
		if r.Header.Get("X-Ariadne-Action") != "pair" || !strings.EqualFold(r.Header.Get("Origin"), "https://"+r.Host) {
			http.Error(w, "same-origin request required", http.StatusForbidden)
			return
		}
		server.handleOpenPairing(w, r)
	})
	return securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		mux.ServeHTTP(w, r)
	})), nil
}
