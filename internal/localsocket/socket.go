// Package localsocket provides local management in the user's private config directory.
package localsocket

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
)

func Path(token string) string { return filepath.Join(filepath.Dir(token), "relay.sock") }

func Client(path string) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}}
}
