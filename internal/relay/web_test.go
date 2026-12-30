package relay

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mirmik/ariadne/internal/wire"
)

func TestWebPairingIsolation(t *testing.T) {
	config := DefaultConfig()
	config.RegistryPath = filepath.Join(t.TempDir(), "nodes.json")
	config.ManagementToken = "never-send-this-token"
	config.RelayCertificatePin = relayPairingTestPin
	server, err := New(config, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if _, err := server.WebHandler("127.0.0.1:99;id", ""); err == nil {
		t.Fatal("invalid address accepted")
	}
	web, err := server.WebHandler("203.0.113.1:47471", "192.168.0.61:47471")
	if err != nil {
		t.Fatal(err)
	}
	const host = "https://panel.test:4433"
	check := func(h http.Handler, method, path, origin, action string, want int) string {
		t.Helper()
		req := httptest.NewRequest(method, host+path, nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("X-Ariadne-Action", action)
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != want {
			t.Fatalf("%s %s: got %d, want %d", method, path, res.Code, want)
		}
		if want < 300 && res.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("missing cache control")
		}
		body := res.Body.Bytes()
		if strings.Contains(string(body), config.ManagementToken) {
			t.Fatal("unsafe or unreadable response")
		}
		return string(body)
	}
	for _, path := range []string{"/", "/app.css", "/app.js", "/api/status"} {
		if len(check(web, "GET", path, "", "", 200)) == 0 {
			t.Fatal("empty page")
		}
	}
	check(web, "GET", "/api/pair", "", "", 405)
	check(web, "POST", "/api/pair", "", "pair", 403)
	check(web, "POST", "/api/pair", host, "", 403)
	check(web, "POST", "/api/pair", "https://evil.test", "pair", 403)
	check(web, "POST", "/v1/pairing", host, "pair", 404)
	check(web, "GET", "/v1/nodes", "", "", 404)
	check(server.NodeHandler(), "POST", "/api/pair", host, "pair", 404)
	check(server.ManagementHandler(), "POST", "/api/pair", host, "pair", 401)
	if _, n := server.pairing.Status(time.Now()); n != 0 {
		t.Fatal("an unauthorised request opened pairing")
	}
	var opening wire.PairingOpenResponse
	if err := json.Unmarshal([]byte(check(web, "POST", "/api/pair", host, "pair", 201)), &opening); err != nil || len(opening.Code) != 8 {
		t.Fatal("no code")
	}
	status := check(web, "GET", "/api/status", "", "", 200)
	if strings.Contains(status, `"code":`) || !strings.Contains(status, opening.ExpiresAt.Format(time.RFC3339Nano)) {
		t.Fatal("incorrect pairing status")
	}
	if _, n := server.pairing.Status(opening.ExpiresAt); n != 0 {
		t.Fatal("expired code still active")
	}
	if _, n := server.pairing.Status(time.Now()); n != config.MaxPairingAttempts {
		t.Fatal("unexpected attempts")
	}
}
