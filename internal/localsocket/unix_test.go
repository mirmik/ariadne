//go:build unix

package localsocket

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestSocketLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "relay.sock")
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 || !Available(path) {
		t.Fatal("expected private socket", err)
	}
	if _, err := Listen(path); err == nil {
		t.Fatal("replaced active socket")
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	next, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	next.Close()
	if Available(path) {
		t.Fatal("socket not removed")
	}
	if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path); err == nil {
		t.Fatal("replaced regular file")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path); err == nil {
		t.Fatal("accepted public directory")
	}
}
