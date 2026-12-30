//go:build !unix

package localsocket

import "net"

func Available(string) bool               { return false }
func Listen(string) (net.Listener, error) { return nil, nil }
