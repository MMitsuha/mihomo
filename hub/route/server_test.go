package route

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReCreateServerRetriesOnlyFailedListeners(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	dir, err := os.MkdirTemp("", "mihomo-http-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	defer CloseServers()
	cfg := &Config{
		Addr:     occupied.Addr().String(),
		UnixAddr: filepath.Join(dir, "rest.sock"),
		Cors:     Cors{AllowOrigins: []string{}},
	}
	if len(cfg.UnixAddr) >= 104 {
		t.Skip("temporary directory path is too long for a Unix socket")
	}
	ReCreateServer(cfg)
	if httpServer != nil || unixServer == nil {
		t.Fatalf("expected occupied TCP bind and a working Unix listener")
	}
	previousUnix := unixServer
	if err := occupied.Close(); err != nil {
		t.Fatal(err)
	}
	ReCreateServer(cfg)
	if unixServer != previousUnix {
		t.Fatal("retry recreated the healthy Unix listener")
	}
	if httpServer == nil {
		t.Fatal("retry did not recover the TCP listener")
	}
	conn, err := net.DialTimeout("tcp", cfg.Addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}
