package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestProvisionedProfileLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.link")
	args := []string{"provision", "-endpoint", "vpn.example.org:8443", "-profile", path}
	if err := run(context.Background(), args); err != nil {
		t.Fatal(err)
	}
	p, err := loadProfile(path)
	if err != nil || p.Endpoint != "vpn.example.org:8443" {
		t.Fatalf("provisioned profile not readable: %v", err)
	}
	if err := run(context.Background(), args); err == nil {
		t.Fatal("overwrote an existing credential")
	}
	again, err := loadProfile(path)
	if err != nil || again != p {
		t.Fatal("retry changed an existing credential")
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProfile(path); err == nil {
		t.Fatal("accepted group/world-readable credential")
	}
}
