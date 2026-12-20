package config

import "testing"

func TestValidatePort(t *testing.T) {
	for _, bad := range []int{0, 80, 443, 1023, 8443, 65536} {
		if err := ValidatePort(bad); err == nil {
			t.Fatalf("expected port %d to be rejected", bad)
		}
	}
	for _, good := range []int{1024, 18443, 25000, 65535} {
		if err := ValidatePort(good); err != nil {
			t.Fatalf("expected port %d to be accepted, got %v", good, err)
		}
	}
}

func TestNormalizeEntryPath(t *testing.T) {
	got, err := NormalizeEntryPath("  vps-panel/  ")
	if err != nil || got != "/vps-panel" {
		t.Fatalf("unexpected result: %q, err=%v", got, err)
	}
	got, err = NormalizeEntryPath("/a8/k3m9")
	if err != nil || got != "/a8/k3m9" {
		t.Fatalf("unexpected nested path: %q, err=%v", got, err)
	}
	for _, bad := range []string{"", "/", "///", "/../etc", "/bad//path", "/bad space"} {
		if _, err := NormalizeEntryPath(bad); err == nil {
			t.Fatalf("expected entry path %q to fail", bad)
		}
	}
}

func TestValidatePreferredSource(t *testing.T) {
	if got, err := ValidatePreferredSource(" AlwaysData "); err != nil || got != SourceAlwaysdata {
		t.Fatalf("got %q err %v", got, err)
	}
	if got, err := ValidatePreferredSource("github"); err != nil || got != SourceGitHub {
		t.Fatalf("got %q err %v", got, err)
	}
	if _, err := ValidatePreferredSource("cdn"); err == nil {
		t.Fatal("expected unsupported source error")
	}
}

func TestValidateDomain(t *testing.T) {
	got, err := ValidateDomain("https://Panel.Example.COM/foo")
	if err != nil || got != "panel.example.com" {
		t.Fatalf("got %q err %v", got, err)
	}
	if got, err := ValidateDomain(""); err != nil || got != "" {
		t.Fatalf("empty domain should clear binding: got %q err %v", got, err)
	}
	if _, err := ValidateDomain("not_a_domain"); err == nil {
		t.Fatal("expected invalid domain error")
	}
}
