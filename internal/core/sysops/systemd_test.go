package sysops

import (
	"strings"
	"testing"
)

func TestParseSystemctlShow(t *testing.T) {
	raw := `LoadState=loaded
ActiveState=active
SubState=running
UnitFileState=enabled
MainPID=4242
ActiveEnterTimestamp=Sun 2026-12-20 08:00:00 UTC
Description=VPS Hub Panel
`
	st := ParseSystemctlShow("vpshub.service", raw)
	if !st.IsRunning() || st.MainPID != 4242 || st.UnitFileState != "enabled" || st.Description != "VPS Hub Panel" {
		t.Fatalf("unexpected status: %+v", st)
	}
}

func TestValidateUnitName(t *testing.T) {
	if _, err := ValidateUnitName("xray.service"); err != nil {
		t.Fatalf("expected valid unit name, got %v", err)
	}
	for _, bad := range []string{"", "xray;rm -rf /", "-bad", "foo/bar.service"} {
		if _, err := ValidateUnitName(bad); err == nil {
			t.Fatalf("expected unit %q to be rejected", bad)
		}
	}
}

func TestRenderUnitTemplate(t *testing.T) {
	out, err := RenderUnitTemplate(UnitTemplate{
		Description:    "VPS Hub Panel",
		ExecStart:      "/usr/local/bin/vpshub serve --data-dir /var/lib/vpshub",
		OOMScoreAdjust: OOMScorePanel,
		MemoryHigh:     "128M",
		MemoryMax:      "192M",
		PrivateTmp:     true,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"OOMScoreAdjust=-350",
		"Restart=always",
		"RestartSec=5s",
		"MemoryHigh=128M",
		"MemoryMax=192M",
		"PrivateTmp=true",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered unit missing %q:\n%s", want, out)
		}
	}
	if _, err := RenderUnitTemplate(UnitTemplate{ExecStart: "/bin/true", OOMScoreAdjust: -2000}); err == nil {
		t.Fatal("expected out-of-range OOMScoreAdjust to fail")
	}
	if _, err := RenderUnitTemplate(UnitTemplate{ExecStart: "/bin/true\nExecStop=/bin/bad"}); err == nil {
		t.Fatal("expected newline injection to fail")
	}
}
