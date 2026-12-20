package audit

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/meijia115/2028vpshub/internal/core/store"
)

func TestAuditLogSearch(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	l := New(st)
	if err := l.Log(ctx, "admin", "203.0.113.5", "auth", "login_success", "登录成功"); err != nil {
		t.Fatal(err)
	}
	if err := l.Log(ctx, "admin", "203.0.113.6", "settings", "source_updated", "切换首选源为 github"); err != nil {
		t.Fatal(err)
	}
	if err := l.Log(ctx, "cli:vps_reset", "local", "settings", "cli_reset", "关闭 2FA"); err != nil {
		t.Fatal(err)
	}

	res, err := l.Search(ctx, Query{Module: "settings"})
	if err != nil || res.Total != 2 || len(res.Items) != 2 {
		t.Fatalf("unexpected module search: %+v err=%v", res, err)
	}
	res, err = l.Search(ctx, Query{Keyword: "203.0.113.5"})
	if err != nil || res.Total != 1 || res.Items[0].Action != "login_success" {
		t.Fatalf("unexpected keyword search: %+v err=%v", res, err)
	}
	today := time.Now().UTC().Format("2006-01-02")
	res, err = l.Search(ctx, Query{From: today, To: today})
	if err != nil || res.Total != 3 {
		t.Fatalf("unexpected date range search: %+v err=%v", res, err)
	}
	future := time.Now().UTC().Add(48 * time.Hour).Format("2006-01-02")
	res, err = l.Search(ctx, Query{From: future})
	if err != nil || res.Total != 0 {
		t.Fatalf("expected 0 future entries, got %+v err=%v", res, err)
	}
}
