package configdb

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func seedBenchRules(b *testing.B, count int, scrambled bool, disableEvery int) (*Store, string) {
	b.Helper()
	dir := filepath.Join(b.TempDir(), "bench")
	dbPath := filepath.Join(dir, "router.db")
	st, err := Open(dbPath, OpenOptions{})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = st.Close() })

	outbounds := []string{"proxy", "reject", "direct"}
	rules := make([]DAERule, count)
	for i := 0; i < count; i++ {
		pos := i + 1
		if scrambled {
			pos = ((i * 7919) % count) + 1
		}
		enabled := true
		if disableEvery > 0 && (i%disableEvery == 0) {
			enabled = false
		}
		rules[i] = DAERule{
			Position: pos,
			Enabled:  enabled,
			Kind:     RuleKindDomainSuffix,
			Value:    fmt.Sprintf("cdn%d.example.test", i+1),
			Outbound: outbounds[i%3],
		}
	}
	if _, err := st.BulkInsertDAERules(context.Background(), 1, "bench", rules); err != nil {
		b.Fatal(err)
	}
	return st, dbPath
}

func BenchmarkDAERules_10k_StreamAndRender(b *testing.B) {
	st, _ := seedBenchRules(b, 10_000, true, 5)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var sb strings.Builder
		sb.Grow(450_000)
		if err := st.StreamActiveDAERules(ctx, func(r DAERule) error {
			sb.WriteString(RenderDAERule(r))
			sb.WriteByte('\n')
			return nil
		}); err != nil {
			b.Fatal(err)
		}
		if sb.Len() == 0 {
			b.Fatal("empty render")
		}
	}
}

func BenchmarkDAERules_100k_StreamAndRender(b *testing.B) {
	st, _ := seedBenchRules(b, 100_000, true, 10)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var sb strings.Builder
		sb.Grow(4_500_000)
		if err := st.StreamActiveDAERules(ctx, func(r DAERule) error {
			sb.WriteString(RenderDAERule(r))
			sb.WriteByte('\n')
			return nil
		}); err != nil {
			b.Fatal(err)
		}
		if sb.Len() == 0 {
			b.Fatal("empty render")
		}
	}
}

func BenchmarkDAERules_100k_FirstPage100(b *testing.B) {
	st, _ := seedBenchRules(b, 100_000, true, 10)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		page, err := st.ListDAERulesPage(ctx, RuleQuery{Limit: 100, EnabledOnly: true})
		if err != nil {
			b.Fatal(err)
		}
		if len(page.Items) != 100 {
			b.Fatalf("got %d items", len(page.Items))
		}
	}
}

func BenchmarkDAERules_10k_ColdOpenAndRead(b *testing.B) {
	_, dbPath := seedBenchRules(b, 10_000, false, 0)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		st, err := Open(dbPath, OpenOptions{ReadOnly: true})
		if err != nil {
			b.Fatal(err)
		}
		count := 0
		if err := st.StreamActiveDAERules(ctx, func(DAERule) error {
			count++
			return nil
		}); err != nil {
			_ = st.Close()
			b.Fatal(err)
		}
		_ = st.Close()
		if count != 10_000 {
			b.Fatalf("got %d rows", count)
		}
	}
}

func BenchmarkDAERules_ReadDuringConcurrentWrite(b *testing.B) {
	st, _ := seedBenchRules(b, 10_000, true, 5)
	ctx := context.Background()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				meta, err := st.Meta(ctx)
				if err == nil {
					_, _ = st.SaveApplyState(ctx, ApplyState{
						Component:       "dae",
						DesiredRevision: meta.CurrentRevision,
						AppliedRevision: meta.CurrentRevision,
						Status:          "applied",
					})
				}
			}
		}
	}()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		page, err := st.ListDAERulesPage(ctx, RuleQuery{Limit: 100, EnabledOnly: true})
		if err != nil {
			close(stop)
			wg.Wait()
			b.Fatal(err)
		}
		if len(page.Items) != 100 {
			close(stop)
			wg.Wait()
			b.Fatalf("got %d items", len(page.Items))
		}
	}
	b.StopTimer()
	close(stop)
	wg.Wait()
}
