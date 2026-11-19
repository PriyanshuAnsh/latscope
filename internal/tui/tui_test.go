package tui

import (
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/PriyanshuAnsh/latscope/internal/collector"
	"github.com/PriyanshuAnsh/latscope/internal/model"
)

// hist builds a histogram with n observations in slot i.
func hist(i int, n uint64) model.Hist {
	var h model.Hist
	h.Buckets[i] = n
	h.Count = n
	return h
}

func sys(comm, call string, slot int, n uint64) collector.Series {
	h := hist(slot, n)
	return collector.Series{Kind: collector.KindSyscall,
		Labels: collector.Labels{Comm: comm, Syscall: call}, Total: h, Recent: h}
}

func newTest(series ...collector.Series) tea.Model {
	m := NewModel(func() []collector.Series { return series }, time.Second)
	m, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m, _ = m.Update(TickMsg{})
	return m
}

func keys(m tea.Model, s string) tea.Model {
	for _, r := range s {
		m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	return m
}

func TestSortsByP99(t *testing.T) {
	m := newTest(sys("fast", "read", 20, 10), sys("slow", "read", 25, 10))
	v := m.View()
	if strings.Index(v, "slow") < 0 || strings.Index(v, "fast") < 0 ||
		strings.Index(v, "slow") > strings.Index(v, "fast") {
		t.Fatalf("slow should precede fast:\n%s", v)
	}
}

func TestFilter(t *testing.T) {
	m := newTest(sys("redis", "read", 20, 1), sys("nginx", "read", 20, 1))
	m = keys(m, "/red")
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	v := m.View()
	if !strings.Contains(v, "redis") || strings.Contains(v, "nginx") {
		t.Fatalf("filter failed:\n%s", v)
	}
}

func TestTabSwitch(t *testing.T) {
	m := newTest(sys("a", "read", 20, 1))
	if strings.Contains(m.View(), "RETRANS/s") {
		t.Fatal("syscall view should not show RETRANS/s")
	}
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyTab})
	if !strings.Contains(m.View(), "RETRANS/s") {
		t.Fatalf("missing RETRANS/s:\n%s", m.View())
	}
}

func TestRatesAndFormat(t *testing.T) {
	m := newTest(sys("a", "read", 20, 30)) // 2^21ns upper bound = 2.1ms
	v := m.View()
	for _, want := range []string{"30.0", "2.1ms"} {
		if !strings.Contains(v, want) {
			t.Fatalf("missing %q:\n%s", want, v)
		}
	}
}

func TestPIDColumnOnlyWhenPerPID(t *testing.T) {
	s := sys("a", "read", 20, 1)
	if strings.Contains(newTest(s).View(), "PID") {
		t.Fatal("unexpected PID column")
	}
	s.Labels.PID = "42"
	if !strings.Contains(newTest(s).View(), "PID") {
		t.Fatal("expected PID column")
	}
}

func TestTCPJoin(t *testing.T) {
	l := collector.Labels{Comm: "curl", PID: ""}
	m := newTest(
		collector.Series{Kind: collector.KindConnect, Labels: l, Total: hist(20, 1), Recent: hist(20, 1)},
		collector.Series{Kind: collector.KindRTT, Labels: l, Total: hist(10, 1), Recent: hist(10, 1)},
		collector.Series{Kind: collector.KindRetrans, Labels: l, Counter: 5, RecentCounter: 4},
		collector.Series{Kind: collector.KindConnectFail, Labels: l, Counter: 2, RecentCounter: 2},
	)
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyTab})
	v := m.View()
	if strings.Count(v, "curl") != 1 {
		t.Fatalf("expected one joined curl row:\n%s", v)
	}
	if !strings.Contains(v, "4.0") || !strings.Contains(v, "2.0") {
		t.Fatalf("missing rates:\n%s", v)
	}
}

func TestQuitAndSortCycle(t *testing.T) {
	m := newTest(sys("a", "read", 20, 1), sys("b", "read", 20, 5))
	m = keys(m, "s") // rate
	if !strings.Contains(m.View(), "sort: rate") {
		t.Fatalf("sort label:\n%s", m.View())
	}
	_, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	if cmd == nil || cmd() != tea.Quit() {
		t.Fatal("q should quit")
	}
}

func TestDroppedFooter(t *testing.T) {
	m := newTest(sys("a", "read", 20, 1),
		collector.Series{Kind: collector.KindDropped, Labels: collector.Labels{Map: "m"}, Counter: 7})
	if !strings.Contains(m.View(), "dropped: 7") {
		t.Fatalf("no dropped footer:\n%s", m.View())
	}
}

func TestFilterSpaceSingle(t *testing.T) {
	m := newTest(sys("a b", "read", 20, 1))
	m = keys(m, "/a")
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}})
	m = keys(m, "b")
	m, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	if got := m.(*model_).filter; got != "a b" {
		t.Fatalf("filter=%q want %q", got, "a b")
	}
}

func TestSortDeterministic(t *testing.T) {
	a, b := sys("same", "read", 20, 1), sys("same", "write", 20, 1)
	v1 := keys(newTest(a, b), "ss") // p99 -> rate -> name
	v2 := keys(newTest(b, a), "ss")
	if v1.View() != v2.View() {
		t.Fatalf("order differs:\n%s\n---\n%s", v1.View(), v2.View())
	}
}

func TestQuantilesUseRecentWindow(t *testing.T) {
	const refresh = 20 * time.Second // window of ceil(60s/20s) = 3 ticks
	cur := collector.Series{Kind: collector.KindSyscall,
		Labels: collector.Labels{Comm: "app", Syscall: "read"},
		Total:  hist(30, 1000), // old, slow (~2.1s): lifetime dominated by it
		Recent: hist(30, 10),
	}
	m := NewModel(func() []collector.Series { return []collector.Series{cur} }, refresh)
	m, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	m, _ = m.Update(TickMsg{}) // window: [slow]
	if v := m.View(); !strings.Contains(v, "(last 60s)") || !strings.Contains(v, "2.1s") {
		t.Fatalf("want slow p99 and window header:\n%s", v)
	}

	// New fast data; Total stays dominated by the old slow observations.
	cur.Recent = hist(20, 5) // ~2.1ms
	cur.Total.Add(cur.Recent)
	m, _ = m.Update(TickMsg{}) // window: [slow, fast]
	m, _ = m.Update(TickMsg{}) // window: [slow, fast, fast]
	if v := m.View(); !strings.Contains(v, "2.1s") {
		t.Fatalf("old data still in window, want p99 2.1s:\n%s", v)
	}
	m, _ = m.Update(TickMsg{}) // window: [fast, fast, fast]
	v := m.View()
	if strings.Contains(v, "2.1s") || !strings.Contains(v, "2.1ms") {
		t.Fatalf("p99/max should reflect only the recent window (2.1ms):\n%s", v)
	}
	if !strings.Contains(v, "0.2") { // rate: 5 calls / 20s
		t.Fatalf("rate should stay Recent/refresh:\n%s", v)
	}

	// Idle window: all quantile columns show "-".
	cur.Recent = model.Hist{}
	for i := 0; i < 3; i++ {
		m, _ = m.Update(TickMsg{})
	}
	v = m.View()
	var row []string
	for _, line := range strings.Split(v, "\n") {
		if strings.HasPrefix(line, "app") {
			row = strings.Fields(line)
		}
	}
	// COMM SYSCALL CALLS/s P50 P99 MAX-BUCKET
	if len(row) != 6 || row[3] != "-" || row[4] != "-" || row[5] != "-" {
		t.Fatalf("empty window should render '-' quantiles, got %q:\n%s", row, v)
	}
}
