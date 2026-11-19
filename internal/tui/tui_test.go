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
