// Package tui implements the live `latscope top` terminal view.
package tui

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/PriyanshuAnsh/latscope/internal/collector"
	"github.com/PriyanshuAnsh/latscope/internal/model"
)

// TickMsg asks the model to re-read the collector view.
type TickMsg struct{}

type viewKind int

const (
	viewSyscalls viewKind = iota
	viewTCP
)

type sortMode int

const (
	sortP99 sortMode = iota
	sortRate
	sortName
)

var sortNames = [...]string{"p99", "rate", "name"}

var (
	headerStyle = lipgloss.NewStyle().Bold(true).Reverse(true)
	dimStyle    = lipgloss.NewStyle().Faint(true)
)

// quantileWindow is the span of recent polls that P50/P99/MAX-BUCKET are
// computed over, so recent regressions are not hidden by lifetime totals.
const quantileWindow = 60 * time.Second

type model_ struct {
	view    func() []collector.Series
	refresh time.Duration
	winLen  int                              // ticks per quantileWindow
	rings   map[collector.Labels]*recentRing // per-series last winLen Recent hists

	series        []collector.Series
	which         viewKind
	sort          sortMode
	filter        string
	editing       bool
	input         string
	width, height int
}

// NewModel returns a bubbletea model that polls view every refresh and
// renders it as a sortable, filterable table.
func NewModel(view func() []collector.Series, refresh time.Duration) tea.Model {
	if refresh <= 0 {
		refresh = time.Second
	}
	n := int(math.Ceil(float64(quantileWindow) / float64(refresh)))
	return &model_{view: view, refresh: refresh, winLen: max(n, 1),
		rings: map[collector.Labels]*recentRing{}}
}

// recentRing holds the last n Recent histograms of one series and their sum.
type recentRing struct {
	hists []model.Hist
	next  int
	sum   model.Hist
}

func (r *recentRing) push(h model.Hist, n int) {
	if len(r.hists) < n {
		r.hists = append(r.hists, h)
	} else {
		r.sum = r.sum.Sub(r.hists[r.next])
		r.hists[r.next] = h
		r.next = (r.next + 1) % n
	}
	r.sum.Add(h)
}

// windowKey identifies a histogram series across ticks. Kind is folded
// into Map, which histogram series don't use.
func windowKey(s collector.Series) collector.Labels {
	l := s.Labels
	l.Map = fmt.Sprint(int(s.Kind))
	return l
}

// refreshSeries re-reads the collector and pushes each histogram series'
// Recent delta into its window; windows of vanished series are dropped.
func (m *model_) refreshSeries() {
	m.series = m.view()
	seen := make(map[collector.Labels]bool, len(m.series))
	for _, s := range m.series {
		switch s.Kind {
		case collector.KindSyscall, collector.KindConnect, collector.KindRTT:
		default:
			continue
		}
		k := windowKey(s)
		seen[k] = true
		r := m.rings[k]
		if r == nil {
			r = &recentRing{}
			m.rings[k] = r
		}
		r.push(s.Recent, m.winLen)
	}
	for k := range m.rings {
		if !seen[k] {
			delete(m.rings, k)
		}
	}
}

// window returns the merged Recent histograms of s over quantileWindow.
func (m *model_) window(s collector.Series) model.Hist {
	if r := m.rings[windowKey(s)]; r != nil {
		return r.sum
	}
	return model.Hist{}
}

func (m *model_) tick() tea.Cmd {
	return tea.Tick(m.refresh, func(time.Time) tea.Msg { return TickMsg{} })
}

func (m *model_) Init() tea.Cmd {
	m.refreshSeries()
	return m.tick()
}

func (m *model_) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case TickMsg:
		m.refreshSeries()
		return m, m.tick()
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tea.KeyMsg:
		if m.editing {
			return m.editKey(msg)
		}
		switch msg.String() {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "tab":
			m.which = (m.which + 1) % 2
		case "s":
			m.sort = (m.sort + 1) % 3
		case "/":
			m.editing, m.input = true, m.filter
		}
	}
	return m, nil
}

func (m *model_) editKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.Type {
	case tea.KeyCtrlC:
		return m, tea.Quit
	case tea.KeyEnter:
		m.filter, m.editing = m.input, false
	case tea.KeyEsc:
		m.editing = false
	case tea.KeyBackspace:
		if r := []rune(m.input); len(r) > 0 {
			m.input = string(r[:len(r)-1])
		}
	case tea.KeyRunes, tea.KeySpace:
		m.input += string(msg.Runes)
	}
	return m, nil
}

type row struct {
	cols []string
	p99  time.Duration
	rate float64
	name string
}

func (m *model_) rate(n uint64) float64 { return float64(n) / m.refresh.Seconds() }

func (m *model_) View() string {
	var rows []row
	var header []string
	var dropped uint64
	perPID := false
	for _, s := range m.series {
		if s.Kind == collector.KindDropped {
			dropped += s.Counter
		}
		if s.Labels.PID != "" {
			perPID = true
		}
	}
	if m.which == viewSyscalls {
		header, rows = m.syscallRows(perPID)
	} else {
		header, rows = m.tcpRows(perPID)
	}

	if m.filter != "" {
		kept := rows[:0]
		for _, r := range rows {
			if strings.Contains(r.name, m.filter) {
				kept = append(kept, r)
			}
		}
		rows = kept
	}
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		switch m.sort {
		case sortRate:
			if a.rate != b.rate {
				return a.rate > b.rate
			}
		case sortName:
		default:
			if a.p99 != b.p99 {
				return a.p99 > b.p99
			}
		}
		if a.name != b.name {
			return a.name < b.name
		}
		return strings.Join(a.cols, "\x00") < strings.Join(b.cols, "\x00")
	})

	widths := make([]int, len(header))
	for i, h := range header {
		widths[i] = len(h)
	}
	for _, r := range rows {
		for i, c := range r.cols {
			widths[i] = max(widths[i], len(c))
		}
	}
	line := func(cols []string) string {
		var b strings.Builder
		for i, c := range cols {
			if i > 0 {
				b.WriteString("  ")
			}
			fmt.Fprintf(&b, "%-*s", widths[i], c)
		}
		return b.String()
	}

	title := "SYSCALLS"
	if m.which == viewTCP {
		title = "TCP"
	}
	var out strings.Builder
	fmt.Fprintf(&out, "latscope top - %s - sort: %s - quantiles (last %.0fs)", title, sortNames[m.sort], quantileWindow.Seconds())
	if m.filter != "" {
		fmt.Fprintf(&out, " - filter: %q", m.filter)
	}
	out.WriteString("\n")
	out.WriteString(headerStyle.Render(line(header)) + "\n")

	limit := len(rows)
	if m.height > 0 {
		limit = min(limit, max(m.height-5, 1))
	}
	for _, r := range rows[:limit] {
		out.WriteString(line(r.cols) + "\n")
	}
	if len(rows) > limit {
		out.WriteString(dimStyle.Render(fmt.Sprintf("... %d more", len(rows)-limit)) + "\n")
	}
	if dropped > 0 {
		fmt.Fprintf(&out, "dropped: %d\n", dropped)
	}
	if m.editing {
		fmt.Fprintf(&out, "filter comm: %s_", m.input)
	} else {
		out.WriteString(dimStyle.Render("tab view  s sort  / filter  q quit"))
	}
	return out.String()
}

func (m *model_) syscallRows(perPID bool) ([]string, []row) {
	header := []string{"COMM"}
	if perPID {
		header = append(header, "PID")
	}
	header = append(header, "SYSCALL", "CALLS/s", "P50", "P99", "MAX-BUCKET")
	var rows []row
	for _, s := range m.series {
		if s.Kind != collector.KindSyscall {
			continue
		}
		cols := []string{s.Labels.Comm}
		if perPID {
			cols = append(cols, s.Labels.PID)
		}
		rate := m.rate(s.Recent.Count)
		w := m.window(s)
		p99 := w.Quantile(0.99)
		cols = append(cols, s.Labels.Syscall, fmt.Sprintf("%.1f", rate),
			fmtDur(w.Quantile(0.5)), fmtDur(p99), fmtDur(maxBucket(w)))
		rows = append(rows, row{cols: cols, p99: p99, rate: rate,
			name: s.Labels.Comm})
	}
	return header, rows
}

type tcpAgg struct {
	comm, pid      string
	connect, rtt   model.Hist
	retrans, fails uint64
}

func (m *model_) tcpRows(perPID bool) ([]string, []row) {
	header := []string{"COMM"}
	if perPID {
		header = append(header, "PID")
	}
	header = append(header, "CONNECT P99", "RTT P50", "RTT P99", "RETRANS/s", "FAILS/s")
	idx := map[[2]string]*tcpAgg{}
	var order []*tcpAgg
	for _, s := range m.series {
		switch s.Kind {
		case collector.KindConnect, collector.KindRTT, collector.KindRetrans, collector.KindConnectFail:
		default:
			continue
		}
		k := [2]string{s.Labels.Comm, s.Labels.PID}
		a := idx[k]
		if a == nil {
			a = &tcpAgg{comm: k[0], pid: k[1]}
			idx[k] = a
			order = append(order, a)
		}
		switch s.Kind {
		case collector.KindConnect:
			a.connect = m.window(s)
		case collector.KindRTT:
			a.rtt = m.window(s)
		case collector.KindRetrans:
			a.retrans = s.RecentCounter
		case collector.KindConnectFail:
			a.fails = s.RecentCounter
		}
	}
	var rows []row
	for _, a := range order {
		cols := []string{a.comm}
		if perPID {
			cols = append(cols, a.pid)
		}
		rr, fr := m.rate(a.retrans), m.rate(a.fails)
		cp99, rp99 := a.connect.Quantile(0.99), a.rtt.Quantile(0.99)
		cols = append(cols, fmtDur(cp99), fmtDur(a.rtt.Quantile(0.5)), fmtDur(rp99),
			fmt.Sprintf("%.1f", rr), fmt.Sprintf("%.1f", fr))
		rows = append(rows, row{cols: cols, p99: max(cp99, rp99), rate: rr + fr, name: a.comm})
	}
	return header, rows
}

// maxBucket is the upper bound of the highest non-empty slot.
func maxBucket(h model.Hist) time.Duration {
	for i := len(h.Buckets) - 1; i >= 0; i-- {
		if h.Buckets[i] != 0 {
			if i >= 62 {
				return time.Duration(math.MaxInt64)
			}
			return time.Duration(uint64(1) << uint(i+1))
		}
	}
	return 0
}

// fmtDur renders d with one decimal in the largest fitting unit.
func fmtDur(d time.Duration) string {
	switch {
	case d <= 0:
		return "-"
	case d < time.Microsecond:
		return fmt.Sprintf("%dns", d)
	case d < time.Millisecond:
		return fmt.Sprintf("%.1fus", float64(d)/float64(time.Microsecond))
	case d < time.Second:
		return fmt.Sprintf("%.1fms", float64(d)/float64(time.Millisecond))
	case d == time.Duration(math.MaxInt64):
		return ">9s"
	default:
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
}
