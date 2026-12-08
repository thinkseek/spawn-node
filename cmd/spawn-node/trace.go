package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"time"
)

func init() {
	commands["trace"] = cmdTrace
	extraUsage = append(extraUsage, `
  spawn-node trace summary [--since 30m] [--limit 25] [--json] [file|-]...
      Aggregate JSON-lines spans {"ts":RFC3339,"op":name,"dur_ms":n,
      "status":"ok"|"error"|"interrupted"} from the files (default stdin)
      per op: count, errors, interruptions, p50/p95/max/total ms, sorted by
      total time. Text before the first "{" (a log prefix) and lines that
      are not spans (a truncated tail) are skipped; --since 0 keeps all.
`)
}

// TraceSpanSummary is one op's aggregate.
type TraceSpanSummary struct {
	Op          string  `json:"op"`
	Count       int     `json:"count"`
	Errs        int     `json:"errs"`
	Interrupted int     `json:"interrupted"`
	P50Ms       float64 `json:"p50_ms"`
	P95Ms       float64 `json:"p95_ms"`
	MaxMs       float64 `json:"max_ms"`
	TotalMs     float64 `json:"total_ms"`
}

type traceSummary struct {
	Since   string             `json:"since"`
	Spans   int                `json:"spans"`
	Skipped int                `json:"skipped"`
	Ops     []TraceSpanSummary `json:"ops"`
}

type traceSpan struct {
	TS     time.Time `json:"ts"`
	Op     string    `json:"op"`
	DurMs  *float64  `json:"dur_ms"`
	Status string    `json:"status"`
}

const maxTraceLine = 1 << 20

var traceNow = time.Now // overridden in unit tests

func cmdTrace(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "summary" {
		fmt.Fprintln(stderr, "spawn-node trace: usage: spawn-node trace summary [--since 30m] [--limit 25] [--json] [file|-]...")
		return exitUsage
	}
	fs := flag.NewFlagSet("trace summary", flag.ContinueOnError)
	fs.SetOutput(stderr)
	since := fs.Duration("since", 30*time.Minute, "only spans at most this old (0: all)")
	limit := fs.Int("limit", 25, "at most this many ops (0: all)")
	asJSON := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return exitUsage
	}
	if *since < 0 || *limit < 0 {
		fmt.Fprintln(stderr, "spawn-node trace summary: --since and --limit must not be negative")
		return exitUsage
	}
	files := fs.Args()
	if len(files) == 0 {
		files = []string{"-"}
	}
	var cutoff time.Time
	if *since > 0 {
		cutoff = traceNow().Add(-*since)
	}
	agg := newTraceAgg(cutoff)
	for _, name := range files {
		var err error
		if name == "-" {
			err = agg.read(stdin)
		} else {
			var f *os.File
			if f, err = os.Open(name); err == nil {
				err = agg.read(f)
				f.Close()
			}
		}
		if err != nil {
			fmt.Fprintf(stderr, "spawn-node trace summary: %s: %v\n", name, err)
			return exitFailure
		}
	}
	sum := agg.summary(*limit)
	sum.Since = since.String()
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(sum); err != nil {
			fmt.Fprintln(stderr, "spawn-node trace summary:", err)
			return exitFailure
		}
		return exitOK
	}
	fmt.Fprintf(stdout, "since=%s spans=%d skipped=%d\n", sum.Since, sum.Spans, sum.Skipped)
	fmt.Fprintf(stdout, "%-32s %7s %5s %5s %10s %10s %10s %12s\n", "OP", "COUNT", "ERRS", "INTR", "P50_MS", "P95_MS", "MAX_MS", "TOTAL_MS")
	for _, o := range sum.Ops {
		fmt.Fprintf(stdout, "%-32s %7d %5d %5d %10.1f %10.1f %10.1f %12.1f\n", o.Op, o.Count, o.Errs, o.Interrupted, o.P50Ms, o.P95Ms, o.MaxMs, o.TotalMs)
	}
	return exitOK
}

type traceAgg struct {
	cutoff  time.Time
	spans   int
	skipped int
	ops     map[string]*traceOp
}

type traceOp struct {
	durs        []float64
	errs, intr  int
	total, maxD float64
}

func newTraceAgg(cutoff time.Time) *traceAgg {
	return &traceAgg{cutoff: cutoff, ops: map[string]*traceOp{}}
}

// read streams r line by line; a line over maxTraceLine is skipped whole.
func (a *traceAgg) read(r io.Reader) error {
	br := bufio.NewReaderSize(r, 64<<10)
	var line []byte
	tooLong := false
	for {
		chunk, isPrefix, err := br.ReadLine()
		if err == io.EOF {
			if len(line) > 0 || tooLong {
				a.add(line, tooLong)
			}
			return nil
		}
		if err != nil {
			return err
		}
		if !tooLong {
			line = append(line, chunk...)
			tooLong = len(line) > maxTraceLine
		}
		if isPrefix {
			continue
		}
		a.add(line, tooLong)
		line, tooLong = line[:0], false
	}
}

func (a *traceAgg) add(line []byte, tooLong bool) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return
	}
	var s traceSpan
	i := bytes.IndexByte(line, '{')
	if tooLong || i < 0 || json.Unmarshal(line[i:], &s) != nil || s.Op == "" || s.DurMs == nil ||
		*s.DurMs < 0 || math.IsNaN(*s.DurMs) || math.IsInf(*s.DurMs, 0) {
		a.skipped++
		return
	}
	if !a.cutoff.IsZero() && (s.TS.IsZero() || s.TS.Before(a.cutoff)) {
		return // outside the window
	}
	o := a.ops[s.Op]
	if o == nil {
		o = &traceOp{}
		a.ops[s.Op] = o
	}
	d := *s.DurMs
	o.durs = append(o.durs, d)
	o.total += d
	o.maxD = max(o.maxD, d)
	switch s.Status {
	case "error":
		o.errs++
	case "interrupted":
		o.intr++
	}
	a.spans++
}

// summary sorts ops by total time (then count, then name) and keeps limit.
func (a *traceAgg) summary(limit int) traceSummary {
	out := traceSummary{Spans: a.spans, Skipped: a.skipped, Ops: []TraceSpanSummary{}}
	for op, o := range a.ops {
		sort.Float64s(o.durs)
		out.Ops = append(out.Ops, TraceSpanSummary{
			Op: op, Count: len(o.durs), Errs: o.errs, Interrupted: o.intr,
			P50Ms: nearestRank(o.durs, 50), P95Ms: nearestRank(o.durs, 95),
			MaxMs: o.maxD, TotalMs: math.Round(o.total*1000) / 1000,
		})
	}
	sort.Slice(out.Ops, func(i, j int) bool {
		x, y := out.Ops[i], out.Ops[j]
		if x.TotalMs != y.TotalMs {
			return x.TotalMs > y.TotalMs
		}
		if x.Count != y.Count {
			return x.Count > y.Count
		}
		return x.Op < y.Op
	})
	if limit > 0 && len(out.Ops) > limit {
		out.Ops = out.Ops[:limit]
	}
	return out
}

// nearestRank is the p-th percentile of sorted (non-empty) by nearest rank.
func nearestRank(sorted []float64, p int) float64 {
	k := (p*len(sorted) + 99) / 100
	return sorted[max(k, 1)-1]
}
