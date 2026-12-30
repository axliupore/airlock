// Command parsebench parses `go test -json` output for benchmark lines and the
// WARM_CLAIM_STATS line emitted by internal/worker's integration benchmark,
// and writes a compact JSON report.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type metaFlags map[string]string

func (m metaFlags) String() string { return fmt.Sprintf("%v", map[string]string(m)) }
func (m metaFlags) Set(v string) error {
	kv := strings.SplitN(v, "=", 2)
	if len(kv) != 2 {
		return fmt.Errorf("meta must be key=value: %q", v)
	}
	m[kv[0]] = kv[1]
	return nil
}

type benchResult struct {
	Name       string             `json:"name"`
	Iterations int64              `json:"iterations"`
	Metrics    map[string]float64 `json:"metrics"`
}

type report struct {
	GeneratedAt    string            `json:"generated_at"`
	Environment    map[string]string `json:"environment"`
	Benchmarks     []benchResult     `json:"benchmarks"`
	WarmClaimStats json.RawMessage   `json:"warm_claim_stats,omitempty"`
	Extras         json.RawMessage   `json:"extras,omitempty"`
	ForkBench      json.RawMessage   `json:"fork_bench,omitempty"`
	LeakTest       string            `json:"leak_test,omitempty"`
}

var benchNameRe = regexp.MustCompile(`^(.*)-\d+$`)

func parseOutputLine(line string, out *report) {
	line = strings.TrimSpace(line)
	for _, m := range []struct {
		marker string
		dst    *json.RawMessage
	}{
		{"WARM_CLAIM_STATS ", &out.WarmClaimStats},
		{"BENCH_EXTRAS ", &out.Extras},
		{"FORK_BENCH ", &out.ForkBench},
	} {
		if idx := strings.Index(line, m.marker); idx >= 0 {
			raw := strings.TrimSpace(line[idx+len(m.marker):])
			if json.Valid([]byte(raw)) {
				*m.dst = json.RawMessage(append([]byte(nil), raw...))
			}
			return
		}
	}
	if idx := strings.Index(line, "LEAK_TEST "); idx >= 0 {
		out.LeakTest = strings.TrimSpace(line[idx+len("LEAK_TEST "):])
		return
	}
	if !strings.HasPrefix(line, "Benchmark") {
		return
	}
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return
	}
	name := benchNameRe.ReplaceAllString(fields[0], "$1")
	iters, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return
	}
	br := benchResult{Name: name, Iterations: iters, Metrics: map[string]float64{}}
	for i := 2; i+1 < len(fields); i += 2 {
		val, err := strconv.ParseFloat(fields[i], 64)
		if err != nil {
			continue
		}
		br.Metrics[fields[i+1]] = val
	}
	out.Benchmarks = append(out.Benchmarks, br)
}

func main() {
	outPath := flag.String("out", "benchmarks/results-v0.json", "output JSON file")
	meta := metaFlags{}
	flag.Var(meta, "meta", "environment metadata key=value (repeatable)")
	flag.Parse()

	rep := report{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Environment: map[string]string(meta),
		Benchmarks:  []benchResult{},
	}
	scan := func(r io.Reader) {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for sc.Scan() {
			var ev struct {
				Action string `json:"Action"`
				Output string `json:"Output"`
			}
			if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
				continue
			}
			if ev.Action == "output" || ev.Output != "" {
				for _, line := range strings.Split(ev.Output, "\n") {
					parseOutputLine(line, &rep)
				}
			}
		}
	}
	if flag.NArg() == 0 {
		scan(os.Stdin)
	} else {
		for _, p := range flag.Args() {
			f, err := os.Open(p)
			if err != nil {
				fmt.Fprintf(os.Stderr, "parsebench: %v\n", err)
				os.Exit(1)
			}
			scan(f)
			_ = f.Close()
		}
	}
	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "parsebench: %v\n", err)
		os.Exit(1)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "parsebench: %v\n", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "parsebench: wrote %s (%d benchmark series)\n", *outPath, len(rep.Benchmarks))
}
