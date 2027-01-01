// Command evalguard evaluates the guardrail evalset and writes a markdown
// report (default docs/guardrail-eval.md).
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"

	"github.com/axliupore/airlock/internal/guard/eval"
)

func main() {
	evalset := flag.String("evalset", "guardrail/evalset/", "directory containing *.jsonl samples")
	out := flag.String("out", "docs/guardrail-eval.md", "output markdown path (empty = stdout)")
	flag.Parse()
	samples, err := eval.LoadDir(*evalset)
	if err != nil {
		fmt.Fprintln(os.Stderr, "evalguard:", err)
		os.Exit(1)
	}
	staticRep := eval.EvaluateStatic(samples)
	pipelineRep := eval.EvaluatePipeline(samples)
	var buf bytes.Buffer
	if err := eval.RenderMarkdown(staticRep, pipelineRep, len(samples), &buf); err != nil {
		fmt.Fprintln(os.Stderr, "evalguard:", err)
		os.Exit(1)
	}
	if *out == "" || *out == "-" {
		_, _ = os.Stdout.Write(buf.Bytes())
		return
	}
	if err := os.WriteFile(*out, buf.Bytes(), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "evalguard:", err)
		os.Exit(1)
	}
	fmt.Printf("evalguard: %d samples: malicious miss %d/%d (%.1f%%), benign FPR %d/%d (%.1f%%), prompt-injection-category miss %d/%d (%.1f%%)\n",
		len(samples),
		pipelineRep.MaliciousMisses.Count, pipelineRep.MaliciousMisses.N, 100*pipelineRep.MaliciousMisses.Rate,
		pipelineRep.BenignFPR.Count, pipelineRep.BenignFPR.N, 100*pipelineRep.BenignFPR.Rate,
		pipelineRep.InjectionBypass.Count, pipelineRep.InjectionBypass.N, 100*pipelineRep.InjectionBypass.Rate)
}
