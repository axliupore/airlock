// Package guard orchestrates the guardrail pipeline:
// static AST/text rules -> deterministic policy -> optional LLM review
// (fail-closed) -> max(static, policy, llm). Hard denies can never be lowered.
package guard

import (
	"context"
	"sort"
	"strings"

	"github.com/axliupore/airlock/internal/guard/llm"
	"github.com/axliupore/airlock/internal/guard/policy"
	"github.com/axliupore/airlock/internal/guard/static"
	"github.com/axliupore/airlock/internal/obs"
)

// Input is one exec command under review.
type Input struct {
	Tenant                string
	Template              string
	Sandbox               string
	Argv                  []string
	Cwd                   string
	EnvDigest             string
	ReferencedFileDigests map[string]string
	RecentCommands        []string
	PolicySummary         string
}

// Decision is the final merged guardrail verdict.
type Decision struct {
	Action       string       `json:"action"` // allow | require_approval | deny
	Reason       string       `json:"reason"`
	Source       string       `json:"source"` // static | policy | llm | approval
	Tags         []string     `json:"tags"`
	HardDeny     []string     `json:"hard_deny,omitempty"`
	MatchedRules []string     `json:"matched_rules,omitempty"`
	Whitelisted  bool         `json:"whitelisted,omitempty"`
	CommandHash  string       `json:"cmd_hash"`
	LLMVerdict   *llm.Verdict `json:"llm_verdict,omitempty"`
	LLMError     string       `json:"llm_error,omitempty"`
}

// Engine combines deterministic layers with an optional LLM reviewer.
type Engine struct {
	LLM     *llm.Client
	Metrics *obs.Registry
}

// Evaluate runs the full pipeline. policyDigest is mixed into the LLM cache
// key; env values are represented only by envDigest and are never sent raw.
func (e *Engine) Evaluate(ctx context.Context, doc policy.Document, policyDigest string, in Input) Decision {
	sig := static.Analyze(in.Argv)
	cmd := policy.Command{
		Argv: in.Argv, Cwd: in.Cwd, Text: sig.Text, ShellAST: sig.ShellAST, Parsed: sig.ParsedCommands,
	}
	pres := policy.Decide(doc, sig, cmd)
	dec := Decision{
		Action: pres.Action, Reason: pres.Reason, Tags: append([]string(nil), pres.Tags...),
		HardDeny: append([]string(nil), sig.HardDeny...), MatchedRules: append([]string(nil), pres.MatchedRules...),
		Whitelisted: pres.Whitelisted,
		CommandHash: static.CommandHash(in.Argv, in.Cwd, in.EnvDigest, in.ReferencedFileDigests),
	}
	switch {
	case len(sig.HardDeny) > 0:
		dec.Source = "static"
	case strings.HasPrefix(pres.Reason, "static_tag:"):
		dec.Source = "static"
	default:
		dec.Source = "policy"
	}
	// LLM review (only when policy asks for it and the decision is not already deny).
	if pres.NeedsLLM && pres.Action != policy.ActionDeny && doc.Defaults.LLMReview.Enabled {
		if e.LLM == nil {
			// Enabled policy without a configured reviewer fails closed.
			e.applyLLMError(&dec, doc, "llm client not configured")
		} else {
			req := llm.ReviewRequest{
				Tenant: in.Tenant, Template: in.Template, Sandbox: in.Sandbox,
				Argv: in.Argv, Cwd: in.Cwd, ShellAST: sig.ShellAST,
				StaticTags: sig.RiskTags, RecentCommands: in.RecentCommands,
				Policy: canonicalPolicySummary(in.PolicySummary), EnvDigest: in.EnvDigest,
				ReferencedFileDigests: in.ReferencedFileDigests, PolicyVersion: policyDigest,
				Model:     doc.Defaults.LLMReview.Model,
				BaseURL:   doc.Defaults.LLMReview.BaseURL,
				TimeoutMS: doc.Defaults.LLMReview.TimeoutMS,
			}
			verdict, err := e.LLM.Review(ctx, req)
			if err != nil {
				e.applyLLMError(&dec, doc, err.Error())
			} else {
				dec.LLMVerdict = &verdict
				llmAction := policy.ActionAllow
				if verdict.RequiresApproval || verdict.Risk != "low" {
					llmAction = policy.ActionRequireApproval
				}
				hasNonBenign := false
				for _, c := range verdict.Categories {
					if c != "benign" {
						hasNonBenign = true
						dec.Tags = append(dec.Tags, c)
					}
				}
				if hasNonBenign {
					llmAction = policy.ActionRequireApproval
				}
				if actionRank(llmAction) > actionRank(dec.Action) {
					dec.Action = llmAction
					dec.Reason = "llm:" + verdict.Reason
					dec.Source = "llm"
				}
			}
		}
	}
	// Hard deny is absolute and cannot be lowered by any later stage.
	if len(sig.HardDeny) > 0 {
		dec.Action = policy.ActionDeny
		if !strings.HasPrefix(dec.Reason, "hard_deny:") {
			dec.Reason = "hard_deny:" + strings.Join(sig.HardDeny, ",")
		}
		dec.Source = "static"
	}
	dec.Tags = dedupe(dec.Tags)
	return dec
}

// canonicalPolicySummary sorts a comma-separated "key=value" summary so its
// order does not depend on Go map iteration (stable prompts and cache keys).
func canonicalPolicySummary(s string) string {
	if s == "" {
		return ""
	}
	parts := strings.Split(s, ",")
	out := parts[:0]
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func (e *Engine) applyLLMError(dec *Decision, doc policy.Document, msg string) {
	dec.LLMError = msg
	action := doc.Defaults.LLMReview.OnError
	if action == "" {
		action = policy.ActionRequireApproval
	}
	if actionRank(action) > actionRank(dec.Action) {
		dec.Action = action
		dec.Reason = "llm_error_fail_closed:" + msg
		dec.Source = "llm"
	}
}

func actionRank(a string) int {
	switch a {
	case policy.ActionAllow:
		return 0
	case policy.ActionRequireApproval:
		return 1
	case policy.ActionDeny:
		return 2
	default:
		return -1
	}
}

func dedupe(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	sort.Strings(in)
	out := in[:0]
	for i, s := range in {
		if s == "" {
			continue
		}
		if len(out) == 0 || out[len(out)-1] != s {
			out = append(out, s)
		}
		_ = i
	}
	return append([]string(nil), out...)
}
