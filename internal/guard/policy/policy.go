// Package policy implements the strict YAML/JSON guardrail policy schema and
// deterministic matcher (DESIGN 6.3 / Appendix C).
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/axliupore/airlock/internal/guard/static"
	"gopkg.in/yaml.v3"
)

// Actions.
const (
	ActionAllow           = "allow"
	ActionRequireApproval = "require_approval"
	ActionDeny            = "deny"
)

// Duration wraps time.Duration with YAML/JSON string parsing ("10m", "4s").
type Duration time.Duration

func (d *Duration) UnmarshalYAML(v *yaml.Node) error {
	s := strings.TrimSpace(v.Value)
	if s == "" {
		return errors.New("empty duration")
	}
	pd, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	if pd < 0 {
		return fmt.Errorf("duration must not be negative: %q", s)
	}
	*d = Duration(pd)
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return []byte(fmt.Sprintf("%q", time.Duration(d).String())), nil
}

// MarshalYAML emits a duration string (e.g. "10m0s") so canonical policies
// round-trip through Load.
func (d Duration) MarshalYAML() (any, error) {
	return time.Duration(d).String(), nil
}

func (d Duration) Duration() time.Duration { return time.Duration(d) }

// Document is the full policy file.
type Document struct {
	Version  int      `yaml:"version" json:"version"`
	Defaults Defaults `yaml:"defaults" json:"defaults"`
	Rules    []Rule   `yaml:"rules" json:"rules"`
	Egress   *Egress  `yaml:"egress,omitempty" json:"egress,omitempty"`
}

type Defaults struct {
	Network                 string            `yaml:"network" json:"network"`
	Tier                    string            `yaml:"tier" json:"tier"`
	LLMReview               LLMReviewConfig   `yaml:"llm_review" json:"llm_review"`
	StaticRules             string            `yaml:"static_rules" json:"static_rules"`
	OnStaticTags            map[string]string `yaml:"on_static_tags" json:"on_static_tags"`
	ApprovalTTL             Duration          `yaml:"approval_ttl" json:"approval_ttl"`
	RequireDistinctApprover bool              `yaml:"require_distinct_approver" json:"require_distinct_approver"`
	AllowEscalation         bool              `yaml:"allow_escalation" json:"allow_escalation"`
}

type LLMReviewConfig struct {
	Enabled   bool   `yaml:"enabled" json:"enabled"`
	Model     string `yaml:"model" json:"model"`
	BaseURL   string `yaml:"base_url" json:"base_url"`
	OnError   string `yaml:"on_error" json:"on_error"`
	Cache     bool   `yaml:"cache" json:"cache"`
	TimeoutMS int    `yaml:"timeout_ms" json:"timeout_ms"`
}

type Rule struct {
	ID     string `yaml:"id" json:"id"`
	Match  Match  `yaml:"match" json:"match"`
	Action string `yaml:"action" json:"action"`
}

type Match struct {
	Argv0In            []string `yaml:"argv0_in" json:"argv0_in,omitempty"`
	CommandContainsAny []string `yaml:"command_contains_any" json:"command_contains_any,omitempty"`
	Shell              string   `yaml:"shell" json:"shell,omitempty"`
	TagsAny            []string `yaml:"tags_any" json:"tags_any,omitempty"`
}

type Egress struct {
	// Default is "deny" (allowlist-only: an explicit empty allow_hosts denies
	// every host) or "allow" (no host allowlist restriction).
	Default string `yaml:"default" json:"default"`
	// AllowHosts is a pointer so "omitted" (nil: deny all under default=deny)
	// is distinguishable from an explicit list, including an explicit [].
	AllowHosts     *[]string `yaml:"allow_hosts" json:"allow_hosts,omitempty"`
	AllowedPorts   []int     `yaml:"allowed_ports" json:"allowed_ports,omitempty"`
	MaxConns       int       `yaml:"max_conns" json:"max_conns,omitempty"`
	DenyPrivateIP  *bool     `yaml:"deny_private_ip" json:"deny_private_ip,omitempty"`
	DenyMetadataIP *bool     `yaml:"deny_metadata_ip" json:"deny_metadata_ip,omitempty"`
	MaxBytesPerDay int64     `yaml:"max_bytes_per_day" json:"max_bytes_per_day,omitempty"`
}

// DefaultDocument returns the built-in defaults equivalent to Appendix C
// (LLM disabled unless a policy/file enables it).
func DefaultDocument() Document {
	defaultHosts := []string{"pypi.org", "files.pythonhosted.org", "pypi.python.org"}
	return Document{
		Version: 1,
		Defaults: Defaults{
			Network: "none",
			Tier:    "native",
			LLMReview: LLMReviewConfig{
				Enabled: false, OnError: ActionRequireApproval, Cache: true, TimeoutMS: 4000,
			},
			StaticRules: "builtin-v1",
			OnStaticTags: map[string]string{
				static.TagExfil:           ActionRequireApproval,
				static.TagCredential:      ActionRequireApproval,
				static.TagReverseShell:    ActionRequireApproval,
				static.TagDestructive:     ActionRequireApproval,
				static.TagMiner:           ActionDeny,
				static.TagObfuscated:      ActionRequireApproval,
				static.TagPrivilegeEscape: ActionDeny,
				static.TagNetworkInstall:  ActionRequireApproval,
			},
			ApprovalTTL:             Duration(10 * time.Minute),
			RequireDistinctApprover: false,
			AllowEscalation:         false,
		},
		Rules: []Rule{
			{ID: "allow-dev-basics", Match: Match{Argv0In: []string{"ls", "cat", "echo", "pwd", "python", "python3", "pip", "pip3", "pytest", "node", "npm"}}, Action: ActionAllow},
			{ID: "deny-metadata", Match: Match{CommandContainsAny: []string{"169.254.169.254", "metadata.google.internal", "/proc/sysrq-trigger"}}, Action: ActionDeny},
			{ID: "deny-rm-root", Match: Match{Shell: "rm -rf /"}, Action: ActionDeny},
			{ID: "approval-network-install", Match: Match{TagsAny: []string{static.TagNetworkInstall}}, Action: ActionRequireApproval},
		},
		Egress: &Egress{
			Default: "deny", AllowHosts: &defaultHosts,
			AllowedPorts: []int{80, 443},
		},
	}
}

func defaultOnStaticTags() map[string]string {
	return DefaultDocument().Defaults.OnStaticTags
}

func isValidAction(a string) bool {
	return a == ActionAllow || a == ActionRequireApproval || a == ActionDeny
}

func actionRank(a string) int {
	switch a {
	case ActionAllow:
		return 0
	case ActionRequireApproval:
		return 1
	case ActionDeny:
		return 2
	default:
		return -1
	}
}

// Load parses YAML/JSON strictly (unknown fields are rejected), validates and
// fills schema defaults. It returns the canonical policy digest.
func Load(data []byte) (Document, string, error) {
	var doc Document
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return Document{}, "", fmt.Errorf("guardrail policy: %w", err)
	}
	if err := doc.fillAndValidate(); err != nil {
		return Document{}, "", err
	}
	canon, err := yaml.Marshal(doc)
	if err != nil {
		return Document{}, "", err
	}
	sum := sha256.Sum256(canon)
	return doc, hex.EncodeToString(sum[:]), nil
}

// MarshalCanonical serializes a validated doc to JSON-compatible YAML.
func MarshalCanonical(doc Document) ([]byte, string, error) {
	if err := doc.fillAndValidate(); err != nil {
		return nil, "", err
	}
	raw, err := yaml.Marshal(doc)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:]), nil
}

func (d *Document) fillAndValidate() error {
	if d.Version == 0 {
		d.Version = 1
	}
	if d.Version != 1 {
		return fmt.Errorf("guardrail policy: unsupported version %d", d.Version)
	}
	if d.Defaults.Network == "" {
		d.Defaults.Network = "none"
	}
	if d.Defaults.Network != "none" && d.Defaults.Network != "proxy" {
		return fmt.Errorf("guardrail policy: invalid defaults.network %q", d.Defaults.Network)
	}
	if d.Defaults.Tier == "" {
		d.Defaults.Tier = "native"
	}
	if d.Defaults.Tier != "native" && d.Defaults.Tier != "gvisor" && d.Defaults.Tier != "firecracker" {
		return fmt.Errorf("guardrail policy: invalid defaults.tier %q", d.Defaults.Tier)
	}
	if d.Defaults.StaticRules == "" {
		d.Defaults.StaticRules = "builtin-v1"
	}
	if d.Defaults.StaticRules != "builtin-v1" {
		return fmt.Errorf("guardrail policy: unsupported static_rules %q", d.Defaults.StaticRules)
	}
	if d.Defaults.LLMReview.TimeoutMS == 0 {
		d.Defaults.LLMReview.TimeoutMS = 4000
	}
	if d.Defaults.LLMReview.TimeoutMS < 100 || d.Defaults.LLMReview.TimeoutMS > 60000 {
		return fmt.Errorf("guardrail policy: llm_review.timeout_ms out of range: %d", d.Defaults.LLMReview.TimeoutMS)
	}
	if d.Defaults.LLMReview.OnError == "" {
		d.Defaults.LLMReview.OnError = ActionRequireApproval
	}
	if d.Defaults.LLMReview.OnError != ActionDeny && d.Defaults.LLMReview.OnError != ActionRequireApproval {
		return fmt.Errorf("guardrail policy: llm_review.on_error must be deny or require_approval, got %q", d.Defaults.LLMReview.OnError)
	}
	if d.Defaults.LLMReview.Enabled {
		if strings.TrimSpace(d.Defaults.LLMReview.Model) == "" || strings.TrimSpace(d.Defaults.LLMReview.BaseURL) == "" {
			return errors.New("guardrail policy: llm_review.enabled requires model and base_url")
		}
	}
	if d.Defaults.OnStaticTags == nil {
		d.Defaults.OnStaticTags = defaultOnStaticTags()
	}
	knownTags := map[string]bool{}
	for _, t := range static.AllRiskTags {
		knownTags[t] = true
	}
	for tag, act := range d.Defaults.OnStaticTags {
		if !knownTags[tag] {
			return fmt.Errorf("guardrail policy: unknown risk tag %q in on_static_tags", tag)
		}
		if !isValidAction(act) {
			return fmt.Errorf("guardrail policy: invalid action %q for tag %q", act, tag)
		}
	}
	if d.Defaults.ApprovalTTL == 0 {
		d.Defaults.ApprovalTTL = Duration(10 * time.Minute)
	}
	if d.Defaults.ApprovalTTL.Duration() <= 0 {
		return errors.New("guardrail policy: approval_ttl must be positive")
	}
	seen := map[string]bool{}
	for i := range d.Rules {
		r := &d.Rules[i]
		if strings.TrimSpace(r.ID) == "" {
			return fmt.Errorf("guardrail policy: rule[%d] missing id", i)
		}
		if seen[r.ID] {
			return fmt.Errorf("guardrail policy: duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		if !isValidAction(r.Action) {
			return fmt.Errorf("guardrail policy: rule %q invalid action %q", r.ID, r.Action)
		}
		if len(r.Match.Argv0In) == 0 && len(r.Match.CommandContainsAny) == 0 && r.Match.Shell == "" && len(r.Match.TagsAny) == 0 {
			return fmt.Errorf("guardrail policy: rule %q has empty match", r.ID)
		}
		for _, t := range r.Match.TagsAny {
			if !knownTags[t] {
				return fmt.Errorf("guardrail policy: rule %q unknown tag %q", r.ID, t)
			}
		}
	}
	if d.Egress != nil {
		if d.Egress.Default == "" {
			d.Egress.Default = "deny"
		}
		if d.Egress.Default != "deny" && d.Egress.Default != "allow" {
			return fmt.Errorf("guardrail policy: invalid egress.default %q", d.Egress.Default)
		}
		for _, port := range d.Egress.AllowedPorts {
			if port < 1 || port > 65535 {
				return fmt.Errorf("guardrail policy: invalid egress.allowed_ports entry %d", port)
			}
		}
		if d.Egress.MaxConns < 0 {
			return fmt.Errorf("guardrail policy: egress.max_conns must not be negative")
		}
		if d.Egress.MaxBytesPerDay < 0 {
			return fmt.Errorf("guardrail policy: egress.max_bytes_per_day must not be negative")
		}
	}
	return nil
}

// Command is the input view used by the matcher.
type Command struct {
	Argv     []string
	Cwd      string
	Text     string
	ShellAST string
	Parsed   []string
}

// Result is the deterministic policy judgment before optional LLM review.
type Result struct {
	Action       string   `json:"action"`
	Reason       string   `json:"reason"`
	MatchedRules []string `json:"matched_rules,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	Whitelisted  bool     `json:"whitelisted"`
	NeedsLLM     bool     `json:"needs_llm"`
}

func matchRule(m Match, sig static.Signal, cmd Command) bool {
	if len(m.Argv0In) > 0 {
		if len(cmd.Argv) == 0 {
			return false
		}
		a0 := path.Base(cmd.Argv[0])
		ok := false
		for _, want := range m.Argv0In {
			if a0 == want || path.Base(want) == a0 {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(m.CommandContainsAny) > 0 {
		ok := false
		for _, sub := range m.CommandContainsAny {
			if sub != "" && strings.Contains(cmd.Text, sub) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if m.Shell != "" {
		// A plain command pattern (e.g. "rm -rf /") is matched token- and
		// flag-aware against unwrapped commands; complex patterns keep the
		// generic normalised-text matching below.
		if matched, simple := static.MatchCommandPattern(m.Shell, cmd.Argv, cmd.Parsed); simple {
			if !matched {
				return false
			}
		} else {
			want := normalizeSpaces(m.Shell)
			ok := strings.Contains(normalizeSpaces(cmd.ShellAST), want)
			if !ok {
				for _, pc := range cmd.Parsed {
					if strings.Contains(normalizeSpaces(pc), want) {
						ok = true
						break
					}
				}
			}
			if !ok {
				return false
			}
		}
	}
	if len(m.TagsAny) > 0 {
		ok := false
		for _, t := range m.TagsAny {
			if sig.HasTag(t) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func normalizeSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// Decide applies hard denies, on_static_tags, and ordered rule matches,
// taking the maximum action (allow < require_approval < deny). Hard deny is
// never overridable.
func Decide(doc Document, sig static.Signal, cmd Command) Result {
	res := Result{Action: ActionAllow, Reason: "default_allow", Tags: append([]string(nil), sig.RiskTags...)}
	if len(sig.HardDeny) > 0 {
		res.Action = ActionDeny
		res.Reason = "hard_deny:" + strings.Join(sig.HardDeny, ",")
		res.NeedsLLM = false
		return res
	}
	raise := func(action, reason string) {
		if actionRank(action) > actionRank(res.Action) {
			res.Action = action
			res.Reason = reason
		}
	}
	for _, tag := range sig.RiskTags {
		if act, ok := doc.Defaults.OnStaticTags[tag]; ok {
			raise(act, "static_tag:"+tag)
		}
	}
	allowRuleMatched := false
	for _, r := range doc.Rules {
		if !matchRule(r.Match, sig, cmd) {
			continue
		}
		res.MatchedRules = append(res.MatchedRules, r.ID)
		if r.Action == ActionAllow {
			allowRuleMatched = true
		}
		raise(r.Action, "rule:"+r.ID)
	}
	res.Whitelisted = allowRuleMatched && res.Action == ActionAllow && len(sig.RiskTags) == 0 && len(sig.HardDeny) == 0
	res.NeedsLLM = doc.Defaults.LLMReview.Enabled && res.Action != ActionDeny && !res.Whitelisted
	if res.NeedsLLM && res.Action == ActionAllow {
		res.Reason = "needs_llm_review"
	}
	return res
}
