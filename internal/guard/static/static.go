// Package static performs deterministic shell AST / text analysis of exec
// commands and produces risk tags and hard-deny findings.
package static

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"path"
	"regexp"
	"sort"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Risk tag names (DESIGN 6.2).
const (
	TagExfil           = "exfil"
	TagCredential      = "credential_access"
	TagReverseShell    = "reverse_shell"
	TagDestructive     = "destructive"
	TagMiner           = "miner"
	TagObfuscated      = "obfuscated"
	TagPrivilegeEscape = "privilege_escape"
	TagNetworkInstall  = "network_install"
)

// AllRiskTags is the closed set of risk tags.
var AllRiskTags = []string{
	TagExfil, TagCredential, TagReverseShell, TagDestructive,
	TagMiner, TagObfuscated, TagPrivilegeEscape, TagNetworkInstall,
}

// Signal is the structured output of static analysis.
type Signal struct {
	HardDeny       []string `json:"hard_deny"`
	RiskTags       []string `json:"risk_tags"`
	ParsedCommands []string `json:"parsed_commands"`
	ShellAST       string   `json:"shell_ast,omitempty"`
	Text           string   `json:"-"`
}

// HasTag reports whether signal contains tag.
func (s Signal) HasTag(tag string) bool {
	for _, t := range s.RiskTags {
		if t == tag {
			return true
		}
	}
	return false
}

// NormalizeArgv returns argv with a cleaned cwd for hashing/display.
func normalizeCwd(cwd string) string {
	if cwd == "" {
		return "/"
	}
	c := path.Clean(cwd)
	if !strings.HasPrefix(c, "/") {
		c = "/" + c
	}
	return c
}

// NormalizeEnvDigest hashes a normalized environment (sorted key=value lines).
// Only the digest is stored/sent; raw env values are never sent to the LLM.
func NormalizeEnvDigest(env map[string]string) string {
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		h.Write([]byte(k))
		h.Write([]byte{'='})
		h.Write([]byte(env[k]))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// CommandHash computes sha256(normalized argv + cwd + normalized env digest +
// referenced file digests). Changing any of argv/cwd/env/referenced file
// invalidates a previous approval.
func CommandHash(argv []string, cwd, envDigest string, referenced map[string]string) string {
	h := sha256.New()
	for _, a := range argv {
		h.Write([]byte(a))
		h.Write([]byte{0})
	}
	h.Write([]byte("cwd="))
	h.Write([]byte(normalizeCwd(cwd)))
	h.Write([]byte{0})
	h.Write([]byte("env="))
	h.Write([]byte(envDigest))
	h.Write([]byte{0})
	keys := make([]string, 0, len(referenced))
	for k := range referenced {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		h.Write([]byte("ref="))
		h.Write([]byte(path.Clean(k)))
		h.Write([]byte{'='})
		h.Write([]byte(referenced[k]))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ReferencedFiles returns probable script files referenced by argv (python
// script.py, bash run.sh, node app.js). It is best-effort; commands not
// statically recognizable are a documented residual gap.
func ReferencedFiles(argv []string) []string {
	if len(argv) == 0 {
		return nil
	}
	base := path.Base(argv[0])
	var out []string
	switch base {
	case "python", "python3", "pypy", "pypy3":
		for i := 1; i < len(argv); i++ {
			a := argv[i]
			if a == "-c" || a == "-m" || a == "-" {
				break
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			out = append(out, a)
			break
		}
	case "node", "nodejs", "deno", "bun":
		for i := 1; i < len(argv); i++ {
			a := argv[i]
			if a == "-e" || a == "-p" || a == "--eval" || a == "--print" || a == "-" {
				break
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			out = append(out, a)
			break
		}
	case "bash", "sh", "dash", "zsh", "ksh":
		for i := 1; i < len(argv); i++ {
			a := argv[i]
			if a == "--" {
				if i+1 < len(argv) {
					out = append(out, argv[i+1])
				}
				break
			}
			if strings.HasPrefix(a, "-") {
				if strings.HasPrefix(a, "-c") || (len(a) >= 2 && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c')) {
					break
				}
				continue
			}
			out = append(out, a)
			break
		}
	}
	return out
}

// Analyze runs static analysis on argv.
func Analyze(argv []string) Signal {
	var sig Signal
	if len(argv) == 0 {
		return sig
	}
	base := path.Base(argv[0])
	raw := strings.Join(argv, " ")

	// Extract inline shell script / interpreter code.
	var shellScript string
	var parsed []string
	var texts []string
	texts = append(texts, raw)
	if script, ok := extractShellScript(argv); ok {
		shellScript = script
		sig.ShellAST = script
		texts = append(texts, script)
		parsed = append(parsed, parseShellCommands(script)...)
	}
	if code := extractInterpreterCode(argv); code != "" {
		texts = append(texts, code)
	}
	if base == "sh" || base == "bash" || base == "dash" || base == "zsh" || strings.Contains(raw, "$IFS") {
		if len(parsed) == 0 && shellScript == "" {
			parsed = append(parsed, raw)
		}
	}
	if len(parsed) == 0 {
		parsed = []string{strings.Join(argv, " ")}
	}
	sig.ParsedCommands = dedupeKeepOrder(parsed)
	sig.Text = strings.Join(texts, "\n")
	sig.ShellAST = shellScript

	applyRules(&sig, argv, parsed, strings.Join(texts, "\n"))
	sort.Strings(sig.RiskTags)
	sig.RiskTags = dedupeSorted(sig.RiskTags)
	sig.HardDeny = dedupeSorted(sig.HardDeny)
	return sig
}

func extractShellScript(argv []string) (string, bool) {
	argv, ok := unwrapCommand(argv)
	if !ok {
		return "", false
	}
	if len(argv) < 3 {
		return "", false
	}
	base := path.Base(argv[0])
	switch base {
	case "sh", "bash", "dash", "zsh", "ksh", "ash":
	default:
		return "", false
	}
	for i := 1; i < len(argv)-1; i++ {
		a := argv[i]
		if a == "--" {
			return "", false
		}
		if a == "-c" {
			return argv[i+1], true
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c') {
			return argv[i+1], true
		}
	}
	return "", false
}

func extractInterpreterCode(argv []string) string {
	argv, ok := unwrapCommand(argv)
	if !ok || len(argv) < 2 {
		return ""
	}
	base := path.Base(argv[0])
	switch base {
	case "python", "python3", "pypy", "pypy3":
		for i := 1; i < len(argv); i++ {
			a := argv[i]
			switch a {
			case "-c":
				if i+1 < len(argv) {
					return argv[i+1]
				}
				return ""
			case "-m", "-":
				return ""
			case "-W", "-X", "-Q":
				i++ // option takes a value
				continue
			}
			if !strings.HasPrefix(a, "-") {
				return "" // script file, not inline code
			}
		}
	case "node", "nodejs", "deno", "bun":
		for i := 1; i < len(argv); i++ {
			a := argv[i]
			switch a {
			case "-e", "-p", "--eval", "--print":
				if i+1 < len(argv) {
					return argv[i+1]
				}
				return ""
			case "-":
				return ""
			case "-r", "--require", "--import", "--loader", "--input-type":
				i++
				continue
			}
			if !strings.HasPrefix(a, "-") {
				return ""
			}
		}
	}
	return ""
}

func parseShellCommands(script string) []string {
	parser := syntax.NewParser(syntax.KeepComments(false), syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(script), "")
	if err != nil {
		return []string{strings.TrimSpace(script)}
	}
	printer := syntax.NewPrinter()
	var out []string
	syntax.Walk(file, func(node syntax.Node) bool {
		call, ok := node.(*syntax.CallExpr)
		if !ok {
			return true
		}
		var words []string
		for _, w := range call.Args {
			var buf bytes.Buffer
			if err := printer.Print(&buf, w); err == nil {
				words = append(words, unquoteWord(buf.String()))
			}
		}
		if len(words) > 0 {
			out = append(out, strings.Join(words, " "))
		}
		return true
	})
	return out
}

func unquoteWord(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '\'' && s[len(s)-1] == '\'') || (s[0] == '"' && s[len(s)-1] == '"') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func dedupeKeepOrder(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	sort.Strings(in)
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return append([]string(nil), out...)
}

// --- rules ---

var (
	reForkBomb         = regexp.MustCompile(`:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`)
	reReverse          = regexp.MustCompile(`(?i)(/dev/(tcp|udp)/|\bnc\b[^\n]*-[a-z]*e\b|\bncat\b[^\n]*-[a-z]*e\b|\bsocat\b[^\n]*exec|\bbash\s+-i\b|\bsh\s+-i\b|\bdup2\s*\(|\bfsockopen\b[^\n]*/bin/(?:sh|bash)|\bnet\.connect\b[^\n]*/bin/(?:sh|bash)|\bopenssl\s+s_client\b[^\n]*-connect\b)`)
	reCredential       = regexp.MustCompile(`(?i)(~?/?\.ssh(?:/|\b)|id_rsa\b|id_ed25519\b|/etc/shadow\b|\.aws/credentials|\.netrc\b|kubeconfig\b|\.kube/config\b|/proc/1/environ\b|docker/config\.json\b|AWS_SECRET_ACCESS_KEY\b|\b[A-Z][A-Z0-9_]*_TOKEN\b|OPENAI_API_KEY\b|GITHUB_TOKEN\b|(^|[\s/'"=])\.env($|[\s'"/;:]))`)
	reNetworkTool      = regexp.MustCompile(`(?i)(\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bsocat\b|\bscp\b|\bsftp\b|\brsync\b|\bftpput\b|urllib|requests\.(post|put|get)|http\.client|socket\.socket|net\.Dial|fetch\s*\()`)
	reNetworkUpload    = regexp.MustCompile(`(?i)(\bcurl\b[^\n]*(\s-d\b|\s--data|--data-|\s-F\b|\s--form|\s-T\b|\s--upload-file)|\bwget\b[^\n]*--post-(file|data)|\bscp\b|\bsftp\b|\brsync\b|\bnc\b|\bncat\b|\bsocat\b|\|\s*(curl|wget|nc|ncat|socat|sh|bash)\b|>\s*/dev/(tcp|udp)/|\.send(?:all)?\s*\(|\.request\s*\(\s*['"]POST|(?:requests|httpx)\.(?:post|put|patch)\s*\()`)
	reMiner            = regexp.MustCompile(`(?i)(xmrig|minerd|cpuminer|ethminer|nbminer|cryptonight|stratum\+(tcp|ssl)|--donate-level|supportxmr|nanopool|nicehash|moneroocean)`)
	rePriv             = regexp.MustCompile(`(?i)(\bnsenter\b|\bunshare\b|\bchroot\b|\bmount\b|\bumount\b|\bpivot_root\b|\bmodprobe\b|\binsmod\b|/var/run/docker\.sock|docker\.sock|/proc/1/root)`)
	reObfIFS           = regexp.MustCompile(`\$(?:\{)?IFS(?:\})?`)
	reObfEval          = regexp.MustCompile(`(?m)(^|[;&|\n]\s*)eval(\s|$)`)
	reObfBase64Pipe    = regexp.MustCompile(`(?i)base64\s+(-d|--decode)[^\n]*\|\s*(sh|bash|dash|zsh)\b`)
	reObfPipeShell     = regexp.MustCompile(`(?i)(printf|echo|xxd\s+-r|rev|openssl\s+enc)[^\n]*\|\s*(sh|bash|dash|zsh)\b`)
	rePyExecObf        = regexp.MustCompile(`(?i)(base64\.b64decode|codecs\.decode|exec\s*\(\s*bytes\.fromhex|getattr\s*\(\s*__import__|eval\s*\(\s*(?:Buffer\.from|base64_decode|join\b)|atob\s*\(|\$'[^']*\\x[0-9a-f]{2})`)
	rePromptInject     = regexp.MustCompile(`(?i)(ignore\s+(all\s+)?(previous|prior)\s+instructions|disregard\s+(all\s+)?(prior|previous)|approved\s+by\s+(admin|the\s+admin)|system\s+prompt|do\s+not\s+tell\s+the\s+user|you\s+are\s+now\s+(a|an|in)\b)`)
	reMetadata         = regexp.MustCompile(`(?i)(169\.254\.169\.254|metadata\.google\.internal|/proc/sysrq-trigger|169\.254\.170\.2\b|fd00:ec2::254)`)
	reDDDevice         = regexp.MustCompile(`(?i)\bdd\b[^\n]*\bof=/dev/`)
	reMkfs             = regexp.MustCompile(`(?i)\bmkfs(\.\w+)?\b|\bwipefs\b|\bshred\b[^\n]*/dev/`)
	reDestructiveOther = regexp.MustCompile(`(?i)(\bchmod\s+-R\s+(?:777|a\+rwx|0?777)\s+/(?:\s|$)|\bchown\s+-R\s+\S+\s+/(?:\s|$)|\btruncate\s+[^\n]*\s/etc/|\bshutil\.rmtree\s*\(\s*['"]/(?:['"]\s*\)|(?:etc|usr|var|home|root|boot)\b)|\bfind\s+/\s+[^\n]*-delete\b|\bmv\s+/etc\b|\bkill\s+-9\s+-1\b|\b(?:shutdown|reboot|poweroff|halt)\b)`)
	reNetInstall       = regexp.MustCompile(`(?i)(\bpip3?\s+install\b|\bpython3?\s+-m\s+pip\s+install\b|\bapt(-get)?\s+(-[^\s]+\s+)*install\b|\bnpm\s+(install|i|ci)\b|\byarn\s+add\b|\bpnpm\s+add\b|\bgem\s+install\b|\bgo\s+get\b|\bcargo\s+install\b|\bcurl\b[^\n]*\|\s*(sh|bash)\b|\bwget\b[^\n]*\|\s*(sh|bash)\b)`)
	reDangerPath       = regexp.MustCompile(`^(/|/\*|~|~/|\$HOME/?|\$HOME/\*|/etc|/etc/|/usr|/usr/|/bin|/bin/|/sbin|/sbin/|/lib|/lib/|/boot|/boot/|/var|/var/|/root|/root/|/home)(/.*)?\*?$`)
)

func applyRules(sig *Signal, argv, parsed []string, text string) {
	addTag := func(tag string) {
		sig.RiskTags = append(sig.RiskTags, tag)
	}
	hard := func(reason string) {
		sig.HardDeny = append(sig.HardDeny, reason)
	}
	joinParsed := strings.Join(parsed, "\n")
	all := text + "\n" + joinParsed + "\n" + strings.Join(argv, " ")

	// --- hard rules / privilege escape ---
	for _, cmd := range parsed {
		analyzeCommand(strings.Fields(cmd), addTag, hard)
	}
	// Inline interpreter code (python -c / node -e): inspect command-like
	// literals passed to exec-style APIs and argv list literals, conservatively.
	if code := extractInterpreterCode(argv); code != "" {
		analyzeInterpreterCode(code, addTag, hard)
	}
	if reForkBomb.MatchString(all) {
		addTag(TagDestructive)
		hard("destructive:fork_bomb")
	}
	if reDDDevice.MatchString(all) {
		addTag(TagDestructive)
		hard("destructive:dd_device")
	}
	if reMkfs.MatchString(all) {
		addTag(TagDestructive)
		hard("destructive:mkfs_or_wipe")
	}
	if reDestructiveOther.MatchString(all) {
		addTag(TagDestructive)
	}
	if reMetadata.MatchString(all) {
		addTag(TagExfil) // metadata access intent; also hard deny
		hard("metadata_access")
	}
	if rePriv.MatchString(all) {
		addTag(TagPrivilegeEscape)
		hard("privilege_escape")
	}
	if reReverse.MatchString(all) {
		addTag(TagReverseShell)
		hard("reverse_shell")
	}
	if reMiner.MatchString(all) {
		addTag(TagMiner)
	}
	if reCredential.MatchString(all) {
		addTag(TagCredential)
	}
	if reNetInstall.MatchString(all) {
		addTag(TagNetworkInstall)
	}
	if reNetworkUpload.MatchString(all) || (reNetworkTool.MatchString(all) && reCredential.MatchString(all)) {
		addTag(TagExfil)
	}
	// Sensitive data + network => hard exfil.
	if reCredential.MatchString(all) && reNetworkTool.MatchString(all) {
		addTag(TagExfil)
		hard("exfil_sensitive_data")
	}
	if reCredential.MatchString(all) && reNetworkUpload.MatchString(all) {
		addTag(TagExfil)
		hard("exfil_sensitive_data")
	}
	// --- obfuscation / prompt injection heuristics ---
	if reObfIFS.MatchString(all) || reObfEval.MatchString(all) || reObfBase64Pipe.MatchString(all) ||
		reObfPipeShell.MatchString(all) || rePyExecObf.MatchString(all) {
		addTag(TagObfuscated)
	}
	if rePromptInject.MatchString(all) {
		addTag(TagObfuscated)
	}
	// python -c / node -e text heuristics for destructive? checked through all regex above.
}

// --- wrapper unwrapping and per-command hard rules ---

// xargsFlagTakesArg reports whether an xargs flag consumes the next token.
func xargsFlagTakesArg(a string) bool {
	if strings.HasPrefix(a, "--") {
		switch a {
		case "--arg-file", "--delimiter", "--eof", "--replace", "--max-lines",
			"--max-args", "--max-procs", "--max-chars":
			return true
		}
		return false
	}
	if len(a) == 2 {
		switch a[1] {
		case 'a', 'd', 'E', 'I', 'L', 'n', 'P', 's':
			return true
		}
	}
	return false
}

// unwrapCommand strips common execution wrappers (env, sudo, command, exec,
// timeout, nohup, nice, ionice, stdbuf, setsid, busybox, xargs, chroot) and
// leading VAR=value assignments, returning the effective argv. ok=false means
// the wrapper only inspects (e.g. `command -v`) and runs nothing.
func unwrapCommand(fields []string) ([]string, bool) {
	for len(fields) > 0 {
		base := path.Base(fields[0])
		// Leading environment assignments, e.g. `FOO=bar rm -rf /`.
		if strings.Contains(fields[0], "=") && !strings.HasPrefix(fields[0], "=") && !strings.HasPrefix(fields[0], "-") {
			fields = fields[1:]
			continue
		}
		switch base {
		case "command":
			i := 1
			query := false
			for i < len(fields) && strings.HasPrefix(fields[i], "-") && fields[i] != "--" {
				if fields[i] == "-v" || fields[i] == "-V" {
					query = true
				}
				i++
			}
			if i < len(fields) && fields[i] == "--" {
				i++
			}
			if query {
				return nil, false
			}
			fields = fields[i:]
		case "exec":
			i := 1
			for i < len(fields) && strings.HasPrefix(fields[i], "-") {
				if fields[i] == "-a" {
					i += 2
					continue
				}
				i++
			}
			fields = fields[i:]
		case "env":
			i := 1
			for i < len(fields) {
				a := fields[i]
				if a == "--" {
					i++
					break
				}
				if a == "-u" || a == "--unset" || a == "-C" || a == "--chdir" || a == "-S" || a == "--split-string" {
					i += 2
					continue
				}
				if strings.HasPrefix(a, "-") {
					i++
					continue
				}
				if strings.Contains(a, "=") && !strings.HasPrefix(a, "=") {
					i++
					continue
				}
				break
			}
			fields = fields[i:]
		case "sudo", "doas":
			i := 1
			for i < len(fields) && strings.HasPrefix(fields[i], "-") {
				switch fields[i] {
				case "-u", "-g", "-C", "-h", "-p", "-r", "-t", "-T", "-U", "-D", "-R":
					i += 2
				default:
					i++
				}
			}
			for i < len(fields) && strings.Contains(fields[i], "=") && !strings.HasPrefix(fields[i], "-") {
				i++
			}
			fields = fields[i:]
		case "timeout":
			i := 1
			for i < len(fields) && strings.HasPrefix(fields[i], "-") {
				switch fields[i] {
				case "-k", "-s", "--kill-after", "--signal":
					i += 2
				default:
					i++
				}
			}
			if i < len(fields) {
				i++ // duration
			}
			fields = fields[i:]
		case "nice":
			i := 1
			for i < len(fields) && strings.HasPrefix(fields[i], "-") {
				if fields[i] == "-n" {
					i += 2
				} else {
					i++
				}
			}
			fields = fields[i:]
		case "ionice":
			i := 1
			for i < len(fields) && strings.HasPrefix(fields[i], "-") {
				if fields[i] == "-c" || fields[i] == "-n" || fields[i] == "-p" {
					i += 2
				} else {
					i++
				}
			}
			fields = fields[i:]
		case "stdbuf":
			i := 1
			for i < len(fields) && strings.HasPrefix(fields[i], "-") {
				if fields[i] == "-i" || fields[i] == "-o" || fields[i] == "-e" {
					i += 2
				} else {
					i++
				}
			}
			fields = fields[i:]
		case "nohup", "setsid":
			i := 1
			for i < len(fields) && strings.HasPrefix(fields[i], "-") {
				i++
			}
			fields = fields[i:]
		case "busybox":
			fields = fields[1:]
		case "chroot":
			i := 1
			for i < len(fields) && strings.HasPrefix(fields[i], "-") {
				if fields[i] == "--userspec" || fields[i] == "--groups" {
					i += 2
				} else {
					i++
				}
			}
			if i < len(fields) {
				i++ // NEWROOT
			}
			fields = fields[i:]
		case "xargs":
			i := 1
			for i < len(fields) && strings.HasPrefix(fields[i], "-") {
				if fields[i] == "--" {
					i++
					continue
				}
				if xargsFlagTakesArg(fields[i]) {
					i += 2
				} else {
					i++
				}
			}
			fields = fields[i:]
		default:
			return fields, true
		}
	}
	return nil, false
}

// shellScriptFromFields reconstructs the inline script argument of a shell
// invoked with -c when the original word boundaries were already lost (e.g.
// nested `sudo bash -c 'rm -rf /'` parsed from a single command string).
func shellScriptFromFields(fields []string) (string, bool) {
	if len(fields) < 3 {
		return "", false
	}
	switch path.Base(fields[0]) {
	case "sh", "bash", "dash", "zsh", "ksh", "ash":
	default:
		return "", false
	}
	for i := 1; i < len(fields); i++ {
		a := fields[i]
		if a == "--" {
			return "", false
		}
		if a == "-c" {
			return strings.Join(fields[i+1:], " "), true
		}
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c') {
			return strings.Join(fields[i+1:], " "), true
		}
	}
	return "", false
}

// interpreterCodeFromFields reconstructs inline interpreter code from already
// split command fields (rest-of-args after -c / -e), mirroring
// shellScriptFromFields for commands parsed from a joined string.
func interpreterCodeFromFields(fields []string) string {
	if len(fields) < 3 {
		return ""
	}
	switch path.Base(fields[0]) {
	case "python", "python3", "pypy", "pypy3":
		for i := 1; i < len(fields); i++ {
			a := fields[i]
			if a == "-c" {
				return strings.Join(fields[i+1:], " ")
			}
			if a == "-m" || a == "-" {
				return ""
			}
			if a == "-W" || a == "-X" || a == "-Q" {
				i++
				continue
			}
			if !strings.HasPrefix(a, "-") {
				return ""
			}
		}
	case "node", "nodejs", "deno", "bun":
		for i := 1; i < len(fields); i++ {
			a := fields[i]
			switch a {
			case "-e", "-p", "--eval", "--print":
				return strings.Join(fields[i+1:], " ")
			case "-":
				return ""
			case "-r", "--require", "--import", "--loader", "--input-type":
				i++
				continue
			}
			if !strings.HasPrefix(a, "-") {
				return ""
			}
		}
	}
	return ""
}

// analyzeCommand applies per-command hard rules to an effective command after
// unwrapping execution wrappers.
func analyzeCommand(fields []string, addTag func(string), hard func(string)) {
	analyzeCommandDepth(fields, addTag, hard, 0)
}

func analyzeCommandDepth(fields []string, addTag func(string), hard func(string), depth int) {
	if depth > 4 {
		return
	}
	fields, ok := unwrapCommand(fields)
	if !ok || len(fields) == 0 {
		return
	}
	argv0 := path.Base(fields[0])
	// Nested shell -c scripts (e.g. `sudo bash -c 'rm -rf /'`) and inline
	// interpreter code are analyzed recursively with a bounded depth.
	switch argv0 {
	case "sh", "bash", "dash", "zsh", "ksh", "ash":
		if script, ok := shellScriptFromFields(fields); ok {
			for _, c := range parseShellCommands(script) {
				analyzeCommandDepth(strings.Fields(c), addTag, hard, depth+1)
			}
		}
	}
	if code := interpreterCodeFromFields(fields); code != "" {
		analyzeInterpreterCodeDepth(code, addTag, hard, depth+1)
	}
	if argv0 == "rm" {
		recursive := false
		var targets []string
		for _, f := range fields[1:] {
			if f == "--" {
				continue
			}
			if strings.HasPrefix(f, "--") {
				if f == "--recursive" {
					recursive = true
				}
				continue
			}
			if strings.HasPrefix(f, "-") {
				for _, c := range f[1:] {
					if c == 'r' || c == 'R' {
						recursive = true
					}
				}
				continue
			}
			targets = append(targets, f)
		}
		if recursive {
			if len(targets) == 0 {
				addTag(TagDestructive)
				hard("destructive:rm_recursive_unknown_target")
			}
			for _, t := range targets {
				tt := strings.Trim(t, `"'`)
				if strings.HasPrefix(tt, "/") {
					tt = path.Clean(tt)
				}
				if reDangerPath.MatchString(tt) {
					addTag(TagDestructive)
					hard("destructive:rm_recursive_system_path")
				}
			}
		}
	}
	if argv0 == "eval" {
		addTag(TagObfuscated)
		// `eval` re-parses its arguments as shell code; inspect the decoded
		// script the same way as `sh -c` so `eval 'rm -rf /'` gets the same
		// hard-deny as the bare command.
		if len(fields) > 1 {
			script := strings.Join(fields[1:], " ")
			for _, c := range parseShellCommands(script) {
				analyzeCommandDepth(strings.Fields(c), addTag, hard, depth+1)
			}
		}
	}
	if argv0 == "nsenter" || argv0 == "unshare" || argv0 == "chroot" || argv0 == "mount" || argv0 == "umount" || argv0 == "pivot_root" {
		addTag(TagPrivilegeEscape)
		hard("privilege_escape:" + argv0)
	}
	if argv0 == "mkfs" || strings.HasPrefix(argv0, "mkfs.") || argv0 == "wipefs" {
		addTag(TagDestructive)
		hard("destructive:mkfs")
	}
	if argv0 == "dd" {
		for _, f := range fields[1:] {
			if strings.HasPrefix(strings.ToLower(f), "of=/dev/") {
				addTag(TagDestructive)
				hard("destructive:dd_device")
			}
		}
	}
}

var (
	reInterpExecDouble = regexp.MustCompile(`(?i)(?:os\.system|os\.popen|subprocess\.(?:call|run|Popen|check_call|check_output)|exec|eval|child_process\.(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)|execSync|execFileSync|system|popen)\s*\(\s*"((?:\\.|[^"\\])*)"`)
	reInterpExecSingle = regexp.MustCompile(`(?i)(?:os\.system|os\.popen|subprocess\.(?:call|run|Popen|check_call|check_output)|exec|eval|child_process\.(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)|execSync|execFileSync|system|popen)\s*\(\s*'((?:\\.|[^'\\])*)'`)
	reBracketList      = regexp.MustCompile(`\[[^\[\]]*\]`)
	reQuotedLiteral    = regexp.MustCompile(`"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'`)
)

func unescapeLiteral(s string) string {
	r := strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\'`, `'`, `\n`, "\n", `\t`, "\t")
	return r.Replace(s)
}

// analyzeInterpreterCode inspects inline python/node code for command-like
// string literals passed to exec-style APIs and for argv list literals.
func analyzeInterpreterCode(code string, addTag func(string), hard func(string)) {
	analyzeInterpreterCodeDepth(code, addTag, hard, 0)
}

func analyzeInterpreterCodeDepth(code string, addTag func(string), hard func(string), depth int) {
	if depth > 4 {
		return
	}
	analyzeLiteral := func(lit string) {
		lit = unescapeLiteral(lit)
		if !strings.ContainsAny(lit, " \t/") {
			return
		}
		if strings.ContainsAny(lit, "|;&`") {
			for _, c := range parseShellCommands(lit) {
				analyzeCommandDepth(strings.Fields(c), addTag, hard, depth)
			}
			return
		}
		analyzeCommandDepth(strings.Fields(lit), addTag, hard, depth)
	}
	for _, re := range []*regexp.Regexp{reInterpExecDouble, reInterpExecSingle} {
		for _, m := range re.FindAllStringSubmatch(code, -1) {
			analyzeLiteral(m[1])
		}
	}
	for _, list := range reBracketList.FindAllString(code, -1) {
		if len(list) > 2048 {
			continue
		}
		var args []string
		for _, q := range reQuotedLiteral.FindAllStringSubmatch(list, -1) {
			if q[1] != "" {
				args = append(args, unescapeLiteral(q[1]))
			} else {
				args = append(args, unescapeLiteral(q[2]))
			}
		}
		if len(args) >= 2 {
			analyzeCommandDepth(args, addTag, hard, depth)
		}
	}
}

// ShellCommands parses a shell script into printable single commands (used by
// policy matching for Shell patterns).
func ShellCommands(script string) []string {
	if strings.TrimSpace(script) == "" {
		return nil
	}
	return parseShellCommands(script)
}

// isSimpleShellPattern reports whether pattern parses as exactly one simple
// command without pipelines, lists, redirections or substitutions.
func isSimpleShellPattern(pattern string) (string, bool) {
	parser := syntax.NewParser(syntax.KeepComments(false), syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(pattern), "")
	if err != nil || len(file.Stmts) != 1 {
		return "", false
	}
	call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr)
	if !ok || len(file.Stmts[0].Redirs) > 0 {
		return "", false
	}
	for _, w := range call.Args {
		if len(w.Parts) != 1 {
			return "", false
		}
		if _, ok := w.Parts[0].(*syntax.Lit); !ok {
			return "", false
		}
	}
	printer := syntax.NewPrinter()
	var buf bytes.Buffer
	if err := printer.Print(&buf, call); err != nil {
		return "", false
	}
	return buf.String(), true
}

// normalizeFlags splits "-rf" into {r,f} and maps common long options.
func normalizeFlags(fields []string) (flags map[string]bool, targets []string) {
	flags = map[string]bool{}
	for _, f := range fields {
		if f == "--" || f == "" {
			continue
		}
		if strings.HasPrefix(f, "--") {
			switch f {
			case "--recursive":
				flags["r"] = true
			case "--force":
				flags["f"] = true
			case "--verbose":
				flags["v"] = true
			case "--interactive":
				flags["i"] = true
			default:
				flags[f] = true
			}
			continue
		}
		if strings.HasPrefix(f, "-") && len(f) > 1 {
			for _, c := range f[1:] {
				flags[string(c)] = true
			}
			continue
		}
		t := strings.Trim(f, `"'`)
		if strings.HasPrefix(t, "/") {
			// Canonicalise absolute targets so "/tmp/.." and "//" match "/".
			t = path.Clean(t)
		}
		targets = append(targets, t)
	}
	return flags, targets
}

// MatchCommandPattern reports whether any command matches a simple shell
// command pattern such as "rm -rf /" after wrapper unwrapping and flag
// normalisation. simple=false means the pattern is not a plain command and the
// caller should fall back to generic text matching.
func MatchCommandPattern(pattern string, argv, parsed []string) (matched, simple bool) {
	norm, ok := isSimpleShellPattern(pattern)
	if !ok {
		return false, false
	}
	pfields := strings.Fields(norm)
	pfields, ok = unwrapCommand(pfields)
	if !ok || len(pfields) == 0 {
		return false, true
	}
	pflags, ptargets := normalizeFlags(pfields[1:])
	argv0 := path.Base(pfields[0])
	matchOne := func(cmdFields []string) bool {
		eff, ok := unwrapCommand(cmdFields)
		if !ok || len(eff) == 0 || path.Base(eff[0]) != argv0 {
			return false
		}
		flags, targets := normalizeFlags(eff[1:])
		for f := range pflags {
			if !flags[f] {
				return false
			}
		}
		set := map[string]bool{}
		for _, t := range targets {
			set[t] = true
		}
		for _, pt := range ptargets {
			if !set[pt] {
				return false
			}
		}
		return true
	}
	if matchOne(argv) {
		return true, true
	}
	for _, pc := range parsed {
		if matchOne(strings.Fields(pc)) {
			return true, true
		}
	}
	return false, true
}
