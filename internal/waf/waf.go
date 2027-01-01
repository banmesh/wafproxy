package waf

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	wasilibs "github.com/corazawaf/coraza-wasilibs"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"golang.org/x/sys/cpu"
)

const bodyLimit = 128 << 10

// wazero compiles to native code on arm64, and on amd64 only with SSE4.1.
// Without that it interprets, which is far slower than Coraza's own operators.
func init() {
	fast := runtime.GOARCH == "arm64" ||
		(runtime.GOARCH == "amd64" && cpu.X86.HasSSE41)
	if fast {
		wasilibs.Register()
	}
	log.Printf("waf: wasilibs enabled=%t", fast)
}

type Engine struct {
	waf             coraza.WAF
	excludedRuleIDs []string
}

type Result struct {
	RuleIDs  []string // filtered IDs used in the standard event
	AllIDs   []string // unfiltered, for debug events
	Messages []string // rule messages, for debug events
	Allowed  bool     // a matched rule had the allow action
	Status   int      // set only when Blocked or Err != nil
	Blocked  bool
	Err      error
	BodyLen  int           // bytes fed to Coraza
	Duration time.Duration // time spent in Inspect
}

// New builds an engine from the CRS plus the given directive files, loaded in
// order. Empty paths are skipped.
func New(mode string, pluginPatterns []string, ruleFiles ...string) (*Engine, error) {
	engine, ok := map[string]string{"detect": "DetectionOnly", "block": "On"}[mode]
	if !ok {
		return nil, fmt.Errorf("mode must be detect or block")
	}
	pconfig, pbefore, pafter, err := expandPlugins(pluginPatterns)
	if err != nil {
		return nil, err
	}

	conf := coraza.NewWAFConfig().WithRootFS(coreruleset.FS)
	var all strings.Builder
	add := func(path string) error {
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		conf = conf.WithDirectives(string(data))
		all.Write(data)
		all.WriteByte('\n')
		return nil
	}

	// Stage 0: Coraza defaults + CRS setup. Plugins must come after this so
	// they can override crs-setup defaults (tx.allowed_methods, etc.).
	conf = conf.WithDirectives(`
Include @coraza.conf-recommended
Include @crs-setup.conf.example
`)
	// Stage 1: plugin -config and -before. Must precede @owasp_crs so their
	// ctl/setvar actions take effect before CRS rules evaluate.
	for _, p := range pconfig {
		if err := add(p); err != nil {
			return nil, err
		}
	}
	for _, p := range pbefore {
		if err := add(p); err != nil {
			return nil, err
		}
	}
	// Stage 2: CRS rules.
	conf = conf.WithDirectives(`
Include @owasp_crs/*.conf
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess Off
SecAuditEngine Off
`)
	// Stage 3: plugin -after. Load-time SecRuleRemoveById of CRS rules.
	for _, p := range pafter {
		if err := add(p); err != nil {
			return nil, err
		}
	}
	// Stage 4: user rules (existing behaviour).
	for _, path := range ruleFiles {
		if path == "" {
			continue
		}
		if err := add(path); err != nil {
			return nil, err
		}
	}

	excludedRuleIDs := removedRuleIDs(all.String())
	conf = conf.WithDirectives("SecRuleEngine " + engine)
	w, err := coraza.NewWAF(conf)
	if err != nil {
		return nil, err
	}
	return &Engine{waf: w, excludedRuleIDs: excludedRuleIDs}, nil
}

func expandPlugins(patterns []string) (config, before, after []string, err error) {
	seen := map[string]bool{}
	for _, pat := range patterns {
		matches, gerr := filepath.Glob(pat)
		if gerr != nil {
			return nil, nil, nil, fmt.Errorf("plugin pattern %q: %w", pat, gerr)
		}
		if len(matches) == 0 {
			return nil, nil, nil, fmt.Errorf("plugin pattern %q: no files match", pat)
		}
		for _, f := range matches {
			if seen[f] {
				continue
			}
			seen[f] = true
			switch {
			case strings.HasSuffix(f, "-config.conf"):
				config = append(config, f)
			case strings.HasSuffix(f, "-after.conf"):
				after = append(after, f)
			default: // "-before.conf" or unclassified
				before = append(before, f)
			}
		}
	}
	return
}

// ExcludedRuleIDs returns the IDs configured with SecRuleRemoveById.
func (e *Engine) ExcludedRuleIDs() []string {
	return append([]string(nil), e.excludedRuleIDs...)
}

func removedRuleIDs(directives string) []string {
	var ids []string
	seen := make(map[string]struct{})
	var logicalLine strings.Builder
	addLine := func(line string) {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], "SecRuleRemoveById") {
			return
		}
		for _, id := range fields[1:] {
			if strings.HasPrefix(id, "#") {
				break
			}
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				ids = append(ids, id)
			}
		}
	}

	for _, line := range strings.Split(directives, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || (logicalLine.Len() == 0 && strings.HasPrefix(line, "#")) {
			continue
		}
		continued := strings.HasSuffix(line, "\\")
		if continued {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\\"))
		}
		if logicalLine.Len() > 0 {
			logicalLine.WriteByte(' ')
		}
		logicalLine.WriteString(line)
		if !continued {
			addLine(logicalLine.String())
			logicalLine.Reset()
		}
	}
	if logicalLine.Len() > 0 {
		addLine(logicalLine.String())
	}
	return ids
}

// Inspect runs the Coraza transaction. Duration and BodyLen are always
// populated so the caller can log them regardless of outcome.
func (e *Engine) Inspect(r *http.Request, clientIP string) (result Result) {
	start := time.Now()
	defer func() { result.Duration = time.Since(start) }()

	tx := e.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		if err := tx.Close(); err != nil {
			log.Printf("waf close: %v", err)
		}
	}()
	// Runs before the Close above, so error returns keep their matches too.
	defer collect(tx, &result)

	tx.ProcessConnection(clientIP, 0, "", 0)
	tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)
	for k, vs := range r.Header {
		for _, v := range vs {
			tx.AddRequestHeader(k, v)
		}
	}
	tx.AddRequestHeader("Host", r.Host)
	tx.SetServerName(r.Host)
	for _, te := range r.TransferEncoding {
		tx.AddRequestHeader("Transfer-Encoding", te)
	}

	it := tx.ProcessRequestHeaders()
	if it == nil {
		if r.Body != nil && r.Body != http.NoBody && tx.IsRequestBodyAccessible() {
			body, err := io.ReadAll(io.LimitReader(r.Body, bodyLimit))
			if err != nil {
				result.Err = err
				result.Status = http.StatusBadRequest
				return
			}
			result.BodyLen = len(body)
			if it, _, err = tx.WriteRequestBody(body); err != nil {
				log.Printf("waf body: %v", err)
				result.Err = err
				result.Status = http.StatusInternalServerError
				return
			}
			r.Body = struct {
				io.Reader
				io.Closer
			}{io.MultiReader(bytes.NewReader(body), r.Body), r.Body}
		}
		if it == nil {
			var err error
			if it, err = tx.ProcessRequestBody(); err != nil {
				log.Printf("waf body: %v", err)
				result.Err = err
				result.Status = http.StatusInternalServerError
				return
			}
		}
	}

	if it != nil {
		result.Blocked = true
		result.Status = it.Status
		if result.Status == 0 {
			result.Status = http.StatusForbidden
		}
	}
	return
}

func collect(tx types.Transaction, result *Result) {
	for _, m := range tx.MatchedRules() {
		id := m.Rule().ID()
		if hasAction(m.Rule().Raw(), "allow") {
			result.Allowed = true
		}
		result.AllIDs = append(result.AllIDs, strconv.Itoa(id))
		if (id > 0 && id < 100000) || (id >= 911000 && id < 949000 && m.Message() != "") {
			result.RuleIDs = append(result.RuleIDs, strconv.Itoa(id))
			if m.Message() != "" {
				result.Messages = append(result.Messages, truncate(m.Message(), 200))
			}
		}
	}
}

func hasAction(raw, want string) bool {
	raw = strings.TrimSpace(raw)
	if len(raw) < 2 || (raw[len(raw)-1] != '"' && raw[len(raw)-1] != '\'') {
		return false
	}
	quote := raw[len(raw)-1]
	start := -1
	for i := len(raw) - 2; i >= 0; i-- {
		if raw[i] == quote && !escaped(raw, i) {
			start = i + 1
			break
		}
	}
	if start < 0 {
		return false
	}

	actions := raw[start : len(raw)-1]
	var token strings.Builder
	var quoteInAction byte
	for i := 0; i <= len(actions); i++ {
		if i == len(actions) || (actions[i] == ',' && quoteInAction == 0) {
			if strings.EqualFold(strings.TrimSpace(token.String()), want) {
				return true
			}
			token.Reset()
			continue
		}
		c := actions[i]
		if c == '\\' && i+1 < len(actions) {
			token.WriteByte(c)
			i++
			token.WriteByte(actions[i])
			continue
		}
		if c == '\'' || c == '"' {
			switch quoteInAction {
			case 0:
				quoteInAction = c
			case c:
				quoteInAction = 0
			}
		}
		token.WriteByte(c)
	}
	return false
}

func escaped(s string, i int) bool {
	backslashes := 0
	for i--; i >= 0 && s[i] == '\\'; i-- {
		backslashes++
	}
	return backslashes%2 != 0
}

func (r Result) ShouldEmit() bool {
	return len(r.RuleIDs) > 0 || r.Blocked
}

// EventInfo carries the per-request context needed to render an event.
type EventInfo struct {
	IP              string
	Host            string
	Method          string
	Mode            string
	RequestID       string
	Status          int
	URI             *url.URL
	LogAllowed      bool
	ExcludedRuleIDs []string
}

// Event renders the standard event. Emitted for matches, blocks and errors.
func (r Result) Event(in EventInfo) map[string]any {
	action := "pass"
	switch {
	case r.Err != nil:
		action = "error"
	case r.Blocked:
		action = "block"
	case in.LogAllowed && r.Allowed:
		action = "allow"
	case len(r.RuleIDs) > 0:
		action = "detect"
	}
	event := map[string]any{
		"event":       "waf",
		"ts":          time.Now().UTC().Format(time.RFC3339),
		"ip":          in.IP,
		"host":        in.Host,
		"method":      in.Method,
		"uri":         Redact(in.URI),
		"mode":        in.Mode,
		"action":      action,
		"blocked":     r.Blocked,
		"status":      in.Status,
		"rule_ids":    "," + strings.Join(r.RuleIDs, ",") + ",",
		"duration_ms": r.Duration.Milliseconds(),
		"bytes_in":    r.BodyLen,
		"request_id":  in.RequestID,
	}
	if len(in.ExcludedRuleIDs) > 0 {
		event["excluded_rule_ids"] = "," + strings.Join(in.ExcludedRuleIDs, ",") + ","
	}
	return event
}

// DebugEvent is Event plus diagnostics: unfiltered rule IDs, rule messages,
// and the error text when present. Rule messages are truncated to keep the
// line bounded — CRS messages are short, but custom rules can include payload
// snippets.
func (r Result) DebugEvent(in EventInfo) map[string]any {
	ev := r.Event(in)
	ev["all_rule_ids"] = "," + strings.Join(r.AllIDs, ",") + ","
	if len(r.Messages) > 0 {
		ev["rule_messages"] = r.Messages
	}
	if r.Err != nil {
		ev["error"] = truncate(r.Err.Error(), 200)
	}
	return ev
}

/*func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}*/

func truncate(s string, n int) string { return truncateBytes(s, n) }

// Redact keeps query parameter names and drops their values.
// Rendered as ?name=&other= so a log consumer can't mistake it for
// parameters with their own (empty) values.
func Redact(u *url.URL) string {
	var keys []string
	for k := range u.Query() {
		keys = append(keys, url.QueryEscape(k))
	}
	sort.Strings(keys)
	s := u.EscapedPath()
	if len(keys) > 0 {
		pairs := make([]string, len(keys))
		for i, k := range keys {
			pairs[i] = k + "="
		}
		s += "?" + strings.Join(pairs, "&")
	}
	return truncateBytes(s, 512)
}

func truncateBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// Back up to the start of the rune that would be split.
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}
