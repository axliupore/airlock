package obs

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMetricsPrometheusText(t *testing.T) {
	r := NewRegistry()
	r.Inc("airlock_sandbox_create_total", "creates", Labels{"template": "python", "result": "success"})
	r.Inc("airlock_sandbox_create_total", "creates", Labels{"template": "python", "result": "success"})
	r.Set("airlock_sandboxes_active", "active", Labels{"template": "python", "tier": "native"}, 2)
	r.Observe("airlock_exec_duration_seconds", "exec", Labels{"template": "python"}, 0.02)
	r.Observe("airlock_exec_duration_seconds", "exec", Labels{"template": "python"}, 2.5)
	var sb strings.Builder
	r.WritePrometheus(&sb)
	out := sb.String()
	for _, want := range []string{
		`# TYPE airlock_sandbox_create_total counter`,
		`airlock_sandbox_create_total{result="success",template="python"} 2`,
		`# TYPE airlock_exec_duration_seconds histogram`,
		`airlock_exec_duration_seconds_bucket{le="0.025",template="python"} 1`,
		`airlock_exec_duration_seconds_bucket{le="+Inf",template="python"} 2`,
		`airlock_exec_duration_seconds_count{template="python"} 2`,
		`airlock_exec_duration_seconds_sum{template="python"} 2.52`,
		`airlock_sandboxes_active{template="python",tier="native"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics output missing %q:\n%s", want, out)
		}
	}
}

func TestTraceparentPropagationAndSpanEnd(t *testing.T) {
	var mu sync.Mutex
	var got []*Span
	SetSpanExporter(func(s *Span) {
		mu.Lock()
		got = append(got, s)
		mu.Unlock()
	})
	defer SetSpanExporter(nil)

	ctx, parent := StartSpan(context.Background(), "root")
	parent.SetAttr("k", "v")
	tp := Traceparent(ctx)
	parts := strings.Split(tp, "-")
	if len(parts) != 4 || len(parts[1]) != 32 || len(parts[2]) != 16 {
		t.Fatalf("bad traceparent %q", tp)
	}
	childCtx, child := WithTraceparent(context.Background(), tp, "child")
	if TraceID(childCtx) != parent.TraceID {
		t.Errorf("child trace id=%s want %s", TraceID(childCtx), parent.TraceID)
	}
	if child.ParentID != parent.SpanID {
		t.Errorf("child parent id=%s want %s", child.ParentID, parent.SpanID)
	}
	// SpanFromContext on the child ctx must return the child (not the parent).
	if SpanFromContext(childCtx) != child {
		t.Error("SpanFromContext mismatch")
	}
	// End is idempotent.
	child.End()
	child.End()
	parent.End()
	if len(child.EndTime.Sub(child.Start).String()) == 0 {
		t.Error("span end time not set")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("exported spans=%d, want 2 (idempotent End)", len(got))
	}
	var root *Span
	for _, sp := range got {
		if sp.Name == "root" {
			root = sp
		}
	}
	if root == nil {
		t.Fatalf("root span not exported: %+v", got)
	}
	raw, err := root.MarshalJSON()
	if err != nil || !strings.Contains(string(raw), `"name":"root"`) || !strings.Contains(string(raw), `"trace_id"`) || !strings.Contains(string(raw), `"k":"v"`) {
		t.Errorf("span json=%s err=%v", raw, err)
	}
	// DurationSeconds helper.
	if DurationSeconds(1500*time.Millisecond) != 1.5 {
		t.Error("DurationSeconds")
	}
}
