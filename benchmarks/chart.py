#!/usr/bin/env python3
"""Render a simple dependency-free SVG chart from benchmarks/results.json."""
import json
import math
import sys


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "benchmarks/results.json"
    out = sys.argv[2] if len(sys.argv) > 2 else "benchmarks/chart.svg"
    r = json.load(open(src))
    by = {}
    for b in r.get("benchmarks", []):
        by.setdefault(b["name"], []).append(b["metrics"]["ns/op"] / 1e6)
    def med(name):
        xs = sorted(by.get(name, [0]))
        return xs[len(xs) // 2]
    extras = r.get("extras", {}) or {}
    fork = r.get("fork_bench", {}) or {}
    leak = r.get("leak_test", "")
    rows = [
        ("warm claim P50 (ms)", (r.get("warm_claim_stats") or {}).get("p50_ms", 0)),
        ("exec /bin/true (ms)", med("BenchmarkExecTrue")),
        ("PTY exec /bin/true (ms)", extras.get("pty_exec_ms", 0)),
        ("exec python -c print(1) (ms)", med("BenchmarkExecPythonPrint")),
        ("file write 1MiB (ms)", extras.get("file_write_1mb_ms", 0)),
        ("file read 1MiB (ms)", extras.get("file_read_1mb_ms", 0)),
        ("cold create (ms)", med("BenchmarkColdCreate")),
        ("destroy (ms)", extras.get("destroy_ms", 0)),
        ("fork 1->5 total incl. layer (ms)", fork.get("install_plus_fork_ms", 0)),
        ("50 parallel creates total (ms)", (extras.get("concurrent") or {}).get("create_total_ms", 0)),
        ("idle __init memory (MiB)", med("BenchmarkIdleMemory")),
    ]
    rows = [(k, float(v)) for k, v in rows if v > 0]
    W, row_h, top, left, right = 900, 38, 64, 300, 120
    H = top + row_h * len(rows) + 60
    plot_w = W - left - right
    max_log = max(math.log10(v) for _, v in rows)
    min_log = min(math.log10(v) for _, v in rows)
    span = max(0.1, max_log - min_log)
    env = r.get("environment", {})
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">']
    parts.append(f'<rect width="{W}" height="{H}" fill="#ffffff"/>')
    parts.append(f'<text x="24" y="30" font-family="Helvetica,Arial,sans-serif" font-size="20" font-weight="bold" fill="#111">Airlock v0.1 benchmark matrix (log10 latency scale)</text>')
    parts.append(f'<text x="24" y="50" font-family="Helvetica,Arial,sans-serif" font-size="12" fill="#555">{env.get("kernel","")} · {env.get("arch","")} · {env.get("cpus","")} CPUs · {env.get("go","")}</text>')
    palette = ["#2563eb", "#059669", "#d97706", "#7c3aed", "#dc2626", "#0891b2", "#4b5563"]
    for i, (label, val) in enumerate(rows):
        y = top + i * row_h
        frac = (math.log10(val) - min_log) / span
        bw = max(4.0, frac * plot_w)
        color = palette[i % len(palette)]
        parts.append(f'<text x="{left-10}" y="{y+22}" text-anchor="end" font-family="Helvetica,Arial,sans-serif" font-size="13" fill="#222">{label}</text>')
        parts.append(f'<rect x="{left}" y="{y+6}" width="{plot_w}" height="22" fill="#f3f4f6" rx="3"/>')
        parts.append(f'<rect x="{left}" y="{y+6}" width="{bw:.1f}" height="22" fill="{color}" rx="3"/>')
        txt = f"{val:.3g} ms" if "memory" not in label else f"{val:.3g} MiB"
        parts.append(f'<text x="{left+bw+8:.1f}" y="{y+22}" font-family="Helvetica,Arial,sans-serif" font-size="12" fill="#111">{txt}</text>')
    parts.append(f'<text x="24" y="{H-24}" font-family="Helvetica,Arial,sans-serif" font-size="12" fill="#555">loop ext4 disk mode · 128MiB/mem 1000mCPU defaults · 50-sandbox creates use 32MiB/32MiB/200mCPU · leak test: {leak}</text>')
    parts.append('</svg>')
    with open(out, "w") as f:
        f.write("\n".join(parts) + "\n")
    print("wrote", out)


if __name__ == "__main__":
    main()
