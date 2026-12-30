#!/usr/bin/env python3
"""Pure-stdlib CSV aggregation + PNG bar chart writer (no matplotlib needed)."""
import csv
import os
import struct
import sys
import zlib


def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)


def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "/workspace/sales.csv"
    out = sys.argv[2] if len(sys.argv) > 2 else "/workspace/chart.png"
    with open(src, newline="") as f:
        rows = list(csv.DictReader(f))
    totals = {}
    for r in rows:
        region = r["region"]
        totals[region] = totals.get(region, 0.0) + float(r["amount"])
    names = sorted(totals)
    values = [totals[n] for n in names]

    W, H = 640, 360
    bg = (255, 255, 255)
    img = bytearray(bg) * (W * H)

    def rect(x0, y0, x1, y1, color):
        x0 = max(0, min(W, int(x0)))
        x1 = max(0, min(W, int(x1)))
        y0 = max(0, min(H, int(y0)))
        y1 = max(0, min(H, int(y1)))
        for y in range(y0, y1):
            row = y * W * 3
            for x in range(x0, x1):
                p = row + x * 3
                img[p : p + 3] = bytes(color)

    left, bottom = 60, H - 40
    plot_w, plot_h = W - 110, H - 90
    rect(left - 2, 30, left, bottom + 2, (40, 40, 40))
    rect(left, bottom, W - 30, bottom + 3, (40, 40, 40))
    maxv = max(values) if values and max(values) > 0 else 1.0
    colors = [(66, 133, 244), (219, 68, 55), (244, 180, 0), (15, 157, 88), (171, 71, 188)]
    step = plot_w / max(1, len(values))
    bar_w = step * 0.6
    for i, v in enumerate(values):
        x0 = left + 10 + step * i + (step - bar_w) / 2
        h = (v / maxv) * plot_h
        rect(x0, bottom - h, x0 + bar_w, bottom, colors[i % len(colors)])

    raw = b"".join(b"\x00" + bytes(img[y * W * 3 : (y + 1) * W * 3]) for y in range(H))
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )
    with open(out, "wb") as f:
        f.write(png)
    summary_path = os.path.join(os.path.dirname(out) or ".", "summary.txt")
    with open(summary_path, "w") as f:
        for n, v in zip(names, values):
            f.write(f"{n}: {v:.2f}\n")
    print(f"wrote {out} bytes={len(png)} rows={len(rows)} total={sum(values):.2f}")
    for n, v in zip(names, values):
        print(f"{n}: {v:.2f}")


if __name__ == "__main__":
    main()
