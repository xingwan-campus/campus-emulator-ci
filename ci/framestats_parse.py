#!/usr/bin/env python3
"""Parse `adb shell dumpsys gfxinfo <pkg> framestats` output.

PROFILEDATA rows are CSV under a header starting with
"Flags,IntendedVsync,Vsync,...". Total frame time per frame =
FrameCompleted - IntendedVsync (nanoseconds). Rows with Flags != 0
are incomplete/skipped frames and are excluded (counted separately).

Usage: framestats_parse.py [--label v1] [file|-]   (default stdin)
Prints one JSON object: label, frames, skipped, p50/p90/p99 ms,
jank% (>16.7ms), severe% (>33.4ms), mean ms, max ms.
"""
import json
import math
import sys


def parse(text):
    lines = text.splitlines()
    header = None
    rows = []
    for line in lines:
        line = line.strip()
        if line.startswith("Flags,IntendedVsync"):
            header = [c.strip() for c in line.split(",")]
            continue
        if header is None or not line or "," not in line:
            continue
        parts = line.split(",")
        if len(parts) < len(header):
            continue
        try:
            vals = [int(p) for p in parts[: len(header)]]
        except ValueError:
            continue
        rows.append(dict(zip(header, vals)))
    return rows


def stats(rows):
    ms = []
    skipped = 0
    for r in rows:
        if r.get("Flags", 0) != 0:
            skipped += 1
            continue
        total_ns = r["FrameCompleted"] - r["IntendedVsync"]
        if total_ns <= 0:
            skipped += 1
            continue
        ms.append(total_ns / 1e6)
    if not ms:
        return {"frames": 0, "skipped": skipped}
    s = sorted(ms)

    def pct(q):
        return s[min(len(s) - 1, math.floor(q * len(s)))]

    return {
        "frames": len(s),
        "skipped": skipped,
        "p50_ms": round(pct(0.50), 2),
        "p90_ms": round(pct(0.90), 2),
        "p99_ms": round(pct(0.99), 2),
        "mean_ms": round(sum(s) / len(s), 2),
        "max_ms": round(s[-1], 2),
        "jank_pct": round(sum(1 for v in s if v > 16.7) / len(s) * 100, 2),
        "severe_pct": round(sum(1 for v in s if v > 33.4) / len(s) * 100, 2),
    }


def main(argv):
    label = "run"
    path = "-"
    i = 1
    while i < len(argv):
        if argv[i] == "--label" and i + 1 < len(argv):
            label = argv[i + 1]
            i += 2
        else:
            path = argv[i]
            i += 1
    text = sys.stdin.read() if path == "-" else open(path).read()
    out = {"label": label, **stats(parse(text))}
    if not out["frames"]:
        # Flutter/SurfaceView: PROFILEDATA may be empty; fall back to
        # the gfxinfo summary percentiles + janky-frame counts.
        import re
        def grab(pat, cast=float):
            m = re.search(pat, text)
            return cast(m.group(1)) if m else None
        total = grab(r"Total frames rendered:\s*(\d+)", int)
        if total:
            janky = grab(r"Janky frames:\s*(\d+)", int) or 0
            out = {"label": label, "frames": total, "source": "gfxinfo-summary",
                   "p50_ms": grab(r"50th percentile:\s*(\d+)ms"),
                   "p90_ms": grab(r"90th percentile:\s*(\d+)ms"),
                   "p95_ms": grab(r"95th percentile:\s*(\d+)ms"),
                   "p99_ms": grab(r"99th percentile:\s*(\d+)ms"),
                   "jank_pct": round(janky / total * 100, 2)}
    print(json.dumps(out, ensure_ascii=False))
    return 0 if out["frames"] else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
