"""
Server-side chart geometry. The templates turn these numbers into inline SVG,
so the dashboard needs no chart library and no JavaScript to draw charts
(which keeps our Content-Security-Policy strict).

Mark specs: bars at most 24px thick with a 4px rounded end and a square base,
a 2px gap between neighbouring bars, 2px lines, hairline grid.
"""

import math


def nice_ceiling(value):
    """Round up to a clean number (e.g. 212 -> 250) so axis ticks read easily."""
    if value <= 0:
        return 1
    exponent = math.floor(math.log10(value))
    for step in (1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10):      # fine steps keep the bars tall
        candidate = step * 10 ** exponent
        if candidate >= value:
            return math.ceil(candidate)
    return 10 ** (exponent + 1)


def compact(n):
    """1,284 under 10,000; 12K above (one style per axis)."""
    return f"{n:,}" if n < 10_000 else f"{n / 1000:.0f}K"


def column_path(x, y, w, h, r=4.0):
    """A vertical bar with a rounded top (the data end) and a square base."""
    r = max(0.0, min(r, w / 2, h))
    return (f"M{x:.2f},{y + h:.2f} V{y + r:.2f} A{r:.2f},{r:.2f} 0 0 1 {x + r:.2f},{y:.2f} "
            f"H{x + w - r:.2f} A{r:.2f},{r:.2f} 0 0 1 {x + w:.2f},{y + r:.2f} V{y + h:.2f} Z")


def bar_path(x, y, w, h, r=4.0):
    """A horizontal bar with a rounded right end (the data end) and a square base on the left."""
    r = max(0.0, min(r, h / 2, w))
    return (f"M{x:.2f},{y:.2f} H{x + w - r:.2f} A{r:.2f},{r:.2f} 0 0 1 {x + w:.2f},{y + r:.2f} "
            f"V{y + h - r:.2f} A{r:.2f},{r:.2f} 0 0 1 {x + w - r:.2f},{y + h:.2f} H{x:.2f} Z")


def hourly_columns(hourly):
    """24 columns, oldest hour first. Returns everything the template needs, or None."""
    if not hourly or len(hourly) != 24:
        return None
    width, height = 340, 160
    left, right, top, bottom = 34, 6, 22, 26
    plot_w, plot_h = width - left - right, height - top - bottom
    peak_value = max(hourly)
    y_max = nice_ceiling(peak_value)
    slot = plot_w / 24
    bar_w = min(24.0, slot - 2)                              # 2px surface gap between neighbours
    peak_index = hourly.index(peak_value) if peak_value else None

    columns = []
    for i, value in enumerate(hourly):
        hours_ago = 23 - i
        label = "In the last hour" if hours_ago == 0 else f"{hours_ago} to {hours_ago + 1} hours ago"
        h = plot_h * value / y_max
        x = left + i * slot + (slot - bar_w) / 2
        columns.append({
            "value": value,
            "label": label,
            "path": column_path(x, top + plot_h - h, bar_w, h) if value else None,
            "hit_x": left + i * slot, "hit_w": slot,
            "cx": x + bar_w / 2, "top": top + plot_h - h,
        })
    tick_values = [0, y_max // 2, y_max] if y_max % 2 == 0 else [0, y_max]   # only whole-number ticks
    ticks = [{"y": top + plot_h - plot_h * t / y_max, "label": compact(t)} for t in tick_values]
    return {
        "width": width, "height": height, "left": left, "right": width - right,
        "top": top, "baseline": top + plot_h, "plot_h": plot_h,
        "columns": columns, "ticks": ticks, "peak": columns[peak_index] if peak_index is not None else None,
        "x_labels": [
            {"x": left + slot / 2, "label": "24 h ago", "anchor": "start"},
            {"x": left + 12 * slot, "label": "12 h ago", "anchor": "middle"},
            {"x": left + 23.5 * slot, "label": "Now", "anchor": "end"},
        ],
        "total": sum(hourly),
    }


def username_bars(top_usernames, limit=6):
    """Ranked horizontal bars for the usernames bots tried most."""
    rows = [(str(name), int(count)) for name, count in (top_usernames or [])[:limit]]
    if not rows:
        return None
    width, row_h, bar_h = 340, 26, 12
    label_w, value_w = 118, 46
    track_w = width - label_w - value_w
    biggest = max(count for _, count in rows) or 1
    out = []
    for i, (name, count) in enumerate(rows):
        y = i * row_h
        w = max(2.0, track_w * count / biggest)
        out.append({
            "name": name if len(name) <= 14 else name[:13] + "…",
            "full_name": name,
            "count": count,
            "label_y": y + row_h / 2,
            "path": bar_path(label_w, y + (row_h - bar_h) / 2, w, bar_h),
            "value_x": label_w + w + 6,
            "hit_y": y, "hit_h": row_h,
        })
    return {"width": width, "height": len(rows) * row_h, "rows": out, "label_w": label_w}


def score_sparkline(history):
    """Score over the last reports on a fixed 0-100 scale. history: oldest first, dicts with score/when."""
    if not history:
        return None
    width, height = 240, 64
    left, right, top, bottom = 4, 8, 8, 8
    plot_w, plot_h = width - left - right, height - top - bottom
    n = len(history)
    points = []
    for i, item in enumerate(history):
        x = left + (plot_w * i / (n - 1) if n > 1 else plot_w)
        y = top + plot_h * (100 - item["score"]) / 100
        points.append({"x": x, "y": y, "score": item["score"], "when": item["when"]})
    path = "M" + " L".join(f"{p['x']:.2f},{p['y']:.2f}" for p in points)
    first, last = history[0]["score"], history[-1]["score"]
    return {
        "width": width, "height": height, "points": points, "path": path, "last": points[-1],
        "baseline": top + plot_h, "top_line": top, "left": left, "right": width - right,
        "delta": last - first, "count": n,
    }


def mini_columns(hourly, width=264, height=56):
    """A small 24-bar attack chart without axes (landing page). Values stay reachable in the full report."""
    if not hourly or len(hourly) != 24 or not max(hourly):
        return None
    slot = width / 24
    bar_w = min(8.0, slot - 2)
    top = max(hourly)
    bars = []
    for i, value in enumerate(hourly):
        h = max(1.5, (height - 2) * value / top) if value else 0
        x = i * slot + (slot - bar_w) / 2
        bars.append({"path": column_path(x, height - h, bar_w, h, r=2) if value else None, "value": value,
                     "label": "In the last hour" if i == 23 else f"{23 - i} to {24 - i} hours ago",
                     "hit_x": i * slot, "hit_w": slot})
    return {"width": width, "height": height, "bars": bars}


def tiny_sparkline(scores, width=96, height=28):
    """Score trend for the servers list, on the fixed 0-100 scale."""
    if not scores or len(scores) < 2:
        return None
    pad = 3
    n = len(scores)
    points = [(pad + (width - 2 * pad) * i / (n - 1), pad + (height - 2 * pad) * (100 - s) / 100)
              for i, s in enumerate(scores)]
    return {"width": width, "height": height,
            "path": "M" + " L".join(f"{x:.1f},{y:.1f}" for x, y in points),
            "last": {"x": points[-1][0], "y": points[-1][1]},
            "first": scores[0], "latest": scores[-1]}


# ---------------------------------------------------------------- simulation charts

def describe_hour(h):
    if h < 1:
        return f"{round(h * 60)} minutes"
    if h < 48:
        return f"{h:.0f} hour{'s' if round(h) != 1 else ''}"
    return f"{h / 24:.0f} days"


def _pct_label(p):
    if p <= 0:
        return "0%"
    if p < 0.005:
        return "<1%"
    return f"{p * 100:.0f}%"


def risk_curve(curve, hours, width=600, height=230):
    """Cumulative share of simulated campaigns with a serious break-in and full control over time."""
    times, shares = curve["t"], curve["serious"]
    ctrl_shares = curve.get("control") or [0.0] * len(times)
    left, right, top, bottom = 46, 78, 14, 30
    plot_w, plot_h = width - left - right, height - top - bottom
    base = top + plot_h

    def x(t):
        return left + plot_w * t / hours

    def y(p):
        return top + plot_h * (1 - p)

    points = [(x(t), y(p)) for t, p in zip(times, shares)]
    ctrl_points = [(x(t), y(p)) for t, p in zip(times, ctrl_shares)]
    line = "M" + " L".join(f"{px:.1f},{py:.1f}" for px, py in points)
    control_line = "M" + " L".join(f"{px:.1f},{py:.1f}" for px, py in ctrl_points)
    area = f"{line} L{points[-1][0]:.1f},{base:.1f} L{points[0][0]:.1f},{base:.1f} Z"
    if hours <= 24:
        marks = [0, 6, 12, 18, 24]
    elif hours <= 168:
        marks = list(range(0, 169, 24))
    else:
        marks = list(range(0, hours + 1, 120))
    xticks = [{"x": x(m), "label": "Start" if m == 0 else (f"{m} h" if hours <= 24 else f"Day {m // 24}")}
              for m in marks]
    yticks = [{"y": y(p), "label": f"{int(p * 100)}%"} for p in (0, 0.25, 0.5, 0.75, 1)]
    step = plot_w / (len(times) - 1)
    hits = [{"x": max(left, px - step / 2), "w": step, "value": _pct_label(p),
             "label": f"broken into within {describe_hour(t)} ({_pct_label(c)} full control)" if t else "at the start"}
            for (px, _), t, p, c in zip(points, times, shares, ctrl_shares)]
    table = [{"when": describe_hour(t) if t else "Start", "share": _pct_label(p), "control": _pct_label(c)}
             for t, p, c in zip(times, shares, ctrl_shares) if any(abs(t - m) < 1e-6 for m in marks)]
    ctrl_y = ctrl_points[-1][1]
    if abs(ctrl_y - points[-1][1]) < 14:
        ctrl_y = min(base - 4, points[-1][1] + 15)
    return {"width": width, "height": height, "line": line, "control_line": control_line, "area": area,
            "base": base, "left": left, "right": left + plot_w, "top": top, "xticks": xticks, "yticks": yticks,
            "hits": hits, "end_x": points[-1][0] + 8, "end_y": points[-1][1], "end_label": _pct_label(shares[-1]),
            "ctrl_end_y": ctrl_y, "ctrl_end_label": f"{_pct_label(ctrl_shares[-1])} root",
            "table": table}


def attack_graph_svg(graph, width=780):
    """Turn simulate.attack_graph() into crisp 4-column SVG node boxes and curved flow paths."""
    nodes = (graph or {}).get("nodes") or []
    edges = (graph or {}).get("edges") or []
    if len(nodes) <= 1:
        return None
    by_stage = {0: [], 1: [], 2: [], 3: []}
    for n in nodes:
        by_stage.setdefault(n.get("stage", 1), []).append(n)
    present_stages = [s for s in (0, 1, 2, 3) if by_stage[s]]
    col_count = len(present_stages)
    box_w, box_h, row_gap = 160, 44, 14
    max_rows = max(len(by_stage[s]) for s in present_stages)
    pad_y = 26
    height = max(170, pad_y * 2 + max_rows * box_h + max(0, max_rows - 1) * row_gap)
    col_x = {}
    span = width - 24 - box_w
    for idx, st in enumerate(present_stages):
        col_x[st] = 12 + (span * idx / max(1, col_count - 1))

    pos = {}
    svg_nodes = []
    stage_names = {0: "Origin", 1: "Exposure", 2: "Pivot / Amplifier", 3: "Impact"}
    headers = [{"x": col_x[st] + box_w / 2, "label": stage_names[st]} for st in present_stages]

    for st in present_stages:
        group = by_stage[st]
        total_h = len(group) * box_h + max(0, len(group) - 1) * row_gap
        start_y = pad_y + (height - pad_y * 2 - total_h) / 2
        for idx, n in enumerate(group):
            x = col_x[st]
            y = start_y + idx * (box_h + row_gap)
            label = str(n["label"])
            short = label if len(label) <= 22 else label[:21] + "…"
            sub = _pct_label(n["share"]) if n.get("share") is not None and st > 0 else ("Trigger" if st == 2 else "Source")
            pos[n["id"]] = (x, y, x + box_w, y + box_h / 2, y + box_h / 2)
            svg_nodes.append({
                "id": n["id"], "x": round(x, 1), "y": round(y, 1), "w": box_w, "h": box_h,
                "label": short, "full_label": label, "sub": sub, "severity": n.get("severity", "info"),
            })

    svg_edges = []
    for e in edges:
        if e["from"] not in pos or e["to"] not in pos:
            continue
        x1, _, rx1, cy1, _ = pos[e["from"]]
        x2, _, _, cy2, _ = pos[e["to"]]
        mx = (rx1 + x2) / 2
        d = f"M{rx1:.1f},{cy1:.1f} C{mx:.1f},{cy1:.1f} {mx:.1f},{cy2:.1f} {x2:.1f},{cy2:.1f}"
        share = e.get("share") or 0.0
        svg_edges.append({"d": d, "hot": share >= 0.3})

    return {"width": width, "height": height, "nodes": svg_nodes, "edges": svg_edges, "headers": headers}


def share_bar(share, width=400, height=10):
    """A thin horizontal bar for a 0..1 share: track and value, rounded data end, square base."""
    w = max(0.0, min(1.0, share)) * width
    return {"width": width, "height": height, "track": bar_path(0, 0, width, height, 0),
            "value": bar_path(0, 0, w, height) if w >= 1 else None}
