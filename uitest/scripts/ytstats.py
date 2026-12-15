#!/usr/bin/env python3
"""Сводка замеров YouTube из CSV модуля :uitest (ts,label,arm,mode,i,ms,role,title,net,note,block,run[,player]).

По каждому режиму и арму: попыток, стартовало, «в срок» (≤ порога: video/related
3000 мс, shorts и seek 2000 мс) с 95% ДИ Уилсона, медиана с 95% бутстреп-ДИ, p90;
между армами A и B — p-значение Манна–Уитни (двустороннее). Не стартовавшие за
таймаут считаются бесконечно долгими (входят в медиану и p90 как «хуже любого»).
Строки «повтор» и «сбой» (сбои самого инструмента) не учитываются.
Плюс таблица по блокам — видно дрейф сети за время серии.

  python uitest/scripts/ytstats.py tools/measure/ui-results/ab1.csv [ещё.csv …]
      [--run last|ГГГГММДД-ЧЧММСС] [--label L] [--mode M] [--thr video=3000,shorts=2000]

Только стандартная библиотека Python 3.
"""
import argparse
import csv
import math
import random
import sys
from collections import OrderedDict, defaultdict

INF = math.inf
THR = {"video": 3000, "next": 3000, "related": 3000, "shorts": 2000, "seek": 2000}
Z = 1.959963984540054


def wilson(k, n, z=Z):
    if n == 0:
        return (math.nan, math.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def median(xs):
    s = sorted(xs)
    n = len(s)
    if n == 0:
        return math.nan
    if n % 2:
        return s[n // 2]
    a, b = s[n // 2 - 1], s[n // 2]
    return INF if INF in (a, b) else (a + b) / 2


def quantile(xs, q):
    """Квантиль по ближайшему рангу (корректен и с бесконечностями)."""
    s = sorted(xs)
    if not s:
        return math.nan
    return s[max(0, math.ceil(q * len(s)) - 1)]


def boot_median_ci(xs, reps=4000, seed=1):
    if len(xs) < 2:
        return (math.nan, math.nan)
    rnd = random.Random(seed)
    n = len(xs)
    meds = sorted(median([xs[rnd.randrange(n)] for _ in range(n)]) for _ in range(reps))
    return (meds[int(0.025 * reps)], meds[min(reps - 1, int(0.975 * reps))])


def ranks(values):
    """Средние ранги (1…N) с учётом связок; возвращает ранги и суммы t³−t по связкам."""
    order = sorted(range(len(values)), key=lambda i: values[i])
    r = [0.0] * len(values)
    ties = 0.0
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        avg = (i + j) / 2 + 1
        for k in range(i, j + 1):
            r[order[k]] = avg
        t = j - i + 1
        ties += t ** 3 - t
        i = j + 1
    return r, ties


def mann_whitney(x, y):
    """U (для x) и двустороннее p. Без связок и при малых выборках — точное
    распределение U, иначе нормальное приближение с поправкой на связки и непрерывность."""
    n1, n2 = len(x), len(y)
    if n1 == 0 or n2 == 0:
        return math.nan, math.nan
    r, ties = ranks(list(x) + list(y))
    r1 = sum(r[:n1])
    u1 = r1 - n1 * (n1 + 1) / 2
    if ties == 0 and n1 + n2 <= 40:
        # Число раскладов с данным U: рекуррентно по (n1, n2).
        from functools import lru_cache

        @lru_cache(maxsize=None)
        def cnt(a, b, u):
            if u < 0:
                return 0
            if a == 0 or b == 0:
                return 1 if u == 0 else 0
            return cnt(a - 1, b, u - b) + cnt(a, b - 1, u)

        total = math.comb(n1 + n2, n1)
        umin = min(u1, n1 * n2 - u1)
        tail = sum(cnt(n1, n2, u) for u in range(int(umin) + 1)) / total
        return u1, min(1.0, 2 * tail)
    N = n1 + n2
    mu = n1 * n2 / 2
    var = n1 * n2 / 12 * ((N + 1) - ties / (N * (N - 1)))
    if var <= 0:
        return u1, 1.0
    z = (abs(u1 - mu) - 0.5) / math.sqrt(var)
    p = math.erfc(max(z, 0) / math.sqrt(2))
    return u1, min(1.0, p)


def sec(ms):
    if ms is None or (isinstance(ms, float) and math.isnan(ms)):
        return "—"
    if ms == INF:
        return "∞"
    return f"{ms / 1000:.2f}".replace(".", ",")


def pct(x):
    return "—" if math.isnan(x) else f"{100 * x:.0f}%"


def load(paths, args):
    rows = []
    for p in paths:
        with open(p, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                rows.append(r)
    if args.label:
        rows = [r for r in rows if r.get("label") == args.label]
    if args.mode:
        rows = [r for r in rows if r.get("mode") == args.mode]
    if args.run:
        run = args.run
        if run == "last":
            runs = sorted({r.get("run", "") for r in rows})
            run = runs[-1] if runs else ""
        rows = [r for r in rows if r.get("run") == run]
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv", nargs="+")
    ap.add_argument("--run", help="только запуск с этим run (или last)")
    ap.add_argument("--label")
    ap.add_argument("--mode")
    ap.add_argument("--thr", help="пороги, например video=3000,shorts=2000,seek=2000")
    args = ap.parse_args()
    thr = dict(THR)
    if args.thr:
        for kv in args.thr.split(","):
            k, _, v = kv.partition("=")
            thr[k.strip()] = int(v)

    rows = load(args.csv, args)
    skipped = defaultdict(int)
    data = OrderedDict()  # (mode, arm) -> [ms|INF]
    blocks = OrderedDict()  # (mode, block, arm) -> [ms|INF]
    nets = defaultdict(set)
    for r in rows:
        i = (r.get("i") or "").strip()
        if not i.isdigit():
            skipped[i or "?"] += 1
            continue
        ms = r.get("ms", "").strip()
        v = float(ms) if ms else INF
        key = (r["mode"], r["arm"])
        data.setdefault(key, []).append(v)
        blocks.setdefault((r["mode"], r.get("block", ""), r["arm"]), []).append(v)
        nets[r["mode"]].add(r.get("net", ""))
    if not data:
        print("нет засчитанных попыток")
        return

    print(f"{'режим':8} {'арм':3} {'n':>3} {'старт':>5} {'в срок':>7} {'доля':>5} {'95% ДИ':>11}"
          f" {'медиана':>8} {'95% ДИ медианы':>15} {'p90':>6}")
    summary = []
    by_mode = OrderedDict()
    for (mode, arm), xs in data.items():
        t = thr.get(mode, 3000)
        n = len(xs)
        started = sum(1 for x in xs if x != INF)
        ok = sum(1 for x in xs if x <= t)
        lo, hi = wilson(ok, n)
        med = median(xs)
        blo, bhi = boot_median_ci(xs)
        p90 = quantile(xs, 0.9)
        print(f"{mode:8} {arm:3} {n:>3} {started:>5} {ok:>3}/{n:<3} {pct(ok / n):>5} "
              f"{pct(lo):>5}–{pct(hi):<5} {sec(med):>8} {sec(blo):>7}–{sec(bhi):<7} {sec(p90):>6}")
        by_mode.setdefault(mode, OrderedDict())[arm] = dict(n=n, started=started, ok=ok, lo=lo, hi=hi,
                                                            med=med, blo=blo, bhi=bhi, xs=xs, thr=t)

    for mode, arms in by_mode.items():
        parts = []
        for arm, s in arms.items():
            name = "" if arm == "-" else f"арм {arm}: "
            parts.append(f"{name}в срок (≤{s['thr'] / 1000:g} с) {s['ok']}/{s['n']} ({pct(s['ok'] / s['n'])}, "
                         f"ДИ {pct(s['lo'])}–{pct(s['hi'])}), медиана {sec(s['med'])} с "
                         f"(ДИ {sec(s['blo'])}–{sec(s['bhi'])}), не стартовало {s['n'] - s['started']}")
        line = f"{mode} [{', '.join(sorted(nets[mode]))}]: " + "; ".join(parts)
        if "A" in arms and "B" in arms:
            u, p = mann_whitney(arms["A"]["xs"], arms["B"]["xs"])
            ma, mb = arms["A"]["med"], arms["B"]["med"]
            if math.isnan(p):
                verdict = "сравнить нельзя"
            elif p < 0.05:
                faster = "B" if (mb < ma or (mb == ma and arms["B"]["ok"] > arms["A"]["ok"])) else "A"
                verdict = f"различие значимо (p = {p:.3f}), быстрее арм {faster}"
            else:
                verdict = f"значимого различия нет (p = {p:.3f})"
            line += f". Манн–Уитни A↔B: U = {u:g}, {verdict}"
        summary.append(line + ".")

    print("\nПо блокам:")
    print(f"{'режим':8} {'блок':>4} {'арм':3} {'n':>3} {'старт':>5} {'в срок':>7} {'медиана':>8} {'макс':>6}")
    for (mode, blk, arm), xs in blocks.items():
        t = thr.get(mode, 3000)
        ok = sum(1 for x in xs if x <= t)
        started = sum(1 for x in xs if x != INF)
        print(f"{mode:8} {blk:>4} {arm:3} {len(xs):>3} {started:>5} {ok:>3}/{len(xs):<3} "
              f"{sec(median(xs)):>8} {sec(max(xs)):>6}")

    print("\nИтог:")
    for s in summary:
        print("  " + s)
    if skipped:
        print("  Не учтено: " + ", ".join(f"{k} — {v}" for k, v in skipped.items()) + ".")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
