#!/usr/bin/env python3
"""Запуск замеров YouTube на телефоне (модуль :uitest, UI Automator).

Собирает аргументы, запускает `adb shell am instrument -w -r ...` для
самоинструментирующегося тестового APK dev.zvpn.uitest.test (dev.zvpn не
трогается), печатает и сохраняет ход серии, затем забирает CSV с телефона
(/sdcard/Download/zvpn-ui/<label>.csv) и печатает сводку ytstats.py по этому запуску.
С --cause ещё забирает журнал ZVPN (run-as) в <--out>/<label>-journal.log и
печатает разбор причин по попыткам (ytcause.py) для этого запуска.

Примеры:
  python uitest/scripts/run_ui.py --install --mode video --n 10 --query "nature 4k"
  python uitest/scripts/run_ui.py --mode shorts --n 20 --label sh1
  python uitest/scripts/run_ui.py --mode seek --n 20 --id O6dG7anDD-k
  python uitest/scripts/run_ui.py --mode video --n 20 --block 5 --label ab1 \\
      --armA "{}" --armB '{"bypass":{"watch":{"episodes":"observe"}}}' \\
      --query "waterfall forest 4k|desert dunes 4k|autumn colors 4k|snow mountains 4k" --forget-nodes

Только стандартная библиотека Python 3.
"""
import argparse
import base64
import datetime as dt
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEST_PKG = "dev.zvpn.uitest.test"
RUNNER = "androidx.test.runner.AndroidJUnitRunner"
TEST_CLASS = "dev.zvpn.uitest.YtMeasureTest#measure"
APK = ROOT / "uitest/build/outputs/apk/androidTest/debug/uitest-debug-androidTest.apk"
DEVICE_DIR = "/sdcard/Download/zvpn-ui"
# Скрипты прежних замеров на телефоне: пока они идут, телефон занят.
BUSY = re.compile(r"sh /data/local/tmp/(e1ab|ytui|abwatch|zvmeasure|ytstart|ytstrat)\.sh")


def default_adb():
    la = os.environ.get("LOCALAPPDATA")
    if la:
        p = Path(la) / "Android/Sdk/platform-tools/adb.exe"
        if p.exists():
            return str(p)
    return "adb"


def b64(s):
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


def safe_label(s):
    # Так же, как Params.label на телефоне ([^\p{L}\p{N}._-]+ → «_»: «_» там тоже
    # в заменяемом наборе, поэтому «a__b» → «a_b»).
    return re.sub(r"(?:[^\w.-]|_)+", "_", s.strip())


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--adb", default=default_adb())
    ap.add_argument("--serial", default=os.environ.get("ANDROID_SERIAL", "9313040f"))
    ap.add_argument("--install", action="store_true", help="поставить тестовый APK (adb install -r -t)")
    ap.add_argument("--build", action="store_true", help="перед установкой собрать APK (gradlew)")
    ap.add_argument("--mode", default="video", choices=["video", "next", "shorts", "seek", "related"])
    ap.add_argument("--n", type=int, default=10, help="попыток на арм (без армов — всего)")
    ap.add_argument("--query", help="запрос; несколько через | — по запросу на цикл шаблона (ABBA), без армов — на блок")
    ap.add_argument("--id", help="ролик для seek")
    ap.add_argument("--label", help="метка серии (по умолчанию — режим)")
    ap.add_argument("--armA", help="JSON правок ядра для арма A")
    ap.add_argument("--armB", help="JSON правок ядра для арма B")
    ap.add_argument("--block", type=int, help="попыток в блоке (5)")
    ap.add_argument("--pattern", help="порядок блоков (ABBA)")
    ap.add_argument("--forget-nodes", action="store_true", help="forgetNodes перед каждым блоком")
    ap.add_argument("--final-overrides", help="правки после серии с армами (по умолчанию {})")
    ap.add_argument("--timeout-ms", type=int)
    ap.add_argument("--hold-ms", type=int)
    ap.add_argument("-e", "--extra", action="append", default=[], metavar="KEY=VALUE",
                    help="любой другой аргумент инструментирования (cardOffset, listTop, thumbRow, barY…)")
    ap.add_argument("--out", default=str(ROOT / "tools/measure/ui-results"), help="куда сохранять журнал и CSV")
    ap.add_argument("--wait-free", type=int, default=20, metavar="MIN",
                    help="ждать до MIN минут, пока на телефоне идут скрипты прежних замеров (0 — не ждать)")
    ap.add_argument("--no-stats", action="store_true")
    ap.add_argument("--cause", action="store_true",
                    help="после серии забрать журнал ZVPN и разобрать причины по попыткам (ytcause.py)")
    a = ap.parse_args()

    label = safe_label(a.label or a.mode)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    def adb(*args, **kw):
        return subprocess.run([a.adb, "-s", a.serial, *args], capture_output=True, **kw)

    if a.wait_free:
        deadline = time.time() + a.wait_free * 60
        while True:
            ps = adb("shell", "ps -A -o ARGS").stdout.decode("utf-8", "replace")
            busy = sorted(set(m.group(0) for m in BUSY.finditer(ps)))
            if not busy:
                break
            if time.time() > deadline:
                sys.exit(f"телефон занят: {', '.join(busy)}")
            print(f"телефон занят ({', '.join(busy)}), жду минуту…", flush=True)
            time.sleep(60)

    if a.build:
        gw = ROOT / ("gradlew.bat" if os.name == "nt" else "gradlew")
        subprocess.run([str(gw), ":uitest:assembleDebugAndroidTest", "--console=plain"], cwd=ROOT, check=True)
    if a.install or a.build:
        r = adb("install", "-r", "-t", str(APK))
        print(r.stdout.decode("utf-8", "replace").strip(), r.stderr.decode("utf-8", "replace").strip())
        if r.returncode != 0:
            sys.exit("установка не удалась")

    # Строковые значения — в base64 (ключ_b64): JSON и пробелы без кавычек adb shell.
    args = {"mode": a.mode, "n": str(a.n)}
    for key, val in [("query", a.query), ("id", a.id), ("label", a.label), ("armA", a.armA), ("armB", a.armB),
                     ("pattern", a.pattern), ("finalOverrides", a.final_overrides)]:
        if val is not None:
            args[key + "_b64"] = b64(val)
    for key, val in [("block", a.block), ("timeoutMs", a.timeout_ms), ("holdMs", a.hold_ms)]:
        if val is not None:
            args[key] = str(val)
    if a.forget_nodes:
        args["forgetNodes"] = "true"
    for kv in a.extra:
        k, _, v = kv.partition("=")
        args[k + "_b64"] = b64(v)

    cmd = ["shell", "am", "instrument", "-w", "-r"]
    for k, v in args.items():
        cmd += ["-e", k, v]
    cmd += ["-e", "class", TEST_CLASS, f"{TEST_PKG}/{RUNNER}"]

    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    raw_path = out / f"{label}-{stamp}.raw.txt"
    print(f"# {a.mode} n={a.n} label={label}; журнал: {raw_path}", flush=True)
    run_id = None
    rows = 0
    failed = False
    with open(raw_path, "w", encoding="utf-8") as raw:
        p = subprocess.Popen([a.adb, "-s", a.serial, *cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        for b in p.stdout:
            line = b.decode("utf-8", "replace").rstrip("\r\n")
            raw.write(line + "\n")
            raw.flush()
            if line.startswith("INSTRUMENTATION_STATUS: stream="):
                txt = line[len("INSTRUMENTATION_STATUS: stream="):]
                if txt:
                    print(txt, flush=True)
                m = re.search(r"серия (\d{8}-\d{6})", txt)
                if m and run_id is None:
                    run_id = m.group(1)
            elif line.startswith("INSTRUMENTATION_STATUS: zvpn="):
                rows += 1
            elif line.startswith("INSTRUMENTATION_STATUS"):
                continue
            elif line.startswith("INSTRUMENTATION_RESULT") or line.startswith("INSTRUMENTATION_CODE"):
                print(line, flush=True)
            elif line.strip():
                # Продолжение многострочного stream (итог JUnit, стек при сбое).
                print(line, flush=True)
                if "FAILURES!!!" in line or "Process crashed" in line:
                    failed = True
        p.wait()

    csv_path = out / f"{label}.csv"
    r = adb("pull", f"{DEVICE_DIR}/{label}.csv", str(csv_path))
    if r.returncode != 0:
        print("CSV не забран:", r.stderr.decode("utf-8", "replace").strip())
    else:
        print(f"# строк попыток: {rows}; CSV: {csv_path} (запуск {run_id or '?'})")
        if not a.no_stats:
            stats = Path(__file__).with_name("ytstats.py")
            extra = ["--run", run_id] if run_id else []
            subprocess.run([sys.executable, str(stats), str(csv_path), *extra])
        if a.cause:
            cause = Path(__file__).with_name("ytcause.py")
            extra = ["--run", run_id] if run_id else ["--run", "last"]
            if a.timeout_ms:
                extra += ["--timeout-ms", str(a.timeout_ms)]
            subprocess.run([sys.executable, str(cause), str(csv_path), "--pull", "--label", label,
                            "--adb", a.adb, "--serial", a.serial, *extra,
                            "--csv-out", str(out / f"{label}-{run_id or stamp}-cause.csv")])
    sys.exit(1 if failed or p.returncode != 0 else 0)


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
