#!/usr/bin/env python3
"""Причины медленных стартов YouTube: разбор каждой попытки по журналу ZVPN.

Вход — CSV модуля :uitest (ts,label,arm,mode,i,ms,role,title,net,note,block,run[,player])
и журнал ядра (files/journal/journal.1.log + journal.log). Окно попытки — от её
отметки «отметка: замер <label> <arm> <mode> <i>[ <f>%]» до следующей отметки
(любой: следующая попытка, «блок … конец», «прервана»).

Отметка пишется перед КАЖДОЙ попыткой, в том числе перед «повтор» и «сбой» (номер i
у них — номер следующей засчитанной); у seek при «не видно шкалы» отметки нет. Поэтому
строка CSV сопоставляется с ПОСЛЕДНЕЙ ещё не занятой отметкой той же метки/арма/режима
(и того же i у засчитанных) не позже времени строки (ts CSV и журнал — местное время
телефона).

Итог соединения в журнале пишется в его КОНЦЕ: «tcp [...] ip:443 … ↑.. ↓.., <длит.>,
<итог> | поток: …; эпизодов …; onesie: …». Начало = время строки − длительность
(Go Duration, округлён до 100 мс). Соединение относится к попытке, если его НАЧАЛО в
окне; видеосоединения, открытые до отметки и живые после неё, считаются отдельно.

По попытке — строка: видеосоединения (до старта/всего в окне), пустые (ни один запрос
не получил данных), тишина после запроса по видам (D1, D2-пусто, D2-заг, D3) и как
судили (RST — убито сторожем, тень, журнал, итог), отказы карантина на SYN, сбои
обхода, исход Onesie, вердикты пробы пути («проба пути: …», если есть), события плеера
(колонка player) и критичный элемент. Тишины, события и пробы соединений, живущих
дольше окна, считаются только с моментом в окне (каждая — в одной попытке).

Сводка по сериям: быстрые (≤ порога: video/related 3000 мс, shorts/seek 2000) /
медленные / не стартовавшие. Факторы и средние сводки — в ОДИНАКОВОМ для всех окне
[отметка, отметка + порог) (--factor-ms), а не до следующей отметки: то у таймаутов
вдвое длиннее и смещает любой счётчик к медленным.

Строки сторожа (тень/журнал, проба пути, смерть после рукопожатия) несут только IP
узла: к какому из одновременных соединений к нему они относятся — по числу эпизодов,
числу теней и хвосту пробы в строке соединения (см. Journal.link_*).

Карантин открытого соединения (watch.liveQuarantine): строка сторожа «карантин-тень —
убил бы запрос №N (узел <уровень>, …)» пишется на открытии нового запроса по уже
открытому соединению к узлу в карантине/подозрении (RST режима on — «карантин открытого
соединения — RST запроса №N»), а исход — в строке соединения: «; карантин-тень: №2
подозрение верно 1800 мс, №3 карантин ошибка данные 240 мс» (верно — данных не было до
вердикта D2 / RST / закрытия сервером / 10 с; мс — сколько ждал запрос, т. е. сберёг бы
RST; «неясно N мс (причина)» — короткий ответ, закрыло приложение раньше D2, выгрузка). По
попытке: «кар-тень: верно N (подозр. M), ошибка K (подозр. L), экономия X с» — экономия
по верным «карантин» с запросом до старта (не больше, чем от запроса до старта).
RST режима on считается по классу: «RST N (подозр. M)» — M из N дано узлу в подозрении
(watch.liveQuarSuspect, строка RST — «(узел подозрение…) …; подозрение (liveQuarSuspect)»).

  python uitest/scripts/ytcause.py tools/measure/ui-results/f2ab.csv --journal j.log [--run last]
  python uitest/scripts/ytcause.py tools/measure/ui-results/ab1.csv --pull --run last --csv-out c.csv

Только стандартная библиотека Python 3. В вывод попадают только имена узлов, адреса,
размеры, времена и названия событий.
"""
import argparse
import csv
import datetime as dt
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
THR = {"video": 3000, "next": 3000, "related": 3000, "shorts": 2000, "seek": 2000}
EMPTY_PRE = 2048  # «почти пустое к старту»: меньше стольких байт ответов до старта

# ---------- журнал ----------

# journal.Format: «2026-12-12 21:01:25.016 I core сообщение»
LINE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}) ([A-Z]) (\S+)\s+(.*)$")
MARK = re.compile(r"^отметка: (.*)$")
ATTEMPT = re.compile(r"^замер (\S+) (\S+) (\S+) (\d+)(?: (\d+)%)?$")
SIZE = r"[\d.]+ (?:Б|КБ|МБ)"
# conn.go: «tcp [%s] %s %s%s: подкл. %d мс%s, ↑%s ↓%s, %s, %s%s»
TCP = re.compile(
    r"^tcp \[(?P<label>[^\]]*)\] (?P<dst>\S+) (?P<out>\S+)(?: \((?P<bp>.*)\))?: подкл\. (?P<conn>\d+) мс"
    r"(?P<first>.*?), ↑(?P<up>" + SIZE + r") ↓(?P<down>" + SIZE + r"), (?P<dur>[0-9.hmsµun]+), (?P<rest>.*)$")
# logx.Every: « (+N таких же за 30s)»
SUPP = re.compile(r" \(\+(\d+) таких же за \S+\)$")
BYPASS_FAIL = re.compile(r"^обход \[(?P<label>[^\]]*)\] (?P<dst>\S+): не удался за (?P<ms>\d+) мс: (?P<sum>.*?) → RST")
BYPASS_OK = re.compile(r"^обход \[(?P<label>[^\]]*)\] (?P<dst>\S+): (?P<win>\S+) \((?P<state>[^|]*)\) \| (?P<sum>.*)$")
DEATH = re.compile(r"^обход \[(?P<key>[^\]]*)\] (?P<dst>\S+): смерть после рукопожатия — (?P<kind>[^:]+): ")
SHADOW = re.compile(r"^сторож \[(?P<key>[^\]]*)\] (?P<dst>\S+): тень — убил бы запрос №(?P<pos>\d+) \((?P<kind>[^)]*)\)")
LOGONLY = re.compile(r"^сторож \[(?P<key>[^\]]*)\] (?P<dst>\S+): запрос №(?P<pos>\d+) — (?P<kind>.+?) \(только журнал\)")
OCUT = re.compile(r"^сторож \[(?P<key>[^\]]*)\] (?P<dst>\S+): (?P<kind>.+?) — RST приложению \(не смерть")
REFUSE = re.compile(r"^узел (?P<ip>\S+) @(?P<net>\S+): отказ на SYN \((?P<state>[^,]*), осталось (?P<left>\S+), отказ №(?P<n>\d+)\)")
REFUSE_SHADOW = re.compile(r"^узел (?P<ip>\S+) @(?P<net>\S+): тень — отказал бы на SYN")
NODE_TRANS = re.compile(r"^узел (?P<ip>\S+) @(?P<net>\S+): (?P<from>[^→]+?) → (?P<to>.+?)(?: на \S+)? \(уровень \d+\) — (?P<ev>[^:]+)")
DIAL_FAIL = re.compile(r"^tcp \[(?P<label>[^\]]*)\] (?P<dst>\S+): не подключается \((?P<why>[^)]*)\)")
SRV_FIRST = re.compile(r"^tcp \[(?P<label>[^\]]*)\] (?P<dst>\S+) \S+: ошибка со стороны сервера до первого пакета")
# Проба пути (pathprobe.go): строка сторожа
#   «сторож [key] ip:443: проба пути: <вердикт> (unacked …) — повод D2-пусто №3 (тень)»
# и хвост строки соединения «; проба пути №3 D2-пусто: <вердикт>». Вердикты: «мёртв»,
# «жив, сервер молчит» (C), «жив, keepalive без ответа» (входящий путь встал — B),
# «жив, данные пошли», «нет данных: …», в хвосте ещё «не закончена». Разбор мягкий:
# неизвестный вердикт сохраняется как есть (первые 40 знаков).
PROBE = re.compile(r"проба пути:\s*(?P<text>.*?)(?: — повод (?P<cause>.+?) №(?P<pos>\d+) \((?P<act>[^)]*)\))?$")
PROBE_TAIL = re.compile(r"; проба пути №(?P<pos>\d+) (?P<cause>.+?): (?P<text>.*)$")
PROBE_KINDS = [("жив, keepalive без ответа", "keepalive без ответа"), ("жив, сервер молчит", "сервер молчит"),
               ("жив, данные пошли", "данные пошли"), ("мёртв", "мёртв"), ("мертв", "мёртв"),
               ("нет данных", "нет данных"), ("не закончена", "не закончена")]
PROBE_B = ("мёртв", "keepalive без ответа")  # путь режется / встал (B)
PROBE_C = ("сервер молчит",)                 # путь жив, сервер молчит (C)


def probe_verdict(text):
    text = text.strip()
    for k, v in PROBE_KINDS:
        if text.startswith(k):
            return v
    for k, v in PROBE_KINDS:
        if k in text:
            return v
    return text[:40] or "?"
ADDR = re.compile(r"(\[[0-9a-fA-F:]+\]|\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?")
# flowlog.go: запросы « +%d ↑%s→нет ответа | байт %d мс, данных нет, ↓%s | данные %d мс, ↓%s»
REQ = re.compile(r"\+(\d+) ↑(" + SIZE + r")→(?:(нет ответа)|байт (\d+) мс, данных нет, ↓(" + SIZE + r")|данные (\d+) мс, ↓(" + SIZE + r"))")
FLOW_NONE = re.compile(r"поток: вниз ничего за (\d+) мс")
FLOW_DOWN = re.compile(r"поток: ↓ с \+(\d+) по \+(\d+) мс")
EP_KILL = re.compile(r"убит на №(\d+) ([^;,]+)")
EP_FINAL = re.compile(r"итог на №(\d+): ([^;,]+)")
EP_SHADOW = re.compile(r", тень (\d+)")
EP_COUNT = re.compile(r"эпизодов (\d+)")
ONESIE = re.compile(r"onesie: (.*)$")
# Карантин открытого соединения (livequar.go): строки сторожа и сегмент строки потока.
LQ_SHADOW = re.compile(r"^сторож \[(?P<key>[^\]]*)\] (?P<dst>\S+): карантин-тень — убил бы запрос №(?P<pos>\d+) "
                       r"\(узел (?P<state>[^,)]+)")
LQ_KILL = re.compile(r"^сторож \[(?P<key>[^\]]*)\] (?P<dst>\S+): карантин открытого соединения — RST запроса №(?P<pos>\d+) "
                     r"\(узел (?P<state>[^,)]+)")
LQ_SEG = re.compile(r"; карантин-тень: (?P<items>[^;]*)")
LQ_ITEM = re.compile(r"№(?P<pos>\d+) (?P<cls>карантин|подозрение) (?:(?P<rst>RST)|верно (?P<right>\d+) мс"
                     r"(?: \((?P<why>D1|RST|конец|10 с|новый запрос)\))?(?: \(данные позже, (?P<late>\d+) мс\))?"
                     r"|ошибка данные (?P<wrong>\d+) мс|неясно (?P<unk>\d+) мс \((?P<uwhy>[^)]*)\))")
LQ_MORE = re.compile(r", ещё (\d+)")
DUR = re.compile(r"(\d+(?:\.\d+)?)(h|ms|µs|us|ns|m|s)")
LABEL = re.compile(r"^(?P<name>[^·\s]+)·(?P<group>\S+)(?: (?P<host>[^\s(]+))? \((?P<src>[^)]*)\)")

KIND_SHORT = {
    "D1 запрос не доставлен": "D1", "D1": "D1",
    "D2-пусто": "D2-пусто", "D2 ответа нет": "D2-пусто",
    "D2-заголовки": "D2-заг", "D2 только служебные записи": "D2-заг",
    "D3 встал посреди записи": "D3", "D3": "D3",
    "поздний D3": "D3-позд",
}
HOW_RANK = {"RST": 4, "итог": 3, "тень": 2, "журнал": 1}


def parse_size(s):
    num, unit = s.split(" ")
    v = float(num)
    return int(v * {"Б": 1, "КБ": 1024, "МБ": 1 << 20}[unit])


def parse_dur(s):
    """Go time.Duration.String() → мс («1m0.2s», «45.1s», «800ms», «0s»)."""
    ms = 0.0
    for num, unit in DUR.findall(s):
        v = float(num)
        ms += v * {"h": 3600e3, "m": 60e3, "s": 1e3, "ms": 1, "µs": 1e-3, "us": 1e-3, "ns": 1e-6}[unit]
    return ms


def parse_ts(s):
    return dt.datetime.strptime(s, "%Y-%m-%d %H:%M:%S.%f").timestamp() * 1000


def split_dst(dst):
    m = ADDR.match(dst)
    if not m:
        return dst, ""
    return m.group(1).strip("[]"), m.group(2) or ""


def parse_label(lbl):
    m = LABEL.match(lbl)
    if not m:
        return {"name": "", "group": "", "host": lbl.split(" · ")[0] if lbl not in ("—", "") else ""}
    return {"name": m.group("name"), "group": m.group("group"), "host": m.group("host") or ""}


VNODE = re.compile(r"^rr?\d+---sn-[^.]+\.googlevideo\.com$")


def is_video(lab):
    """Видеоузел (r1---sn-….googlevideo.com); redirector и прочие имена группы — нет."""
    if lab["host"]:
        return bool(VNODE.match(lab["host"]))
    return lab["group"] == "video"


def short_host(h):
    return h.replace(".googlevideo.com", "") if h else "?"


def cluster24(ip):
    if ":" in ip:
        return ":".join(ip.split(":")[:3]) + "::/48"
    return ".".join(ip.split(".")[:3]) + ".0/24"


class Conn:
    __slots__ = ("end", "start", "dur", "lab", "ip", "port", "strategy", "attempts", "ttfb", "after_death",
                 "up", "down", "end_reason", "reqs", "flow_none", "first_down", "onesie", "sil", "silt", "probes", "line",
                 "cap", "shadow_n", "shadow_used", "probe_tail", "probe_linked", "probe_t", "kill_t", "lq", "lq_more", "lq_linked")

    def kinds(self):
        return sorted({k for k, _ in self.sil.values()})

    def empty(self):
        """Ни один запрос не получил данных (только служебные записи или ничего)."""
        if self.flow_none:
            return True
        if self.reqs:
            if any(r["data"] is not None for r in self.reqs):
                return False
            if self.onesie and self.onesie.get("data_ms") is not None:
                return False
            return True
        return self.down < EMPTY_PRE

    def req_in(self, ta, tb):
        """Был ли запрос приложения в [ta, tb)."""
        return any(ta <= self.start + r["at"] < tb for r in self.reqs)

    def delivered_by(self, t):
        """Байт ответов на запросы, начавших приходить не позже t (оценка)."""
        if self.flow_none:
            return 0
        if not self.reqs:
            return self.down if self.end <= t else 0
        s = 0
        for r in self.reqs:
            lat = r["data"] if r["data"] is not None else r["ttfb"]
            if lat is not None and self.start + r["at"] + lat <= t:
                s += r["down"]
        return s


def parse_conn(t, m):
    c = Conn()
    c.end = t
    c.dur = parse_dur(m.group("dur"))
    c.start = t - c.dur
    c.lab = parse_label(m.group("label"))
    c.ip, c.port = split_dst(m.group("dst"))
    bp = m.group("bp") or ""
    sm = re.match(r"обход (\S+)", bp)
    c.strategy = sm.group(1) if sm else ""
    am = re.search(r", попыток (\d+)", bp)
    c.attempts = int(am.group(1)) if am else 0
    tm = re.search(r", ttfb (\d+) мс", bp)
    c.ttfb = int(tm.group(1)) if tm else None
    c.after_death = bool(re.search(r"после смерти на узле", bp))
    c.up, c.down = parse_size(m.group("up")), parse_size(m.group("down"))
    rest = m.group("rest")
    c.end_reason, _, flow = rest.partition(" | поток: ")
    flow = "поток: " + flow if flow else ""
    c.probes = []
    c.probe_tail = None   # (№, повод) пробы из хвоста строки соединения
    c.probe_linked = False
    c.probe_t = None      # время строки «проба пути:» сторожа, если привязана
    c.kill_t = None       # время строки «смерть после рукопожатия», если привязана
    pt = PROBE_TAIL.search(flow)
    if pt:
        c.probes.append(probe_verdict(pt.group("text")))
        c.probe_tail = (int(pt.group("pos")), pt.group("cause").strip())
        flow = flow[:pt.start()]
    # Сколько эпизодов было (вердикт сторожа №N возможен только при N ≤ эпизодов) и
    # сколько теней записано в итоге — для привязки строк сторожа к соединению.
    em = EP_COUNT.search(flow)
    c.cap = int(em.group(1)) if em else None
    shm = EP_SHADOW.search(flow)
    c.shadow_n = int(shm.group(1)) if shm else 0
    c.shadow_used = 0
    c.reqs = []
    c.flow_none = False
    c.first_down = None
    c.onesie = None
    c.sil = {}   # № запроса → (вид, как судили)
    c.silt = {}  # № запроса → время строки сторожа
    c.lq = {}    # № запроса → исход карантина открытого соединения (parse_lq_item)
    c.lq_more = 0
    c.line = rest
    if flow:
        if FLOW_NONE.search(flow):
            c.flow_none = True
        fm = FLOW_DOWN.search(flow)
        if fm:
            c.first_down = int(fm.group(1))
        ofs = flow.find("; onesie: ")
        reqpart = flow if ofs < 0 else flow[:ofs]
        for r in REQ.finditer(reqpart):
            at, up = int(r.group(1)), parse_size(r.group(2))
            if r.group(3):
                c.reqs.append({"at": at, "up": up, "ttfb": None, "data": None, "down": 0})
            elif r.group(4):
                c.reqs.append({"at": at, "up": up, "ttfb": int(r.group(4)), "data": None, "down": parse_size(r.group(5))})
            else:
                c.reqs.append({"at": at, "up": up, "ttfb": int(r.group(6)), "data": int(r.group(6)),
                               "down": parse_size(r.group(7))})
        lm = LQ_SEG.search(reqpart)
        if lm:
            items = lm.group("items")
            for it in LQ_ITEM.finditer(items):
                c.lq[int(it.group("pos"))] = parse_lq_item(it)
            mm = LQ_MORE.search(items)
            c.lq_more = int(mm.group(1)) if mm else 0
            reqpart = reqpart[:lm.start()] + reqpart[lm.end():]
        ep = reqpart
        km = EP_KILL.search(ep)
        if km:
            add_sil(c, int(km.group(1)), km.group(2).strip(), "RST")
        fm2 = EP_FINAL.search(ep)
        if fm2:
            add_sil(c, int(fm2.group(1)), fm2.group(2).strip(), "итог")
        if ofs >= 0:
            c.onesie = parse_onesie(flow[ofs + len("; onesie: "):])
    if not c.sil and c.end_reason.startswith("оборвано: обход "):
        # Убит сторожем, а строки эпизодов нет (без хронологии): вид — из причины.
        kind = c.end_reason.split(": ")[-1].strip()
        add_sil(c, 1, kind, "RST")
    return c


def parse_lq_item(it):
    """Исход кандидата: res — «верно», «ошибка», «неясно» (короткий ответ, закрыло
    приложение, выгрузка — why) или «RST»; wait — мс ожидания."""
    cls = it.group("cls")
    if it.group("rst"):
        return {"cls": cls, "res": "RST", "wait": None, "why": "", "late": None}
    if it.group("unk") is not None:
        return {"cls": cls, "res": "неясно", "wait": int(it.group("unk")), "why": it.group("uwhy"), "late": None}
    if it.group("right") is not None:
        return {"cls": cls, "res": "верно", "wait": int(it.group("right")), "why": it.group("why") or "D2",
                "late": int(it.group("late")) if it.group("late") else None}
    return {"cls": cls, "res": "ошибка", "wait": int(it.group("wrong")), "why": "данные", "late": None}


def lq_class(state):
    """Уровень узла из строки сторожа → класс исхода (как в сегменте строки потока)."""
    return "подозрение" if state.strip().startswith("подозрение") else "карантин"


def add_sil(c, pos, kind, how):
    k = KIND_SHORT.get(kind)
    if k is None:
        return  # «данные», «Onesie по сроку», «нет» — не тишина
    old = c.sil.get(pos)
    if old is None or HOW_RANK[how] > HOW_RANK[old[1]]:
        c.sil[pos] = (k, how)


def parse_onesie(s):
    o = {"raw": s}
    m = re.search(r", данные (\d+) мс", s)
    o["data_ms"] = int(m.group(1)) if m else None
    m = re.search(r"срок (\d+) мс: (.*)$", s)
    o["outcome"] = m.group(2).split(",")[0].strip() if m else "?"
    if m and m.group(2).startswith("обрезал бы, но не режем"):
        o["outcome"] = "не режем"
    if o["data_ms"] is None:
        o["outcome"] = "без данных/" + o["outcome"]
    return o


class Journal:
    def __init__(self):
        self.marks = []     # (t, text)
        self.conns = []
        self.events = []    # dict(t, kind, ip, ...)

    def load(self, path):
        seen = set()
        with open(path, encoding="utf-8", errors="replace") as f:
            for raw in f:
                raw = raw.rstrip("\r\n")
                if raw in seen:
                    continue  # повтор строк при склейке journal.1.log + journal.log
                seen.add(raw)
                m = LINE.match(raw)
                if not m:
                    continue
                t = parse_ts(m.group(1))
                msg = m.group(4)
                self.feed(t, msg)
        self.marks.sort()
        self.conns.sort(key=lambda c: c.start)
        self.events.sort(key=lambda e: e["t"])
        self.link()

    def feed(self, t, msg):
        mm = MARK.match(msg)
        if mm:
            self.marks.append((t, mm.group(1).strip()))
            return
        supp = 0
        sm = SUPP.search(msg)
        if sm:
            supp = int(sm.group(1))
            msg = msg[:sm.start()]
        m = TCP.match(msg)
        if m:
            self.conns.append(parse_conn(t, m))
            return
        pm = PROBE.search(msg)
        if pm:
            am = ADDR.search(msg)
            self.events.append({"t": t, "kind": "probe", "ip": am.group(1).strip("[]") if am else "",
                                "verdict": probe_verdict(pm.group("text")), "cause": (pm.group("cause") or "").strip(),
                                "pos": int(pm.group("pos")) if pm.group("pos") else None, "act": pm.group("act") or ""})
            return
        m = DEATH.match(msg)
        if m:
            ip, _ = split_dst(m.group("dst"))
            self.events.append({"t": t, "kind": "death", "ip": ip, "verdict": m.group("kind").strip()})
            return
        for rx, how in ((LQ_SHADOW, "тень"), (LQ_KILL, "RST")):
            m = rx.match(msg)
            if m:
                ip, _ = split_dst(m.group("dst"))
                self.events.append({"t": t, "kind": "lq", "how": how, "ip": ip, "pos": int(m.group("pos")),
                                    "cls": lq_class(m.group("state")), "state": m.group("state").strip()})
                return
        for rx, kind in ((SHADOW, "тень"), (LOGONLY, "журнал")):
            m = rx.match(msg)
            if m:
                ip, _ = split_dst(m.group("dst"))
                self.events.append({"t": t, "kind": "watch", "how": kind, "ip": ip,
                                    "pos": int(m.group("pos")), "verdict": m.group("kind")})
                return
        m = OCUT.match(msg)
        if m:
            ip, _ = split_dst(m.group("dst"))
            self.events.append({"t": t, "kind": "onesie-cut", "ip": ip})
            return
        m = BYPASS_FAIL.match(msg)
        if m:
            ip, _ = split_dst(m.group("dst"))
            lab = parse_label(m.group("label"))
            self.events.append({"t": t, "kind": "bypass-fail", "ip": ip, "host": lab["host"], "video": is_video(lab),
                                "supp": supp})
            return
        m = REFUSE.match(msg)
        if m:
            self.events.append({"t": t, "kind": "refuse", "ip": m.group("ip"), "n": 1 + supp})
            return
        m = REFUSE_SHADOW.match(msg)
        if m:
            self.events.append({"t": t, "kind": "refuse-shadow", "ip": m.group("ip"), "n": 1 + supp})
            return
        m = NODE_TRANS.match(msg)
        if m:
            self.events.append({"t": t, "kind": "node", "ip": m.group("ip"), "to": m.group("to").strip(),
                                "ev": m.group("ev").strip()})
            return
        m = DIAL_FAIL.match(msg) or SRV_FIRST.match(msg)
        if m:
            lab = parse_label(m.group("label"))
            ip, _ = split_dst(m.group("dst"))
            # IPv6 без маршрута в сети отказывает за 1–2 мс, приложение сразу идёт на IPv4: не в счёт.
            v6noroute = ":" in ip and "(unreachable)" in msg
            if is_video(lab) and not v6noroute:
                self.events.append({"t": t, "kind": "conn-fail", "ip": ip, "host": lab["host"]})
            return

    def overlapping(self, ip, t, slack):
        return [c for c in self.by_ip.get(ip, ()) if c.start - slack <= t <= c.end + slack]

    def link_watch(self, e):
        """Строка сторожа (тень/журнал) → соединение. В ключе строки только узел, а
        к одному IP часто открыто несколько соединений: годятся те, у кого эпизодов не
        меньше №; из них — у кого этот № ещё не занят строкой сторожа, для тени — у кого
        в итоге («, тень N») ещё остались непривязанные тени, затем раньше начатое."""
        pos = e["pos"]
        cands = [c for c in self.overlapping(e["ip"], e["t"], 200) if c.cap is None or c.cap >= pos]
        if not cands:
            return None
        shadow = e["how"] == "тень"
        def taken(c):
            # Вторая тень того же № (быстрый D2-заголовки, затем D2 по сроку у Onesie
            # не рвём) — к тому же соединению, если у него остались непривязанные тени.
            if pos not in c.silt:
                return False
            return not (shadow and c.shadow_used < c.shadow_n and e["t"] - c.silt[pos] <= 3000)
        c = min(cands, key=lambda c: (taken(c), shadow and c.shadow_used >= c.shadow_n, c.start))
        if shadow:
            c.shadow_used += 1
        return c

    def link_probe(self, e):
        """Строка «проба пути:» сторожа → соединение. Проба одна на соединение, и её
        итог есть в хвосте строки соединения («; проба пути №N повод: …»): если у
        соединения к тому же IP хвост с тем же № и поводом — это она же (не считаем
        второй раз). Иначе — к соединению без пробы (лучше с тишиной на этом №), иначе
        строка остаётся сама по себе (соединение не закрылось к концу журнала)."""
        cands = self.overlapping(e["ip"], e["t"], 1500) if e["ip"] else []
        same = [c for c in cands if c.probe_tail is not None and not c.probe_linked
                and (e["pos"] is None or (c.probe_tail[0] == e["pos"] and c.probe_tail[1] == e["cause"]))]
        if same:
            c = min(same, key=lambda c: abs(c.silt.get(c.probe_tail[0], c.end) - e["t"]))
            c.probe_linked, c.probe_t = True, e["t"]
            return c
        # У соединения со своей (другой) пробой эта строка быть не может: проба одна.
        free = [c for c in cands if c.probe_tail is None and not c.probes
                and (e["pos"] is None or c.cap is None or c.cap >= e["pos"])]
        if not free:
            return None
        c = min(free, key=lambda c: (e["pos"] not in c.sil, -c.start))
        c.probes.append(e["verdict"])
        c.probe_tail = (e["pos"], e["cause"])
        c.probe_linked, c.probe_t = True, e["t"]
        return c

    def link_death(self, e):
        """«смерть после рукопожатия» (logx.Every: не каждая) → момент RST для убитого №."""
        best, gap = None, None
        for c in self.overlapping(e["ip"], e["t"], 1500):
            if c.kill_t is not None or not any(h == "RST" for _, h in c.sil.values()):
                continue
            g = abs(c.end - e["t"])
            if best is None or g < gap:
                best, gap = c, g
        if best is not None:
            best.kill_t = e["t"]
        return best

    def link_lq(self, e):
        """Строка «карантин-тень»/«RST запроса» → соединение и исход по № из сегмента
        «; карантин-тень: …» его строки. Годятся соединения к тому же IP, живые в момент
        строки и старше 1 с к нему (кандидат — запрос по соединению старше lqMinAge), с
        исходом этого № ещё не привязанным; из них — с тем же классом, затем с запросом
        в строке потока около момента строки, затем раньше начатое."""
        t = e["t"]
        cands = [c for c in self.overlapping(e["ip"], t, 200)
                 if c.start <= t - 1000 + 200 and e["pos"] in c.lq and e["pos"] not in c.lq_linked]
        if not cands:
            return None
        def near(c):
            return any(abs(c.start + r["at"] - t) <= 500 for r in c.reqs)
        c = min(cands, key=lambda c: (c.lq[e["pos"]]["cls"] != e["cls"], not near(c), c.start))
        c.lq_linked.add(e["pos"])
        return c

    def link(self):
        for c in self.conns:
            c.lq_linked = set()
        self.by_ip = defaultdict(list)
        for c in self.conns:
            self.by_ip[c.ip].append(c)
        for e in self.events:
            if e["kind"] == "watch":
                c = e["conn"] = self.link_watch(e)
                if c is not None:
                    add_sil(c, e["pos"], e["verdict"], e["how"])
                    c.silt[e["pos"]] = min(e["t"], c.silt.get(e["pos"], e["t"]))
        for e in self.events:
            if e["kind"] == "probe":
                e["conn"] = self.link_probe(e)
            elif e["kind"] == "death":
                e["conn"] = self.link_death(e)
            elif e["kind"] == "lq":
                c = e["conn"] = self.link_lq(e)
                if c is None:
                    # Соединение не закрылось к концу журнала (или исход не влез в строку).
                    e["out"] = {"cls": e["cls"], "res": "RST" if e["how"] == "RST" else "?", "wait": None,
                                "why": "", "late": None}
                else:
                    e["out"] = c.lq[e["pos"]]


def conn_sil(c):
    return c.sil


def sil_times(c):
    """Оценка момента каждой тишины: строка сторожа; для RST — строка «смерть после
    рукопожатия», иначе конец соединения."""
    out = {}
    for p, (_, h) in c.sil.items():
        if p in c.silt:
            out[p] = c.silt[p]
        elif h == "RST" and c.kill_t is not None:
            out[p] = c.kill_t
        else:
            out[p] = c.end
    return out


def probe_time(c):
    """Когда была проба соединения: строка сторожа, иначе строка вердикта-повода; None — неизвестно."""
    if c.probe_t is not None:
        return c.probe_t
    if c.probe_tail is not None and c.probe_tail[0] is not None:
        return c.silt.get(c.probe_tail[0])
    return None


# ---------- CSV и попытки ----------

def load_rows(paths, run, label):
    rows = []
    for p in paths:
        with open(p, encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                rows.append(r)
    if label:
        rows = [r for r in rows if r.get("label") == label]
    if run:
        if run == "last":
            runs = sorted({r.get("run", "") for r in rows})
            run = runs[-1] if runs else ""
        rows = [r for r in rows if r.get("run") == run]
    rows.sort(key=lambda r: r.get("ts", ""))
    return rows


def csv_ts(s):
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%S.%f").timestamp() * 1000


class Attempt:
    pass


def build_attempts(rows, jr, target, timeout_ms, factor_ms=None):
    marks = []
    for k, (t, text) in enumerate(jr.marks):
        m = ATTEMPT.match(text)
        nxt = jr.marks[k + 1][0] if k + 1 < len(jr.marks) else None
        if m and m.group(2) != "блок":
            marks.append({"t": t, "end": nxt, "label": m.group(1), "arm": m.group(2), "mode": m.group(3),
                          "i": m.group(4), "used": False})
    out = []
    for r in rows:
        try:
            ts = csv_ts(r["ts"])
        except (KeyError, ValueError):
            continue
        num = r.get("i", "").isdigit()
        cand = None
        for mk in marks:
            if mk["t"] > ts + 500:
                break
            if mk["used"] or mk["label"] != r.get("label") or mk["arm"] != r.get("arm") or mk["mode"] != r.get("mode"):
                continue
            if num and mk["i"] != r["i"]:
                continue
            if ts - mk["t"] > 120_000:
                continue
            cand = mk
        if cand is None:
            continue
        cand["used"] = True
        a = Attempt()
        a.row = r
        a.label, a.arm, a.mode, a.i = r["label"], r["arm"], r["mode"], r["i"]
        a.ms = int(r["ms"]) if r.get("ms", "").strip().isdigit() else None
        a.counted = num
        a.t0 = cand["t"]
        a.t1 = cand["end"] if cand["end"] is not None else ts + 10_000
        thr = target or THR.get(a.mode, 3000)
        if a.ms is None:
            a.play = a.t0 + timeout_ms
        elif a.mode == "seek":
            # У seek ms — от onSeeking (после перетаскивания), а не от отметки: старт —
            # по времени строки CSV (пишется через 0,1–0,4 с после старта).
            a.play = min(ts, a.t1)
        else:
            a.play = a.t0 + a.ms
        a.fix_end = min(a.t0 + (factor_ms or thr), a.t1)
        a.cls = ("быстро" if a.ms <= thr else "медленно") if a.ms is not None else "нет старта"
        if not num:
            a.cls = r["i"]
        a.player = (r.get("player") or "").strip()
        out.append(a)
    return out


def window_stats(jr, wa, wb, play):
    """Счётчики попытки в окне [wa, wb): соединения, начатые в окне, и открытые раньше,
    но получившие запрос в окне; тишины, события и пробы — только с моментом в окне."""
    w = SimpleNamespace()
    vc = [c for c in jr.conns if is_video(c.lab) and wa <= c.start < wb]
    # Открытые до окна: в счёт идут только получившие новый запрос в окне
    # (иначе это просто держащееся соединение прошлого ролика).
    before = [c for c in jr.conns if is_video(c.lab) and c.start < wa < c.end and c.req_in(wa, wb)]
    w.vc, w.before = vc, before
    w.vconn = len(vc)
    w.vconn_pre = sum(1 for c in vc if c.start <= play)
    w.open_before = len(before)
    w.empty = sum(1 for c in vc if c.empty())
    sil, how = Counter(), Counter()
    sil_pre = 0
    silent = []
    for c in vc + before:
        st = sil_times(c)
        got = False
        for p, (k, h) in c.sil.items():
            if not wa <= st[p] < wb:
                continue  # тишина другой попытки (соединение живёт дольше окна)
            sil[k] += 1
            how[h] += 1
            got = True
            if st[p] <= play:
                sil_pre += 1
        if got:
            silent.append(c)
    ev = [e for e in jr.events if wa <= e["t"] < wb]
    # Строки сторожа без найденного соединения (оно ещё не закрылось к концу журнала).
    for e in ev:
        if e["kind"] == "watch" and e.get("conn") is None:
            k = KIND_SHORT.get(e["verdict"])
            if k:
                sil[k] += 1
                how[e["how"]] += 1
                if e["t"] <= play:
                    sil_pre += 1
    w.sil, w.how, w.sil_pre, w.silent_conns = sil, how, sil_pre, silent
    w.ev = ev
    w.qrst = sum(e["n"] for e in ev if e["kind"] == "refuse")
    w.qshadow = sum(e["n"] for e in ev if e["kind"] == "refuse-shadow")
    w.quar = sum(1 for e in ev if e["kind"] == "node" and e["to"].startswith("карантин"))
    w.bfail = sum(1 for e in ev if e["kind"] == "bypass-fail" and e["video"])
    w.bfail_hidden = sum(e["supp"] for e in ev if e["kind"] == "bypass-fail" and e["video"])
    w.battempts_extra = sum(max(0, c.attempts - 1) for c in vc)
    w.cfail = sum(1 for e in ev if e["kind"] == "conn-fail")
    w.ocut = sum(1 for e in ev if e["kind"] == "onesie-cut")
    w.onesie = [c.onesie["outcome"] for c in vc if c.onesie]
    # Пробы: у соединений с моментом пробы в окне (неизвестен — у начатых в окне) и
    # строки сторожа без соединения. Каждая проба — ровно в одном окне.
    w.probe_conns = []
    for c in vc + before:
        if not c.probes:
            continue
        pt = probe_time(c)
        if (pt is not None and wa <= pt < wb) or (pt is None and c in vc):
            w.probe_conns.append(c)
    w.probe_orphans = [e for e in ev if e["kind"] == "probe" and e.get("conn") is None]
    w.probes = Counter(v for c in w.probe_conns for v in c.probes)
    w.probes.update(e["verdict"] for e in w.probe_orphans)
    sc = {id(c) for c in silent}
    w.probe_sil = Counter(v for c in w.probe_conns if id(c) in sc for v in c.probes)
    # Карантин открытого соединения: строки сторожа с моментом в окне (каждая — в одном окне).
    lq = [e for e in ev if e["kind"] == "lq"]
    w.lq = lq
    def n(res, cls, pre=False):
        return sum(1 for e in lq if e["out"]["res"] == res and e["out"]["cls"] == cls and (not pre or e["t"] < play))
    w.lq_right, w.lq_sright = n("верно", "карантин"), n("верно", "подозрение")
    w.lq_wrong, w.lq_swrong = n("ошибка", "карантин"), n("ошибка", "подозрение")
    w.lq_rst = sum(1 for e in lq if e["out"]["res"] == "RST")
    w.lq_srst = n("RST", "подозрение")  # из lq_rst: RST узлу в подозрении (liveQuarSuspect)
    w.lq_unclear = sum(1 for e in lq if e["out"]["res"] == "неясно")
    w.lq_unk = sum(1 for e in lq if e["out"]["res"] == "?")
    w.lq_right_pre = n("верно", "карантин", True)
    # Экономия до старта: ожидание верных «карантин», начатых до старта, — не дольше,
    # чем от запроса до старта (мс).
    w.lq_save_pre = sum(min(e["out"]["wait"], play - e["t"]) for e in lq
                        if e["out"]["res"] == "верно" and e["out"]["cls"] == "карантин" and e["t"] < play)
    return w


def analyze(a, jr):
    t0, play = a.t0, a.play
    a.full = window_stats(jr, t0, a.t1, play)
    a.fix = window_stats(jr, t0, a.fix_end, play)
    w = a.full
    vc, before, ev = w.vc, w.before, w.ev
    # Критичное: самое долгоживущее к старту видеосоединение, отдавшее < 2 КБ до старта.
    best, best_life = None, -1
    for c in vc + before:
        if c.start > play:
            continue
        life = min(c.end, play) - max(c.start, t0)
        if life <= 0 or c.delivered_by(play) - c.delivered_by(t0) >= EMPTY_PRE:
            continue
        if life > best_life:
            best, best_life = c, life
    a.critical = ""
    if best is not None and best_life >= 1000:
        ks = "/".join(f"{k}:{h}" for _, (k, h) in sorted(conn_sil(best).items())) or "без вердикта"
        pr = ("; проба " + ",".join(best.probes)) if best.probes else ""
        a.critical = (f"{short_host(best.lab['host'])} {best.ip} жил {best_life / 1000:.1f}с до старта, "
                      f"↓{best.delivered_by(play) - best.delivered_by(t0)} Б, {ks}, {short_end(best.end_reason)}{pr}")
    else:
        # Иначе — самая длинная пауза между событиями до старта.
        pts = [(t0, "отметка")]
        for c in vc:
            if c.start <= play:
                pts.append((c.start, f"начало {short_host(c.lab['host'])}"))
            if c.end <= play:
                pts.append((c.end, f"конец {short_host(c.lab['host'])}"))
        for e in ev:
            if e["t"] <= play and e["kind"] in ("watch", "refuse", "bypass-fail", "node", "probe", "conn-fail", "death"):
                pts.append((e["t"], e["kind"]))
        pts.append((play, "старт" if a.ms is not None else "таймаут"))
        pts.sort()
        gap, what = 0, ""
        for (ta, _), (tb, nb) in zip(pts, pts[1:]):
            if tb - ta > gap:
                gap, what = tb - ta, nb
        if gap >= 500:
            a.critical = f"пауза {gap / 1000:.1f}с до «{what}»"
    return a


def short_end(s):
    s = s.strip()
    if s.startswith("оборвано: обход "):
        return "RST сторожа"
    if s.startswith("ошибка со стороны сервера"):
        return "ошибка сервера" + (" (reset)" if "reset" in s else "")
    if s.startswith("ошибка со стороны приложения"):
        return "ошибка приложения"
    return s.split(":")[0]


def fmt_counter(c, sep=" "):
    return sep.join(f"{k}×{v}" for k, v in c.most_common())


def attempt_line(a):
    w = a.full
    ms = f"{a.ms}" if a.ms is not None else "таймаут"
    parts = [f"{a.label} {a.arm} {a.i} {ms} [{a.cls}]"]
    v = f"видео {w.vconn_pre}/{w.vconn}, пустых {w.empty}"
    if w.open_before:
        v += f", старых с запросом {w.open_before}"
    parts.append(v)
    if w.sil:
        parts.append(f"тишина {sum(w.sil.values())} (до старта {w.sil_pre}): {fmt_counter(w.sil)} [{fmt_counter(w.how)}]")
    else:
        parts.append("тишины нет")
    extra = []
    if w.qrst:
        extra.append(f"карантин-RST {w.qrst}")
    if w.qshadow:
        extra.append(f"карантин-тень {w.qshadow}")
    if w.quar:
        extra.append(f"в карантин {w.quar}")
    if w.bfail:
        extra.append(f"сбоев обхода {w.bfail}" + (f" (+{w.bfail_hidden} свёрнуто)" if w.bfail_hidden else ""))
    if w.battempts_extra:
        extra.append(f"повторов обхода {w.battempts_extra}")
    if w.cfail:
        extra.append(f"недозвон {w.cfail}")
    if extra:
        parts.append(", ".join(extra))
    if w.onesie:
        parts.append("onesie: " + ", ".join(w.onesie))
    if w.ocut:
        parts.append(f"onesie-обрезов {w.ocut}")
    if w.probes:
        parts.append("проба: " + fmt_counter(w.probes))
    if w.lq:
        lq = (f"кар-тень: верно {w.lq_right} (подозр. {w.lq_sright}), ошибка {w.lq_wrong} (подозр. {w.lq_swrong}), "
              f"экономия {w.lq_save_pre / 1000:.1f} с")
        if w.lq_rst:
            lq += f", RST {w.lq_rst}" + (f" (подозр. {w.lq_srst})" if w.lq_srst else "")
        if w.lq_unclear:
            lq += f", неясно {w.lq_unclear}"
        if w.lq_unk:
            lq += f", без исхода {w.lq_unk}"
        parts.append(lq)
    f = a.fix
    parts.append(f"первые {(a.fix_end - a.t0) / 1000:.1f}с: тишина {sum(f.sil.values())}, пустых {f.empty}, "
                 f"карантин-RST {f.qrst}")
    if a.player:
        parts.append("плеер: " + a.player)
    if a.critical:
        parts.append("критично: " + a.critical)
    return " | ".join(parts)


# ---------- сводка ----------

# Факторы и средние считаются в ОДИНАКОВОМ окне [отметка, отметка + порог «быстро»):
# у окна до следующей отметки длина у быстрых ~11–13 с, у таймаутов ~25 с, и любой
# счётчик в нём смещён к медленным. «Тишины до старта» среди факторов нет: у быстрых
# старт раньше, чем сторож успевает вынести вердикт D2 (срок 1,5–2 с), — 0% по построению.
FACTORS = [
    ("тишина после запроса", lambda w: sum(w.sil.values()) > 0),
    ("RST сторожа", lambda w: w.how.get("RST", 0) > 0),
    ("пустые видеосоединения", lambda w: w.empty > 0),
    ("≥2 пустых", lambda w: w.empty >= 2),
    ("отказ карантина на SYN", lambda w: w.qrst > 0),
    ("сбой обхода", lambda w: w.bfail > 0),
    ("недозвон", lambda w: w.cfail > 0),
    ("Onesie без данных", lambda w: any(o.startswith("без данных") for o in w.onesie)),
    ("старое соединение с запросом", lambda w: w.open_before > 0),
]
MEANS = [("видео в окне", lambda w: w.vconn), ("пустых", lambda w: w.empty), ("тишин", lambda w: sum(w.sil.values())),
         ("отказов карантина", lambda w: w.qrst), ("сбоев обхода", lambda w: w.bfail)]


def player_tokens(s):
    out = Counter()
    for tok in s.split(";"):
        tok = tok.strip()
        if not tok:
            continue
        m = re.match(r"^(.*?)(?:×(\d+))?$", tok)
        if m.group(1).strip() == "ещё":
            continue  # PlayerLog: сколько событий не влезло в колонку
        out[m.group(1).strip()] += int(m.group(2)) if m.group(2) else 1
    return out


def pct(k, n):
    return f"{100 * k / n:.0f}%" if n else "—"


def summary(atts, out):
    cnt = [a for a in atts if a.counted]
    groups = [("быстро", [a for a in cnt if a.cls == "быстро"]), ("медленно", [a for a in cnt if a.cls == "медленно"]),
              ("нет старта", [a for a in cnt if a.cls == "нет старта"])]
    bad = groups[1][1] + groups[2][1]
    fast = groups[0][1]
    out(f"\n== Сводка: попыток {len(cnt)} (быстро {len(fast)}, медленно {len(groups[1][1])}, нет старта {len(groups[2][1])}) ==")
    arms = sorted({x.arm for x in cnt})
    if len(arms) > 1:
        out("по армам: " + "; ".join(
            f"{arm}: " + ", ".join(f"{g} {sum(1 for x in lst if x.arm == arm)}" for g, lst in groups) for arm in arms))
    fl = sorted({round((a.fix_end - a.t0) / 1000, 1) for a in cnt})
    out("факторы и средние — в окне первых " + "/".join(f"{x:g}" for x in fl) + " с после отметки (одинаковом для всех групп)")
    hdr = f"{'фактор':28}" + "".join(f"{g:>14}" for g, _ in groups) + f"{'медл.+нет':>14}"
    out(hdr)
    lifts = []
    for name, f in FACTORS:
        row = f"{name:28}"
        for _, g in groups:
            row += f"{pct(sum(1 for a in g if f(a.fix)), len(g)):>14}"
        kb = sum(1 for a in bad if f(a.fix))
        kf = sum(1 for a in fast if f(a.fix))
        row += f"{pct(kb, len(bad)):>14}"
        out(row)
        if fast and bad:
            lifts.append((kb / len(bad) - kf / len(fast), name, kb / len(bad), kf / len(fast)))
    out(f"{'среднее':28}" + "".join(f"{'':>14}" for _ in groups))
    for name, f in MEANS:
        row = f"  {name:26}"
        for _, g in groups:
            row += f"{(sum(f(a.fix) for a in g) / len(g)) if g else float('nan'):>14.1f}"
        row += f"{(sum(f(a.fix) for a in bad) / len(bad)) if bad else float('nan'):>14.1f}"
        out(row)
    # Плеер (колонка player).
    ptok = {g: Counter() for g, _ in groups}
    for g, lst in groups:
        for a in lst:
            for k in player_tokens(a.player):
                ptok[g][k] += 1
    allk = Counter()
    for g in ptok.values():
        allk.update(g)
    if allk:
        out("события плеера (доля попыток):")
        for k, _ in allk.most_common(12):
            row = f"  {k[:26]:26}"
            for g, lst in groups:
                row += f"{pct(ptok[g][k], len(lst)):>14}"
            kb = ptok['медленно'][k] + ptok['нет старта'][k]
            row += f"{pct(kb, len(bad)):>14}"
            out(row)
            if fast and bad:
                lifts.append((kb / len(bad) - ptok['быстро'][k] / len(fast), "плеер: " + k, kb / len(bad),
                              ptok['быстро'][k] / len(fast)))
    # Узлы с тишиной (по всему окну попытки).
    hosts, nets, kinds = Counter(), Counter(), Counter()
    seen = set()
    for a in cnt:
        for c in a.full.silent_conns:
            if id(c) in seen:
                continue
            seen.add(id(c))
            hosts[short_host(c.lab["host"])] += 1
            nets[cluster24(c.ip)] += 1
            for k in c.kinds():
                kinds[k] += 1
    if hosts:
        out(f"соединений с тишиной {len(seen)}; виды: {fmt_counter(kinds)}")
        out("  узлы: " + ", ".join(f"{h}×{n}" for h, n in hosts.most_common(8)))
        out("  сети: " + ", ".join(f"{h}×{n}" for h, n in nets.most_common(6)))
    # Пробы пути (по всему окну; каждое соединение и каждая строка — один раз).
    pr_all, pr_sil = Counter(), Counter()
    pseen = set()
    sil_ids = {id(c) for a in cnt for c in a.full.silent_conns}
    for a in cnt:
        for c in a.full.probe_conns:
            if id(c) in pseen:
                continue
            pseen.add(id(c))
            pr_all.update(c.probes)
            if id(c) in sil_ids:
                pr_sil.update(c.probes)
        for e in a.full.probe_orphans:
            if id(e) not in pseen:
                pseen.add(id(e))
                pr_all[e["verdict"]] += 1
    if pr_all:
        out("пробы пути в окнах: " + fmt_counter(pr_all) + ("; у соединений с тишиной: " + fmt_counter(pr_sil) if pr_sil else ""))
    else:
        out("пробы пути: строк «проба пути:» в окнах нет")
    # Карантин открытого соединения (по всему окну попытки; до старта — для доли и экономии).
    lq_lines(cnt, groups, bad, out)
    # Вывод.
    if not lifts:
        out("Вывод: мало данных (нужны и быстрые, и медленные/несостоявшиеся старты).")
        return
    lifts.sort(reverse=True)
    d, name, pb, pf = lifts[0]
    msg = (f"Вывод: медленные и несостоявшиеся старты сильнее всего отличаются фактором «{name}» "
           f"({pb * 100:.0f}% против {pf * 100:.0f}% у быстрых)")
    if len(lifts) > 1 and lifts[1][0] > 0.15:
        msg += f", затем «{lifts[1][1]}» ({lifts[1][2] * 100:.0f}%/{lifts[1][3] * 100:.0f}%)"
    pv = pr_sil or pr_all
    nb = sum(pv.get(k, 0) for k in PROBE_B)
    nc = sum(pv.get(k, 0) for k in PROBE_C)
    if nb + nc:
        side = ("B — путь режется/встаёт (DPI)" if nb > 2 * nc else "C — путь жив, сервер молчит" if nc > 2 * nb
                else "смесь B и C")
        msg += (f"; пробы пути: B (мёртв/keepalive без ответа) {nb}, C (сервер молчит) {nc}"
                f" из {sum(pv.values())} → {side}")
    else:
        msg += "; пробы пути не дали вердиктов — вопрос B/C этим журналом не решается"
    out(msg + ".")


def lq_lines(cnt, groups, bad, out):
    """Итоги карантина открытого соединения по серии: исходы по классам, доля попыток
    с верной тенью «карантин» до старта и сумма возможной экономии до старта."""
    tot = Counter()
    for a in cnt:
        for e in a.full.lq:
            o = e["out"]
            tot[(o["cls"], o["res"])] += 1
    if not tot:
        out("карантин открытого соединения: строк «карантин-тень» в окнах нет")
        return
    def k(cls, res):
        return tot.get((cls, res), 0)
    qr, qw, sr, sw = k("карантин", "верно"), k("карантин", "ошибка"), k("подозрение", "верно"), k("подозрение", "ошибка")
    qu, su = k("карантин", "неясно"), k("подозрение", "неясно")
    rst, srst = k("карантин", "RST"), k("подозрение", "RST")
    unk = sum(v for (c, r), v in tot.items() if r == "?")
    late = sum(1 for a in cnt for e in a.full.lq if e["out"].get("late"))
    msg = (f"карантин открытого соединения: карантин верно {qr}, ошибка {qw} (точность {pct(qr, qr + qw)}), "
           f"неясно {qu}; подозрение верно {sr}, ошибка {sw} (точность {pct(sr, sr + sw)}), неясно {su}")
    why = Counter("короткий ответ" if e["out"]["why"].startswith("короткий ответ") else e["out"]["why"]
                  for a in cnt for e in a.full.lq if e["out"]["res"] == "неясно")
    if why:
        msg += " [неясно: " + fmt_counter(why) + "]"
    if rst or srst:
        msg += f"; RST карантин {rst}, подозрение {srst}"
    if unk:
        msg += f"; без исхода {unk}"
    if late:
        msg += f"; верных с данными позже {late}"
    out(msg)
    row = f"  {'с верной «карантин» до старта':40}"
    for g, lst in groups:
        row += f" {g} {pct(sum(1 for a in lst if a.full.lq_right_pre > 0), len(lst))};"
    row += f" медл.+нет {pct(sum(1 for a in bad if a.full.lq_right_pre > 0), len(bad))}"
    out(row)
    save_bad = sum(a.full.lq_save_pre for a in bad)
    save_all = sum(a.full.lq_save_pre for a in cnt)
    out(f"  возможная экономия до старта (RST на запросе): всего {save_all / 1000:.1f} с, "
        f"у медленных и несостоявшихся {save_bad / 1000:.1f} с"
        + (f" (в среднем {save_bad / 1000 / len(bad):.2f} с на попытку)" if bad else ""))


def pull_journal(adb, serial, dest):
    cmd = [adb, "-s", serial, "exec-out", "run-as", "dev.zvpn", "sh", "-c",
           "cat files/journal/journal.1.log files/journal/journal.log 2>/dev/null"]
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode != 0 or not r.stdout:
        sys.exit("журнал не забран: " + r.stderr.decode("utf-8", "replace").strip())
    Path(dest).write_bytes(r.stdout)
    return dest


def default_adb():
    la = os.environ.get("LOCALAPPDATA")
    if la:
        p = Path(la) / "Android/Sdk/platform-tools/adb.exe"
        if p.exists():
            return str(p)
    return "adb"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv", nargs="+")
    ap.add_argument("--journal", help="журнал ZVPN (склейка journal.1.log + journal.log)")
    ap.add_argument("--pull", action="store_true", help="забрать журнал с телефона в <папка CSV>/<label>-journal.log")
    ap.add_argument("--adb", default=default_adb())
    ap.add_argument("--serial", default=os.environ.get("ANDROID_SERIAL", "9313040f"))
    ap.add_argument("--run", help="last или ГГГГММДД-ЧЧММСС")
    ap.add_argument("--label")
    ap.add_argument("--target-ms", type=int, help="порог «быстро» (по умолчанию video/related 3000, shorts/seek 2000)")
    ap.add_argument("--timeout-ms", type=int, default=15000, help="таймаут серии (для окна «до старта»)")
    ap.add_argument("--factor-ms", type=int, help="окно факторов сводки от отметки (по умолчанию — порог «быстро»)")
    ap.add_argument("--csv-out", help="таблица по попыткам")
    ap.add_argument("--quiet", action="store_true", help="только сводка")
    a = ap.parse_args()

    rows = load_rows(a.csv, a.run, a.label)
    if not rows:
        sys.exit("нет строк CSV (проверьте --run/--label)")
    jpath = a.journal
    if a.pull:
        label = a.label or rows[0]["label"]
        # Рядом с CSV (run_ui --out кладёт его в свою папку).
        jpath = str(Path(a.csv[0]).resolve().parent / f"{label}-journal.log")
        pull_journal(a.adb, a.serial, jpath)
        print(f"# журнал: {jpath}")
    if not jpath:
        sys.exit("нужен --journal или --pull")
    jr = Journal()
    jr.load(jpath)
    atts = [analyze(x, jr) for x in build_attempts(rows, jr, a.target_ms, a.timeout_ms, a.factor_ms)]
    miss = len(rows) - len(atts)
    print(f"# строк CSV {len(rows)}, сопоставлено с отметками {len(atts)}" + (f", без отметки {miss}" if miss else "")
          + f"; соединений в журнале {len(jr.conns)}")
    if not a.quiet:
        for x in atts:
            print(attempt_line(x))
    summary(atts, print)
    if a.csv_out:
        cols = ["label", "arm", "mode", "i", "ms", "cls", "vconn_pre", "vconn", "empty", "open_before", "sil", "sil_pre",
                "sil_kinds", "sil_how", "qrst", "qshadow", "quar", "bfail", "battempts_extra", "cfail", "onesie",
                "probes", "fix_ms", "fix_sil", "fix_rst", "fix_empty", "fix_qrst", "lq_right", "lq_susp_right", "lq_wrong",
                "lq_susp_wrong", "lq_unclear", "lq_rst", "lq_susp_rst", "lq_save_pre_ms", "player", "critical", "run"]
        with open(a.csv_out, "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(cols)
            for x in atts:
                y, z = x.full, x.fix
                w.writerow([x.label, x.arm, x.mode, x.i, x.ms if x.ms is not None else "", x.cls, y.vconn_pre, y.vconn,
                            y.empty, y.open_before, sum(y.sil.values()), y.sil_pre, fmt_counter(y.sil, ";"),
                            fmt_counter(y.how, ";"), y.qrst, y.qshadow, y.quar, y.bfail, y.battempts_extra, y.cfail,
                            ";".join(y.onesie), fmt_counter(y.probes, ";"), round(x.fix_end - x.t0),
                            sum(z.sil.values()), z.how.get("RST", 0), z.empty, z.qrst,
                            y.lq_right, y.lq_sright, y.lq_wrong, y.lq_swrong, y.lq_unclear, y.lq_rst, y.lq_srst, round(y.lq_save_pre),
                            x.player, x.critical, x.row.get("run", "")])
        print(f"# по попыткам: {a.csv_out}")


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
