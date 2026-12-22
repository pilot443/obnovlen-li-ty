#!/usr/bin/env python3
"""Генератор синтетических данных для проверок (все данные выдуманные и безопасные).

Каждый узел создаётся по сценарию. Эталонная метка «узел уязвим» задана сценарием
и записывается отдельно от данных, которые видят способы проверки (файлы truth_*.json).
Правильность меток проверяется независимо: по фактическому состоянию узла (truth_check).
"""
import json
import os
import random
from datetime import date, timedelta

from patchmon import day, due_release, parse_build, parse_version

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
AS_OF = date(2026, 12, 21)

OS_PARAMS = {  # имя ОС: (старшая часть номера сборки, начальный UBR, индекс для номеров KB)
    "Win10-22H2": (19045, 6600, 1),
    "Win11-24H2": (26100, 7000, 2),
    "WinSrv2022": (20348, 4000, 3),
}
CRITICAL_MONTHS = {1, 3, 5, 6, 8, 9, 10, 11, 12}
APPS_MIN = {"VpnClient": "4.3.0", "OfficeSuite": "16.2.5"}
EXTRA_KBS = ["KB9000101", "KB9000102", "KB9000103"]


def second_tuesday(year, month):
    d = date(year, month, 1)
    first_tue = d + timedelta(days=(1 - d.weekday()) % 7)
    return first_tue + timedelta(days=7)


def make_catalog():
    releases = {}
    for name, (major, base_ubr, idx) in OS_PARAMS.items():
        items = []
        for m in range(1, 13):
            items.append({
                "id": "2026-%02d" % m,
                "date": second_tuesday(2026, m).isoformat(),
                "severity": "critical" if m in CRITICAL_MONTHS else "important",
                "kb": "KB9%d%02d001" % (idx, m),
                "min_build": "%d.%d" % (major, base_ubr + 73 * (m - 1)),
            })
        releases[name] = items
    return {
        "note": "Синтетический каталог: схема номеров KB и сборок похожа на настоящую, значения выдуманы.",
        "releases": releases,
        "apps_min": APPS_MIN,
    }


CATALOG = make_catalog()


def rel(os_name, month):
    return CATALOG["releases"][os_name][month - 1]


class Maker:
    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.n = 0

    def name(self):
        self.n += 1
        return "H-%04d" % self.n

    def os(self):
        return self.rng.choices(list(OS_PARAMS), weights=[3, 5, 2])[0]

    def role(self):
        return "workstation" if self.rng.random() < 0.7 else "server"

    def base(self, os_name, role, month, lag=(2, 14), report_age=0):
        r = rel(os_name, month)
        install = day(r["date"]) + timedelta(days=self.rng.randint(*lag))
        kbs = [r["kb"]] + self.rng.sample(EXTRA_KBS, self.rng.randint(0, 2))
        return {
            "host": self.name(), "os": os_name, "role": role,
            "build": r["min_build"], "installed_kbs": kbs,
            "last_install": install.isoformat(), "pending_reboot": False,
            "report_date": (AS_OF - timedelta(days=report_age)).isoformat(),
            "apps": [{"name": "VpnClient", "version": "4.3.2"}, {"name": "OfficeSuite", "version": "16.3.0"}],
        }

    def truth(self, host, vulnerable, why, eff_build=None, eff_apps=None):
        return {
            "vulnerable": vulnerable, "why": why,
            "effective_build": eff_build or host["build"],
            "effective_apps": eff_apps or host["apps"],
        }

    # --- сценарии узлов, у которых срок установки Nov (14 дней) и Dec ещё не наступил ---
    def current_due(self):
        o, r = self.os(), self.role()
        h = self.base(o, r, 11)
        return h, self.truth(h, False, "стоит обязательный релиз 2026-11")

    def newer_than_due(self):
        o, r = self.os(), self.role()
        h = self.base(o, r, 12, lag=(1, 9))
        return h, self.truth(h, False, "стоит более новый релиз 2026-12, он заменяет обязательный")

    def kb_list_incomplete(self):
        o, r = self.os(), self.role()
        h = self.base(o, r, 11)
        h["installed_kbs"] = [k for k in h["installed_kbs"] if k != rel(o, 11)["kb"]] or [EXTRA_KBS[0]]
        return h, self.truth(h, False, "обновление стоит, но список KB неполный (ограничение инвентаризации)")

    def pending_reboot(self):
        o, r = self.os(), self.role()
        h = self.base(o, r, 11)
        h["build"] = rel(o, 10)["min_build"]  # работает ещё старая сборка
        h["pending_reboot"] = True
        return h, self.truth(h, True, "обновление установлено, но не перезагружено, защита не действует")

    def behind_one(self):
        o, r = self.os(), self.role()
        h = self.base(o, r, 10)
        return h, self.truth(h, True, "пропущен обязательный релиз 2026-11")

    def behind_many(self):
        o, r = self.os(), self.role()
        h = self.base(o, r, self.rng.choice([6, 7, 8, 9]))
        return h, self.truth(h, True, "пропущено несколько релизов")

    def app_outdated(self):
        o, r = self.os(), self.role()
        h = self.base(o, r, 11)
        h["apps"][0]["version"] = self.rng.choice(["4.1.0", "4.2.7"])
        return h, self.truth(h, True, "ОС обновлена, но версия VpnClient ниже исправленной")

    # --- узлы, доступные из интернета: критическое обновление Dec обязательно через 3 дня ---
    def exposed_current(self):
        o = self.os()
        h = self.base(o, "internet_facing", 12, lag=(1, 5))
        return h, self.truth(h, False, "стоит релиз 2026-12 в срок 3 дня")

    def exposed_behind(self):
        o = self.os()
        h = self.base(o, "internet_facing", 11)
        return h, self.truth(h, True, "срок 3 дня на релиз 2026-12 истёк, стоит только 2026-11")

    # --- ошибки данных ---
    def malformed_safe(self):
        h, t = self.current_due()
        h["build"] = h["build"].split(".")[0]  # потерян UBR
        return h, t

    def malformed_vuln(self):
        h, t = self.behind_one()
        h["build"] = h["build"].split(".")[0]
        return h, t

    def stale_safe(self):
        o, r = self.os(), self.role()
        h = self.base(o, r, 11, report_age=self.rng.randint(8, 14))
        return h, self.truth(h, False, "узел давно не присылал отчёт, но состояние не менялось и оно в порядке")

    def stale_vuln(self):
        o = self.os()
        h = self.base(o, "internet_facing", 11, report_age=self.rng.randint(11, 17))
        return h, self.truth(h, True, "отчёт устарел; за это время для узла наступил срок релиза 2026-12")


SCENARIOS = [
    "current_due", "newer_than_due", "kb_list_incomplete", "pending_reboot", "behind_one", "behind_many",
    "app_outdated", "exposed_current", "exposed_behind", "malformed_safe", "malformed_vuln",
    "stale_safe", "stale_vuln",
]

CHECKS = [
    ("P1", "Базовый парк", 101, [("current_due", 12), ("behind_one", 6), ("behind_many", 6)]),
    ("P2", "Замещающие накопительные обновления", 102, [("newer_than_due", 12), ("current_due", 6), ("behind_one", 6)]),
    ("P3", "Перезагрузка после установки", 103, [("pending_reboot", 10), ("current_due", 8), ("behind_one", 6)]),
    ("P4", "Неполный список обновлений", 104, [("kb_list_incomplete", 12), ("current_due", 6), ("behind_one", 6)]),
    ("P5", "Срок по роли узла (3 и 14 дней)", 105,
     [("exposed_current", 6), ("exposed_behind", 9), ("current_due", 9), ("behind_one", 6)]),
    ("P6", "Уязвимость вне операционной системы", 106, [("app_outdated", 6), ("current_due", 18)]),
    ("P7", "Смешанный парк с ошибками данных", 107,
     [("current_due", 42), ("newer_than_due", 14), ("kb_list_incomplete", 12), ("pending_reboot", 8),
      ("behind_one", 12), ("behind_many", 8), ("app_outdated", 6), ("exposed_current", 6),
      ("exposed_behind", 8), ("malformed_safe", 2), ("malformed_vuln", 2), ("stale_safe", 2), ("stale_vuln", 2)]),
]


def build_check(check_id):
    for cid, title, seed, comp in CHECKS:
        if cid == check_id:
            break
    else:
        raise KeyError(check_id)
    mk = Maker(seed)
    hosts, truth = [], {}
    for scen, count in comp:
        for _ in range(count):
            h, t = getattr(mk, scen)()
            t["scenario"] = scen
            hosts.append(h)
            truth[h["host"]] = t
    order = list(range(len(hosts)))
    mk.rng.shuffle(order)
    hosts = [hosts[i] for i in order]
    return {"check": cid, "title": title, "as_of": AS_OF.isoformat(), "hosts": hosts}, truth


def truth_check(inv, truth, catalog):
    """Независимая проверка меток: уязвим ли узел по его фактическому состоянию."""
    bad = []
    for h in inv["hosts"]:
        t = truth[h["host"]]
        rel_ = due_release(catalog, h["os"], h["role"], day(inv["as_of"]))
        low_build = parse_build(t["effective_build"]) < parse_build(rel_["min_build"])
        low_app = any(
            parse_version(a["version"]) < parse_version(catalog["apps_min"][a["name"]])
            for a in t["effective_apps"] if a["name"] in catalog["apps_min"])
        if (low_build or low_app) != t["vulnerable"]:
            bad.append(h["host"])
    return bad


def write(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)


def main():
    os.makedirs(DATA, exist_ok=True)
    write(os.path.join(DATA, "catalog.json"), CATALOG)
    total = 0
    for cid, title, seed, comp in CHECKS:
        inv, truth = build_check(cid)
        bad = truth_check(inv, truth, CATALOG)
        assert not bad, "метки не сходятся с состоянием узлов: %s %s" % (cid, bad[:5])
        write(os.path.join(DATA, "inventory_%s.json" % cid), inv)
        write(os.path.join(DATA, "truth_%s.json" % cid), truth)
        vuln = sum(1 for t in truth.values() if t["vulnerable"])
        print("%s %-42s узлов %3d, уязвимых %3d" % (cid, title, len(inv["hosts"]), vuln))
        total += len(inv["hosts"])
    print("Всего узлов во всех проверках: %d" % total)

    # небольшой набор для демонстрации программы: по одному узлу каждого вида
    mk = Maker(2026)
    demo = []
    for scen in ["current_due", "newer_than_due", "kb_list_incomplete", "pending_reboot", "behind_one",
                 "behind_many", "app_outdated", "exposed_current", "exposed_behind", "malformed_safe",
                 "stale_safe", "stale_vuln"]:
        h, _ = getattr(mk, scen)()
        demo.append(h)
    write(os.path.join(DATA, "demo_inventory.json"),
          {"title": "Демонстрационный набор: по одному узлу каждого вида", "as_of": AS_OF.isoformat(), "hosts": demo})
    print("Демонстрационный набор: %d узлов" % len(demo))


if __name__ == "__main__":
    main()
