#!/usr/bin/env python3
"""patchmon: учебный прототип мониторинга состояния обновлений безопасности.

Читает каталог обязательных обновлений и данные об узлах (JSON) и для каждого узла
выдаёт статус: ОК, нужно обновить, нужна перезагрузка, устарело ПО, нет данных.
Работает только с файлами, ничего не запускает и не меняет в системе.

Запуск:
    python patchmon.py --catalog data/catalog.json --inventory data/demo_inventory.json --as-of 2026-12-21
"""
import argparse
import csv
import json
import sys
from datetime import datetime, timedelta

# Политика сроков взята из ПР 7: критическое обновление для узла, доступного из интернета,
# ставят за 3 дня, всё остальное за 14 дней.
SLA_EXPOSED_CRITICAL = 3
SLA_DEFAULT = 14
# Сколько дней можно не обновляться по способу C (давность установки).
AGE_LIMIT_DAYS = 35
# Отчёт старше этого срока считается устаревшим.
FRESH_DAYS = 3

LABELS = {
    "OK": "ОК",
    "UPDATE": "ОБНОВИТЬ",
    "REBOOT": "ПЕРЕЗАГРУЗИТЬ",
    "APP": "ОБНОВИТЬ ПО",
    "NO_DATA": "НЕТ ДАННЫХ",
}


def day(text):
    return datetime.strptime(text, "%Y-%m-%d").date()


def parse_build(text):
    """'26100.7123' -> (26100, 7123). Если номер неполный или испорчен, возвращает None."""
    try:
        major, ubr = text.split(".")
        return int(major), int(ubr)
    except (ValueError, AttributeError):
        return None


def parse_version(text):
    try:
        return tuple(int(p) for p in text.split("."))
    except (ValueError, AttributeError):
        return None


def sla_days(release, role):
    if role == "internet_facing" and release["severity"] == "critical":
        return SLA_EXPOSED_CRITICAL
    return SLA_DEFAULT


def due_release(catalog, os_name, role, as_of):
    """Последний релиз, срок установки которого уже наступил."""
    releases = catalog["releases"].get(os_name)
    if not releases:
        return None
    due = [r for r in releases if day(r["date"]) + timedelta(days=sla_days(r, role)) <= as_of]
    return max(due, key=lambda r: r["date"]) if due else None


# ---------------------------------------------------------------- способы проверки
def method_kb(host, catalog, as_of):
    """Способ A: в списке установленных обновлений есть номер нужного KB."""
    rel = due_release(catalog, host["os"], host["role"], as_of)
    if rel is None:
        return "NO_DATA", "нет каталога для этой ОС"
    if rel["kb"] in host["installed_kbs"]:
        return "OK", "есть %s" % rel["kb"]
    return "UPDATE", "нет %s (релиз %s)" % (rel["kb"], rel["id"])


def method_build(host, catalog, as_of):
    """Способ B: номер сборки не меньше минимальной безопасной для обязательного релиза."""
    rel = due_release(catalog, host["os"], host["role"], as_of)
    if rel is None:
        return "NO_DATA", "нет каталога для этой ОС"
    have = parse_build(host["build"])
    need = parse_build(rel["min_build"])
    if have is None:
        return "NO_DATA", "номер сборки «%s» не разобран" % host["build"]
    if have >= need:
        return "OK", "сборка %s не ниже %s" % (host["build"], rel["min_build"])
    return "UPDATE", "сборка %s ниже %s (релиз %s)" % (host["build"], rel["min_build"], rel["id"])


def method_age(host, catalog, as_of, limit=AGE_LIMIT_DAYS):
    """Способ C: с последней установки обновления прошло больше limit дней."""
    if not host.get("last_install"):
        return "NO_DATA", "нет даты установки"
    age = (as_of - day(host["last_install"])).days
    if age > limit:
        return "UPDATE", "последняя установка %d дн. назад" % age
    return "OK", "последняя установка %d дн. назад" % age


def check_apps(host, catalog):
    """Версии прикладных программ не ниже исправленных версий из каталога."""
    bad = []
    for app in host.get("apps", []):
        need = parse_version(catalog.get("apps_min", {}).get(app["name"], ""))
        have = parse_version(app["version"])
        if need and have and have < need:
            bad.append("%s %s (нужна %s)" % (app["name"], app["version"], catalog["apps_min"][app["name"]]))
    return bad


def prototype(host, catalog, as_of):
    """Итоговая проверка прототипа: способ B плюс диагностика причин и проверка версий ПО."""
    if (as_of - day(host["report_date"])).days > FRESH_DAYS:
        return "NO_DATA", "отчёт устарел: %s" % host["report_date"]
    status, why = method_build(host, catalog, as_of)
    if status == "NO_DATA":
        return status, why
    if status == "UPDATE":
        if host.get("pending_reboot"):
            return "REBOOT", "обновление установлено, нужна перезагрузка"
        return "UPDATE", why
    bad = check_apps(host, catalog)
    if bad:
        return "APP", "; ".join(bad)
    return "OK", why


METHODS = {
    "kb": ("A: по списку KB", method_kb),
    "build": ("B: по номеру сборки", method_build),
    "age": ("C: по давности установки", method_age),
    "prototype": ("Прототип: B + диагностика + версии ПО", prototype),
}


def evaluate(hosts, catalog, as_of, method):
    func = METHODS[method][1]
    return {h["host"]: func(h, catalog, as_of) for h in hosts}


def load(path):
    with open(path, encoding="utf-8-sig") as f:  # utf-8-sig: PowerShell пишет файлы с BOM
        return json.load(f)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Мониторинг состояния обновлений безопасности (учебный прототип)")
    ap.add_argument("--catalog", required=True, help="каталог обязательных обновлений (JSON)")
    ap.add_argument("--inventory", required=True, help="данные об узлах (JSON)")
    ap.add_argument("--as-of", default=None, help="дата проверки ГГГГ-ММ-ДД (по умолчанию из файла данных)")
    ap.add_argument("--method", default="prototype", choices=sorted(METHODS))
    ap.add_argument("--csv", default=None, help="сохранить отчёт в CSV")
    args = ap.parse_args(argv)

    catalog = load(args.catalog)
    inv = load(args.inventory)
    as_of = day(args.as_of or inv["as_of"])
    result = evaluate(inv["hosts"], catalog, as_of, args.method)

    print("Проверка на дату %s, способ: %s" % (as_of, METHODS[args.method][0]))
    print("%-10s %-11s %-16s %-14s %s" % ("УЗЕЛ", "ОС", "РОЛЬ", "СТАТУС", "ПРИЧИНА"))
    counts = {}
    rows = []
    for h in inv["hosts"]:
        status, why = result[h["host"]]
        counts[status] = counts.get(status, 0) + 1
        rows.append([h["host"], h["os"], h["role"], LABELS[status], why])
        print("%-10s %-11s %-16s %-14s %s" % (h["host"], h["os"], h["role"], LABELS[status], why))
    total = len(inv["hosts"])
    ok = counts.get("OK", 0)
    print("-" * 78)
    print("Узлов: %d. В порядке: %d (%.0f%%). Требуют действий: %d." % (total, ok, 100.0 * ok / total, total - ok))
    print("Итог по статусам: " + ", ".join("%s: %d" % (LABELS[k], v) for k, v in sorted(counts.items())))

    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow(["узел", "ОС", "роль", "статус", "причина"])
            w.writerows(rows)
        print("Отчёт сохранён: %s" % args.csv)
    return 0


if __name__ == "__main__":
    sys.exit(main())
