#!/usr/bin/env python3
"""Прогон семи проверок на синтетических данных, подсчёт доли обнаружений и ложных срабатываний.

Запуск (после generate.py):  python experiment.py
Результаты: results/results.csv, results/results.md, results/summary.json, results/chart_*.svg|png
"""
import contextlib
import csv
import io
import json
import os

import generate
import patchmon

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
RES = os.path.join(HERE, "results")
METHOD_ORDER = ["kb", "build", "age", "prototype"]
SHORT = {"kb": "A: список KB", "build": "B: номер сборки", "age": "C: давность", "prototype": "Прототип"}


def counts(hosts, truth, results):
    tp = fp = fn = tn = 0
    for h in hosts:
        flagged = results[h["host"]][0] != "OK"
        vuln = truth[h["host"]]["vulnerable"]
        if vuln and flagged:
            tp += 1
        elif vuln:
            fn += 1
        elif flagged:
            fp += 1
        else:
            tn += 1
    return tp, fp, fn, tn


def ratio(a, b):
    return None if b == 0 else a / b


def metrics(tp, fp, fn, tn):
    return {
        "TP": tp, "FP": fp, "FN": fn, "TN": tn,
        "recall": ratio(tp, tp + fn),        # доля обнаружений
        "fpr": ratio(fp, fp + tn),           # доля ложных срабатываний среди исправных
        "precision": ratio(tp, tp + fp),     # доля верных среди всех срабатываний
    }


def pct(x):
    return "n/a" if x is None else "%.0f%%" % (100 * x)


def run():
    catalog = patchmon.load(os.path.join(DATA, "catalog.json"))
    rows = []
    pooled = {m: [0, 0, 0, 0] for m in METHOD_ORDER}
    checks = []
    for cid, title, seed, comp in generate.CHECKS:
        inv = patchmon.load(os.path.join(DATA, "inventory_%s.json" % cid))
        truth = patchmon.load(os.path.join(DATA, "truth_%s.json" % cid))
        as_of = patchmon.day(inv["as_of"])
        n_vuln = sum(1 for t in truth.values() if t["vulnerable"])
        checks.append({"id": cid, "title": title, "hosts": len(inv["hosts"]), "vulnerable": n_vuln})
        for m in METHOD_ORDER:
            res = patchmon.evaluate(inv["hosts"], catalog, as_of, m)
            c = counts(inv["hosts"], truth, res)
            for i in range(4):
                pooled[m][i] += c[i]
            mt = metrics(*c)
            rows.append({"check": cid, "title": title, "method": m, "hosts": len(inv["hosts"]),
                         "vulnerable": n_vuln, **mt})
    total = {m: metrics(*pooled[m]) for m in METHOD_ORDER}
    return checks, rows, total


def write_outputs(checks, rows, total):
    os.makedirs(RES, exist_ok=True)
    with open(os.path.join(RES, "results.csv"), "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["проверка", "название", "способ", "узлов", "уязвимых", "найдено (TP)", "ложных (FP)",
                    "пропущено (FN)", "верно исправных (TN)", "доля обнаружений", "доля ложных срабатываний",
                    "точность"])
        for r in rows:
            w.writerow([r["check"], r["title"], SHORT[r["method"]], r["hosts"], r["vulnerable"], r["TP"],
                        r["FP"], r["FN"], r["TN"], pct(r["recall"]), pct(r["fpr"]), pct(r["precision"])])
        for m in METHOD_ORDER:
            t = total[m]
            w.writerow(["всего", "все семь проверок", SHORT[m], sum(c["hosts"] for c in checks),
                        sum(c["vulnerable"] for c in checks), t["TP"], t["FP"], t["FN"], t["TN"],
                        pct(t["recall"]), pct(t["fpr"]), pct(t["precision"])])
    with open(os.path.join(RES, "summary.json"), "w", encoding="utf-8") as f:
        json.dump({"checks": checks, "rows": rows, "total": total}, f, ensure_ascii=False, indent=1)

    lines = ["| Проверка | Узлов (уязвимых) | " + " | ".join(SHORT[m] for m in METHOD_ORDER) + " |",
             "|---|---|" + "---|" * len(METHOD_ORDER)]
    for c in checks:
        cells = []
        for m in METHOD_ORDER:
            r = next(x for x in rows if x["check"] == c["id"] and x["method"] == m)
            cells.append("найдено %d из %d, ложных %d" % (r["TP"], r["TP"] + r["FN"], r["FP"]))
        lines.append("| %s %s | %d (%d) | %s |" % (c["id"], c["title"], c["hosts"], c["vulnerable"], " | ".join(cells)))
    cells = []
    for m in METHOD_ORDER:
        t = total[m]
        cells.append("найдено %d из %d (%s), ложных %d из %d (%s)" % (
            t["TP"], t["TP"] + t["FN"], pct(t["recall"]), t["FP"], t["FP"] + t["TN"], pct(t["fpr"])))
    lines.append("| Всего | %d (%d) | %s |" % (sum(c["hosts"] for c in checks),
                                              sum(c["vulnerable"] for c in checks), " | ".join(cells)))
    with open(os.path.join(RES, "results.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return "\n".join(lines)


def demo_report():
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        patchmon.main(["--catalog", os.path.join(DATA, "catalog.json"),
                       "--inventory", os.path.join(DATA, "demo_inventory.json")])
    with open(os.path.join(RES, "demo_report.txt"), "w", encoding="utf-8") as f:
        f.write(buf.getvalue())


if __name__ == "__main__":
    checks, rows, total = run()
    print(write_outputs(checks, rows, total))
    demo_report()
    print()
    for m in METHOD_ORDER:
        t = total[m]
        print("%-16s TP %3d FP %3d FN %3d TN %3d | доля обнаружений %s | доля ложных %s | точность %s" % (
            SHORT[m], t["TP"], t["FP"], t["FN"], t["TN"], pct(t["recall"]), pct(t["fpr"]), pct(t["precision"])))
