#!/usr/bin/env python3
"""Самопроверка прототипа: python test_patchmon.py"""
from datetime import date

import experiment
import generate
import patchmon as pm

CAT = generate.CATALOG
AS_OF = date(2026, 12, 21)


def host(**kw):
    h = {"host": "T", "os": "Win11-24H2", "role": "workstation", "build": "26100.7730",
         "installed_kbs": ["KB9211001"], "last_install": "2026-11-15", "pending_reboot": False,
         "report_date": "2026-12-21", "apps": []}
    h.update(kw)
    return h


def test_parse():
    assert pm.parse_build("26100.7123") == (26100, 7123)
    assert pm.parse_build("26100") is None
    assert pm.parse_version("4.3.0") == (4, 3, 0)
    assert pm.parse_version("x") is None


def test_sla_by_role():
    # релиз 2026-12 выходит 08.12: для узла из интернета срок 3 дня, для остальных 14 дней
    exposed = pm.due_release(CAT, "Win11-24H2", "internet_facing", AS_OF)
    normal = pm.due_release(CAT, "Win11-24H2", "workstation", AS_OF)
    assert exposed["id"] == "2026-12"
    assert normal["id"] == "2026-11"
    # через два дня срок наступает и для обычных узлов
    assert pm.due_release(CAT, "Win11-24H2", "workstation", date(2026, 12, 22))["id"] == "2026-12"


def test_kb_method_false_positive_on_newer_update():
    h = host(build=generate.rel("Win11-24H2", 12)["min_build"], installed_kbs=[generate.rel("Win11-24H2", 12)["kb"]])
    assert pm.method_kb(h, CAT, AS_OF)[0] == "UPDATE"      # ложное срабатывание способа A
    assert pm.method_build(h, CAT, AS_OF)[0] == "OK"       # способ B верно считает узел исправным


def test_build_method():
    assert pm.method_build(host(build="26100.7511"), CAT, AS_OF)[0] == "UPDATE"
    assert pm.method_build(host(build="26100.7730"), CAT, AS_OF)[0] == "OK"
    assert pm.method_build(host(build="26100"), CAT, AS_OF)[0] == "NO_DATA"


def test_age_method():
    assert pm.method_age(host(last_install="2026-11-16"), CAT, AS_OF)[0] == "OK"       # ровно 35 дней
    assert pm.method_age(host(last_install="2026-11-15"), CAT, AS_OF)[0] == "UPDATE"   # 36 дней, больше предела
    assert pm.method_age(host(last_install="2026-10-01"), CAT, AS_OF)[0] == "UPDATE"


def test_prototype_statuses():
    ok = host()
    assert pm.prototype(ok, CAT, AS_OF)[0] == "OK"
    assert pm.prototype(host(build="26100.7511"), CAT, AS_OF)[0] == "UPDATE"
    assert pm.prototype(host(build="26100.7511", pending_reboot=True), CAT, AS_OF)[0] == "REBOOT"
    assert pm.prototype(host(report_date="2026-12-10"), CAT, AS_OF)[0] == "NO_DATA"
    assert pm.prototype(host(build="26100"), CAT, AS_OF)[0] == "NO_DATA"
    old_app = host(apps=[{"name": "VpnClient", "version": "4.2.7"}])
    assert pm.prototype(old_app, CAT, AS_OF)[0] == "APP"
    new_app = host(apps=[{"name": "VpnClient", "version": "4.3.2"}])
    assert pm.prototype(new_app, CAT, AS_OF)[0] == "OK"


def test_unknown_os():
    assert pm.method_build(host(os="Unknown-OS"), CAT, AS_OF)[0] == "NO_DATA"


def test_generator_labels_are_consistent():
    for cid, title, seed, comp in generate.CHECKS:
        inv, truth = generate.build_check(cid)
        assert generate.truth_check(inv, truth, CAT) == [], cid


def test_results_reproducible():
    checks, rows, total = experiment.run()
    assert sum(c["hosts"] for c in checks) == 274
    assert total["build"]["fpr"] < total["kb"]["fpr"]
    assert total["prototype"]["recall"] >= total["build"]["recall"]


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("ok  ", t.__name__)
    print("Все проверки пройдены: %d" % len(tests))
