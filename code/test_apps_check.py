#!/usr/bin/env python3
"""Самопроверки apps_check.py на выдуманных данных. Запуск: python test_apps_check.py"""
import sys

import apps_check as a

TABLE = (
    "Имя                     ИД                 Версия    Доступно\r\n"
    "-------------------------------------------------------------\r\n"
    "Browser                 Vendor.Browser     1.0       2.0\r\n"
    "Very long program na…   Vendor.Long        5.1       5.2\r\n"
    "Editor                  Vendor.Editor      Unknown   3.0\r\n"
    "3 обновления доступны.\r\n"
)


def app(name, folder="", family="", source="программа"):
    return {"name": name, "version": "1.0", "folder": folder, "family": family, "source": source}


def test_parse_russian_table():
    rows = a.parse_table(TABLE)
    assert [r[0] for r in rows] == ["Browser", "Very long program na…", "Editor"]
    assert rows[0][2:4] == ["1.0", "2.0"]


def test_statuses():
    upgrades = a.parse_table(TABLE)
    known = upgrades + [["Player", "Vendor.Player", "4.0", ""]]
    assert a.status_of(app("Browser"), upgrades, known)[0] == "ОБНОВИТЬ"
    assert a.status_of(app("Very long program name"), upgrades, known)[0] == "ОБНОВИТЬ"
    assert a.status_of(app("Editor"), upgrades, known)[0] == "НЕТ ДАННЫХ"
    assert a.status_of(app("Player"), upgrades, known)[0] == "ОК"
    assert a.status_of(app("Unknown tool"), upgrades, known)[0] == "НЕТ ДАННЫХ"
    assert a.status_of(app("Chat", source="из магазина"), upgrades, known)[0] == "МАГАЗИН"


def test_access_goes_to_the_most_specific_folder():
    suite = app("Suite", "C:\\Program Files\\Vendor")
    reader = app("Reader", "C:\\Program Files\\Vendor\\Reader")
    loose = app("Loose", "C:\\Program Files")
    paths = {"C:\\Program Files\\Vendor\\Reader\\reader.exe": {"камера"}}
    by_folder = a.owners([suite, reader, loose], paths)
    assert a.access_of(reader, {}, by_folder) == "камера"
    assert a.access_of(suite, {}, by_folder) == ""
    assert a.access_of(loose, {}, by_folder) == ""


def test_outdated_with_access_goes_first():
    apps = [app("Browser", "D:\\Browser"), app("Editor"), app("Very long program name")]
    result = a.check(apps, a.parse_table(TABLE), a.parse_table(TABLE), {}, {"D:\\Browser\\b.exe": {"микрофон"}})
    assert result[0]["name"] == "Browser" and result[0]["access"] == "микрофон"


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    tests = [v for k, v in dict(globals()).items() if k.startswith("test_")]
    for t in tests:
        t()
        print("ok  ", t.__name__)
    print("Все проверки пройдены: %d" % len(tests))
