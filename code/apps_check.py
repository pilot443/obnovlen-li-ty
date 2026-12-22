#!/usr/bin/env python3
"""Проверка обновлений для всех программ, установленных на этом компьютере.

Только чтение: ничего не устанавливает и не меняет. Имя компьютера и пользователя в отчёт не попадают.
Запуск: python apps_check.py  (или ЗАПУСК-мой-компьютер.bat). Ключ --all показывает весь список.
"""
import argparse
import csv
import json
import os
import subprocess
import sys

try:
    import winreg
except ImportError:
    winreg = None

UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
UNINSTALL32 = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"
CONSENT = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
CAPABILITIES = {"webcam": "камера", "microphone": "микрофон", "location": "геолокация"}
ORDER = {"ОБНОВИТЬ": 0, "НЕТ ДАННЫХ": 1, "МАГАЗИН": 2, "ОК": 3}

STORE_QUERY = (
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8; $n=@{}; "
    "Get-StartApps | ForEach-Object { $n[($_.AppID -split '!')[0]]=$_.Name }; "
    "@(Get-AppxPackage | Where-Object { $_.SignatureKind -eq 'Store' -and -not $_.IsFramework -and $n.ContainsKey($_.PackageFamilyName) } | "
    "ForEach-Object { [pscustomobject]@{name=$n[$_.PackageFamilyName]; version=$_.Version; family=$_.PackageFamilyName} }) | ConvertTo-Json -Compress"
)


def subkeys(hive, path):
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return [winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0])]
    except OSError:
        return []


def value(hive, path, name):
    try:
        with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def registry_apps():
    found = {}
    places = [(winreg.HKEY_LOCAL_MACHINE, UNINSTALL), (winreg.HKEY_LOCAL_MACHINE, UNINSTALL32), (winreg.HKEY_CURRENT_USER, UNINSTALL)]
    for hive, base in places:
        for key in subkeys(hive, base):
            path = base + "\\" + key
            name = value(hive, path, "DisplayName")
            if not name or value(hive, path, "SystemComponent") == 1 or value(hive, path, "ParentKeyName"):
                continue
            version = str(value(hive, path, "DisplayVersion") or "")
            folder = str(value(hive, path, "InstallLocation") or "").strip('"')
            icon = str(value(hive, path, "DisplayIcon") or "").split(",")[0].strip('"')
            if not folder and icon.lower().endswith(".exe"):
                folder = os.path.dirname(icon)
            found[(name.strip().lower(), version)] = {"name": name.strip(), "version": version, "folder": folder, "family": "", "source": "программа"}
    return list(found.values())


def store_apps():
    try:
        raw = subprocess.run(["powershell", "-NoProfile", "-Command", STORE_QUERY], capture_output=True, timeout=180).stdout
        items = json.loads(raw.decode("utf-8-sig", "replace") or "[]")
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []
    items = items if isinstance(items, list) else [items]
    return [{"name": i["name"], "version": str(i["version"]), "folder": "", "family": i["family"], "source": "из магазина"} for i in items]


def access():
    families, paths = {}, {}
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for capability, label in CAPABILITIES.items():
            base = CONSENT + "\\" + capability
            for key in subkeys(hive, base):
                if key == "NonPackaged":
                    for exe in subkeys(hive, base + "\\" + key):
                        paths.setdefault(exe.replace("#", "\\"), set()).add(label)
                elif value(hive, base + "\\" + key, "Value") == "Allow":
                    families.setdefault(key.lower(), set()).add(label)
    return families, paths


def parse_table(text):
    lines = [line.rstrip("\r").split("\r")[-1].rstrip() for line in text.split("\n")]
    for n, line in enumerate(lines):
        if len(line) > 20 and set(line) == {"-"} and n:
            header = lines[n - 1]
            starts = [i for i, ch in enumerate(header) if ch != " " and (i == 0 or header[i - 1] == " ")]
            rows = []
            for row in lines[n + 1:]:
                if len(row) <= starts[1] or row[starts[1] - 1] != " ":
                    break
                rows.append([row[a:b].strip() for a, b in zip(starts, starts[1:] + [None])])
            return rows
    return []


def winget(*args):
    command = ["winget", *args, "--source", "winget", "--disable-interactivity"]
    try:
        raw = subprocess.run(command, capture_output=True, timeout=300).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    return parse_table(raw.decode("utf-8", "replace"))


def same_name(app_name, row_name):
    app_name, row_name = app_name.lower(), row_name.lower()
    if row_name.endswith("…"):
        return app_name.startswith(row_name[:-1])
    return app_name == row_name


def status_of(app, upgrades, known):
    if app["source"] == "из магазина":
        return "МАГАЗИН", "", "обновляет Microsoft Store"
    for row in upgrades:
        if same_name(app["name"], row[0]):
            installed, available = row[2], row[3]
            if installed.lower() == "unknown":
                return "НЕТ ДАННЫХ", available, "установленная версия не определяется"
            return "ОБНОВИТЬ", available, "есть версия новее"
    if any(same_name(app["name"], row[0]) for row in known):
        return "ОК", "", "новее не найдено"
    return "НЕТ ДАННЫХ", "", "программы нет в каталоге winget"


def folder_of(app):
    folder = app["folder"].rstrip("\\").lower()
    generic = ("\\program files", "\\program files (x86)", "\\windows", "\\system32", "\\common files",
               "\\appdata\\local", "\\appdata\\roaming", "\\programs")
    return "" if len(folder) <= 3 or folder.endswith(generic) else folder


def owners(apps, paths):
    folders = sorted({folder_of(a) for a in apps} - {""}, key=len, reverse=True)
    rights = {}
    for exe, labels in paths.items():
        for folder in folders:
            if exe.lower().startswith(folder + "\\"):
                rights.setdefault(folder, set()).update(labels)
                break
    return rights


def access_of(app, families, by_folder):
    rights = set(families.get(app["family"].lower(), set())) if app["family"] else set()
    rights |= by_folder.get(folder_of(app), set())
    return ", ".join(sorted(rights))


def check(apps, upgrades, known, families, paths):
    result = []
    by_folder = owners(apps, paths)
    for app in apps:
        status, available, why = status_of(app, upgrades, known)
        installed = next((r[2] for r in upgrades if status == "ОБНОВИТЬ" and same_name(app["name"], r[0])), app["version"])
        result.append({"name": app["name"], "version": installed, "available": available, "status": status,
                       "access": access_of(app, families, by_folder), "source": app["source"], "why": why})
    result.sort(key=lambda r: (ORDER[r["status"]], not r["access"], r["name"].lower()))
    return result


def line(row):
    new = " -> %s" % row["available"] if row["available"] else ""
    rights = "  [доступ: %s]" % row["access"] if row["access"] else ""
    return "  %-10s %s %s%s%s" % (row["status"], row["name"][:52], row["version"][:20], new[:24], rights)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Проверка обновлений установленных программ (только чтение).")
    parser.add_argument("--all", action="store_true", help="показать все программы, а не только проблемные")
    parser.add_argument("--csv", default=os.path.join("reports", "apps_report.csv"))
    args = parser.parse_args(argv)
    if winreg is None:
        print("Скрипт работает только в Windows.")
        return 1
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print("Собираю список программ...")
    apps = registry_apps() + store_apps()
    print("Спрашиваю winget о новых версиях (это может занять минуту)...")
    upgrades = winget("upgrade", "--include-unknown")
    known = winget("list")
    if not known:
        print("winget не ответил: версии проверить нечем, все программы будут со статусом НЕТ ДАННЫХ.")
    families, paths = access()
    result = check(apps, upgrades, known, families, paths)
    count = {s: sum(r["status"] == s for r in result) for s in ORDER}
    urgent = [r for r in result if r["status"] == "ОБНОВИТЬ" and r["access"]]
    if urgent:
        print("\nСНАЧАЛА ОБНОВИТЬ: устарели и имеют доступ к камере, микрофону или геолокации")
        print("\n".join(line(r) for r in urgent))
    rest = [r for r in result if r["status"] == "ОБНОВИТЬ" and not r["access"]]
    if rest:
        print("\nТоже устарели")
        print("\n".join(line(r) for r in rest))
    if args.all:
        print("\nОстальные")
        print("\n".join(line(r) for r in result if r["status"] != "ОБНОВИТЬ"))
    print("\nПрограмм: %d. Обновить: %d. В порядке: %d. Проверить нечем: %d. Из магазина: %d."
          % (len(result), count["ОБНОВИТЬ"], count["ОК"], count["НЕТ ДАННЫХ"], count["МАГАЗИН"]))
    print("С доступом к камере, микрофону или геолокации: %d, из них устарели: %d."
          % (sum(bool(r["access"]) for r in result), len(urgent)))
    os.makedirs(os.path.dirname(args.csv) or ".", exist_ok=True)
    with open(args.csv, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["name", "version", "available", "status", "access", "source", "why"], delimiter=";")
        writer.writeheader()
        writer.writerows(result)
    print("Полный список: %s" % os.path.abspath(args.csv))
    return 0


if __name__ == "__main__":
    sys.exit(main())
