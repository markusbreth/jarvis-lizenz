#!/usr/bin/env python3
"""Welche Fassung des Kerns steckt in welchem Programm?

    python3 pruefstand/fassungen.py [--programme LISTE] [--basis ORDNER] [--kern REPO]

Die Liste der Programme liegt ausserhalb: dieses Repo ist oeffentlich, und darin
stehen auch Kundennamen. Eine Zeile je Programm, mit Tabulator getrennt:
Name, Ordner unter der Basis, `kern` oder `ohne` (soll ein Kern darin stecken?).

Liest nur: Paketdateien, mitgelieferte Kopien und (wo kein Kern erwartet wird)
Quelltext im ARBEITSSTAND der Programme
(also auf dem Zweig, der dort gerade ausgecheckt ist). Kein Netz, kein Start,
keine Reparatur.

Drei Antworten: 0 alle gleich, 1 mindestens ein Programm weicht ab,
2 nicht messbar. Gibt es beides, gewinnt die 1; die Liste zeigt immer alles.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

LISTE = Path.home() / ".jarvis-scripts" / "lizenz-programme.tsv"

PAKETDATEI = re.compile(
    r"package\.json|package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock"
    r"|go\.mod|pyproject\.toml|uv\.lock|poetry\.lock|.*requirements.*\.(txt|lock|in)"
)
# "Kein Kern" belegt erst der Quelltext: ein Programm ohne jede Paketdatei
# koennte ihn trotzdem einbinden. Nur dort gelesen, wo kein Kern erwartet wird.
QUELLTEXT = re.compile(r".*\.(py|js|cjs|mjs|ts|tsx|go|sh)|Dockerfile.*")
# Installiertes, Erzeugtes und Testdaten sind keine Buendelung. Ordner mit
# Punkt am Anfang (.git, .venv, .next) fallen beim Durchlauf ebenfalls weg.
AUSGELASSEN = {"node_modules", "venv", "dist", "build", "out", "target",
               "docs", "test", "tests", "__tests__", "fixtures", "_nacht"}

KERN = r"jarvis[-_]lizenz(?![A-Za-z0-9])"
NUMMER = r"(\d+\.\d+\.\d+)"
# Hinter der Nummer muss Schluss sein: "0.2.2-rc1" ist nicht 0.2.2.
ENDE = r"(?![\w+-]|\.\d)"
ANGABEN = [
    re.compile(KERN + r"/releases/download/v" + NUMMER + ENDE),
    re.compile(KERN + r"-" + NUMMER + r"(?:\.tgz|\.tar\.gz|-py)"),
    re.compile(KERN + r"/paket/go v" + NUMMER + ENDE),
    re.compile(KERN + r"[\"']?\s*(?:==|@|:|version\s*=)\s*[\"']?" + NUMMER + ENDE),
]
GENANNT = re.compile(KERN)


class NichtMessbar(Exception):
    pass


def programme_lesen(liste):
    """-> [(Name, Ordner, Kern erwartet)]; eine halbe Liste gilt nicht."""
    try:
        zeilen = liste.read_text("utf-8").splitlines()
    except (OSError, ValueError) as fehler:
        raise NichtMessbar("Programmliste nicht lesbar: %s" % type(fehler).__name__)
    programme = []
    for nummer, zeile in enumerate(zeilen, 1):
        if not zeile.strip() or zeile.startswith("#"):
            continue
        teile = zeile.split("\t")
        if len(teile) != 3 or not teile[0] or not teile[1] or teile[2] not in ("kern", "ohne"):
            raise NichtMessbar("Programmliste, Zeile %d: nicht lesbar" % nummer)
        programme.append((teile[0], teile[1], teile[2] == "kern"))
    if not programme:
        raise NichtMessbar("Programmliste ist leer")
    return programme


def kernfassung(kern):
    """Die Fassung des Kerns selbst; JS und Python muessen sich einig sein."""
    try:
        js = json.loads((kern / "paket/js/package.json").read_text("utf-8"))["version"]
        py = re.search(r'^version = "([^"]+)"$',
                       (kern / "paket/py/pyproject.toml").read_text("utf-8"), re.M).group(1)
    except (OSError, ValueError, KeyError, AttributeError) as fehler:
        raise NichtMessbar("Fassung des Kerns nicht lesbar: %r" % fehler)
    if js != py:
        raise NichtMessbar("der Kern ist sich uneinig: JS %s, Python %s" % (js, py))
    return js


def veroeffentlichte(kern):
    """sha256 von index.js -> Fassungen, aus den Tags des Kern-Repos."""
    def git(*teile):
        return subprocess.run(["git", "-C", str(kern)] + list(teile),
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    stand = {}
    for tag in git("tag", "--list", "v*").stdout.decode().split():
        inhalt = git("show", tag + ":paket/js/src/index.js")
        if inhalt.returncode == 0:
            stand.setdefault(hashlib.sha256(inhalt.stdout).hexdigest(), set()).add(tag[1:])
    return stand


def kopie_lesen(ordner, tags):
    """Mitgelieferte Kopie: (angegebene Fassung, Einwand oder None).

    Die Angabe allein genuegt nicht, eine Kopie kann anderes enthalten als
    danebensteht. Darum wird der Inhalt mit den Tags verglichen.
    """
    try:
        angabe = re.search(KERN + r"\s+v?" + NUMMER + ENDE,
                           (ordner / "VERSION.md").read_text("utf-8"))
        inhalt = hashlib.sha256((ordner / "index.js").read_bytes()).hexdigest()
    except (OSError, ValueError) as fehler:
        raise NichtMessbar("Kopie nicht lesbar: %s" % type(fehler).__name__)
    if not angabe:
        raise NichtMessbar("Kopie ohne lesbare Fassung")
    if not tags:
        raise NichtMessbar("Kopie nicht vergleichbar, dem Kern-Repo fehlen die Tags")
    echt = tags.get(inhalt)
    if echt is None:
        return angabe.group(1), "Inhalt gleicht keiner veröffentlichten Fassung"
    if angabe.group(1) not in echt:
        return angabe.group(1), "Inhalt ist in Wahrheit " + "/".join(sorted(echt))
    return angabe.group(1), None


def messen(ordner, kern_soll, soll, tags):
    """-> (Zustand, Fassung, Belege); Zustand: gleich, weicht ab, nicht messbar, entfällt."""
    if not ordner.is_dir():
        return "nicht messbar", "?", ["Ordner fehlt"]
    fassungen, belege, luecken, einwand, gelesen = set(), [], [], False, 0

    def nicht_begehbar(fehler):
        luecken.append("Ordner nicht lesbar: %s" % Path(fehler.filename).relative_to(ordner))

    for wurzel, unter, dateien in os.walk(str(ordner), onerror=nicht_begehbar):
        unter[:] = sorted(u for u in unter if u not in AUSGELASSEN and not u.startswith("."))
        hier = Path(wurzel)
        if hier != ordner and re.fullmatch(KERN, hier.name):
            unter[:] = []
            gelesen += 1
            ort = str(hier.relative_to(ordner))
            try:
                fassung, grund = kopie_lesen(hier, tags)
            except NichtMessbar as fehler:
                luecken.append("%s: %s" % (ort, fehler))
                continue
            fassungen.add(fassung)
            einwand = einwand or bool(grund)
            belege.append("%s: Kopie, angegeben %s%s" % (ort, fassung, ", " + grund if grund else ""))
            continue
        for name in sorted(dateien):
            if not (PAKETDATEI.fullmatch(name) or
                    (not kern_soll and QUELLTEXT.fullmatch(name))):
                continue
            ort = str((hier / name).relative_to(ordner))
            try:
                text = (hier / name).read_text("utf-8")
            except (OSError, ValueError) as fehler:
                luecken.append("%s: nicht lesbar (%s)" % (ort, type(fehler).__name__))
                continue
            gelesen += 1
            if not name.endswith(".json"):
                text = re.sub(r"^\s*(#|//).*$", "", text, flags=re.M)
            gefunden = {f for muster in ANGABEN for f in muster.findall(text)}
            if gefunden:
                fassungen |= gefunden
                belege.append("%s: %s" % (ort, ", ".join(sorted(gefunden))))
            elif GENANNT.search(text):
                luecken.append("%s: nennt den Kern, aber keine lesbare Fassung" % ort)

    anzeige = " und ".join(sorted(fassungen)) or "?"
    if einwand or fassungen - {soll}:
        return "weicht ab", anzeige, belege + luecken
    if luecken:
        return "nicht messbar", anzeige, belege + luecken
    if fassungen:
        return "gleich", anzeige, belege
    if not kern_soll and gelesen:
        return "entfällt", "kein Kern", ["wie erwartet, %d Dateien gelesen" % gelesen]
    return "nicht messbar", "?", ["keine Angabe zum Kern in %d gelesenen Dateien" % gelesen]


def main(argumente=None):
    p = argparse.ArgumentParser(description="Fassung des Kerns je Programm")
    p.add_argument("--programme", type=Path, default=LISTE)
    p.add_argument("--basis", type=Path, default=Path.home() / "Developer")
    p.add_argument("--kern", type=Path, default=Path(__file__).resolve().parent.parent)
    a = p.parse_args(argumente)
    try:
        programme = programme_lesen(a.programme)
        soll = kernfassung(a.kern)
    except NichtMessbar as fehler:
        print("NICHT MESSBAR: %s" % fehler)
        return 2
    tags = veroeffentlichte(a.kern)
    print("Kern: %s" % soll)
    zustaende = []
    for name, pfad, kern_soll in programme:
        zustand, fassung, belege = messen(a.basis / pfad, kern_soll, soll, tags)
        zustaende.append(zustand)
        print("%-17s %-10s %s" % (name, fassung, zustand))
        for beleg in belege:
            print("    " + beleg)
    print("%d gleich, %d weichen ab, %d nicht messbar, %d ohne Kern" % tuple(
        zustaende.count(z) for z in ("gleich", "weicht ab", "nicht messbar", "entfällt")))
    if "weicht ab" in zustaende:
        return 1
    return 2 if "nicht messbar" in zustaende else 0


if __name__ == "__main__":
    sys.exit(main())
