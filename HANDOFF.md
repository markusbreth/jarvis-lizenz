# Übergabe (01.01.2027)

Dieses Repo ist öffentlich: Kundennamen, interne Programmnamen und offene Befunde
stehen im Vorrat der Werkstatt (`jarvis-ziel vorrat jarvis-lizenz`), nicht hier.

- **Ziel:** Nachtpaket `jl-nacht-l0-fassungen` abnehmen. Erledigt, Urteil `nachgebessert`.
- **Stand:** PR #7 gemergt (c6a2f93), CI grün. `python3 pruefstand/fassungen.py` misst die
  Kernfassung je Programm. `paket/` ist seit v0.2.2 unverändert, es braucht keine neue Version.
- **Nächster Schritt:** der Eintrag „Nächster Auftrag (nur messen)“ im Vorrat, mit Umfang und
  Reihenfolge. Danach Kriterium k3 des Entwurfs `lizenz-fassungen` (Produkteintrag in der Konsole).
- **Offen für Markus:** k1 und k2 in `lizenz-fassungen` bestätigen, beide Arbeiten sind gemergt.
- **Pfade:** `pruefstand/fassungen.py`, Programmliste `~/.jarvis-scripts/lizenz-programme.tsv` (privat)
- **Läuft noch:** nichts, keine offenen PRs
- **Abgebaut:** eigene Prüfbäume, Hilfsskripte, Zweig `pruefstand/fassungen`
- **Bleibt:** Arbeitsbaum und Zweig `bau/l0-fassungen` — ersetzt durch PR #7, nie hochladen — weg,
  wenn der Nachtlauf sie bis 05.01.2027 nicht geräumt hat (Vorrat)
- **Nicht angefasst:** `paket/py/build/` (Bau-Rest vom Oktober), verwaister Baum-Eintrag zu
  `ci/werkstatt-standard`, ältere gemergte Zweige
- **Gelernt:** `reference-commit-messen-nicht-arbeitsbaum`, `project-fassungen-und-oeffentliches-repo`
