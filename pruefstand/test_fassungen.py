"""Prüffälle für fassungen.py, nur an Attrappen: kein echtes Programm nötig.

    python3 pruefstand/test_fassungen.py
"""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fassungen  # noqa: E402

URL_JS = "https://github.com/markusbreth/jarvis-lizenz/releases/download/v{0}/markusbreth-jarvis-lizenz-{0}.tgz"
URL_PY = "https://github.com/markusbreth/jarvis-lizenz/releases/download/v{0}/jarvis_lizenz-{0}.tar.gz"
PFAD = {name: "ordner/" + name for name in (
    "JS eins", "JS zwei", "JS drei", "JS vier", "Py eins", "Py zwei", "Py drei", "Kopie", "Ohne eins", "Ohne zwei")}


def schreibe(pfad, inhalt):
    pfad.parent.mkdir(parents=True, exist_ok=True)
    pfad.write_text(inhalt, "utf-8")


class Fassungen(unittest.TestCase):
    """setUp baut den Gutfall; jeder Fall verdirbt genau eine Sache."""

    def setUp(self):
        ablage = tempfile.TemporaryDirectory()
        self.addCleanup(ablage.cleanup)
        self.kern = Path(ablage.name) / "kern"
        self.basis = Path(ablage.name) / "programme"
        self.kern.mkdir()
        self.liste = Path(ablage.name) / "programme.tsv"
        schreibe(self.liste, "# Name, Ordner, Kern\n" + "".join(
            "%s\t%s\t%s\n" % (n, p, "ohne" if n.startswith("Ohne") else "kern") for n, p in PFAD.items()))
        self.git("init", "-q")
        for fassung in ("1.0.0", "1.1.0"):
            self.kern_schreiben(fassung)
            self.git("add", "paket")
            self.git("commit", "-q", "-m", fassung)
            self.git("tag", "v" + fassung)
        for name in PFAD:
            self.js(name, "1.1.0")
        for name in ("Py eins", "Py zwei", "Py drei"):
            self.datei(name, "package.json").unlink()
            schreibe(self.datei(name, "requirements.txt"),
                     "# frueher: %s\njarvis-lizenz @ %s\n" % (URL_PY.format("1.0.0"), URL_PY.format("1.1.0")))
        self.datei("Kopie", "package.json").unlink()
        self.kopie("1.1.0", "1.1.0")
        for name in ("Ohne eins", "Ohne zwei"):
            self.datei(name, "package.json").unlink()
            schreibe(self.datei(name, "server.py"), "import json\n")

    def git(self, *teile):
        subprocess.run(["git", "-C", str(self.kern), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                        "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"] + list(teile), check=True)

    def kern_schreiben(self, fassung):
        schreibe(self.kern / "paket/js/package.json", json.dumps({"version": fassung}))
        schreibe(self.kern / "paket/py/pyproject.toml", '[project]\nversion = "%s"\n' % fassung)
        schreibe(self.kern / "paket/js/src/index.js", "// Stand %s\n" % fassung)

    def datei(self, name, datei):
        return self.basis / PFAD[name] / datei

    def js(self, name, fassung):
        schreibe(self.datei(name, "package.json"), json.dumps(
            {"dependencies": {"@markusbreth/jarvis-lizenz": URL_JS.format(fassung)}}))

    def kopie(self, angabe, inhalt):
        ordner = self.datei("Kopie", "vendor/jarvis-lizenz")
        schreibe(ordner / "VERSION.md", "# Vendored: @markusbreth/jarvis-lizenz %s\n" % angabe)
        schreibe(ordner / "index.js", "// Stand %s\n" % inhalt)

    def lauf(self):
        """-> (Rückgabewert, {Programm: (Fassung, Zustand)}, ganze Ausgabe)"""
        aus = io.StringIO()
        with contextlib.redirect_stdout(aus):
            code = fassungen.main([
                "--programme", str(self.liste), "--basis", str(self.basis), "--kern", str(self.kern)])
        liste = {}
        for zeile in aus.getvalue().splitlines():
            for name in PFAD:
                if zeile.startswith(name + " "):
                    rest = zeile[len(name):].strip()
                    zustand = next(z for z in ("weicht ab", "nicht messbar", "gleich", "entfällt") if rest.endswith(z))
                    liste[name] = (rest[:-len(zustand)].strip(), zustand)
        return code, liste, aus.getvalue()

    def nur(self, name, code, fassung, zustand):
        """Genau `name` hat den erwarteten Zustand, alle übrigen bleiben gleich."""
        ist, liste, ausgabe = self.lauf()
        self.assertEqual(liste[name], (fassung, zustand), ausgabe)
        self.assertEqual({n for n, (_, z) in liste.items() if z not in ("gleich", "entfällt")}, {name}, ausgabe)
        self.assertEqual(ist, code, ausgabe)
        return ausgabe

    def test_gutfall_nennt_fuer_jedes_programm_eine_fassung(self):
        code, liste, ausgabe = self.lauf()
        self.assertEqual(code, 0, ausgabe)
        soll = {name: ("1.1.0", "gleich") for name in PFAD}
        soll["Ohne eins"] = soll["Ohne zwei"] = ("kein Kern", "entfällt")
        self.assertEqual(liste, soll)

    def test_zurueckgesetzt_js(self):
        self.js("JS zwei", "1.0.0")
        self.nur("JS zwei", 1, "1.0.0", "weicht ab")

    def test_zurueckgesetzt_py(self):
        schreibe(self.datei("Py drei", "requirements.txt"), URL_PY.format("1.0.0") + "\n")
        self.nur("Py drei", 1, "1.0.0", "weicht ab")

    def test_paketdatei_und_lock_widersprechen_sich(self):
        schreibe(self.datei("JS drei", "package-lock.json"), json.dumps({"resolved": URL_JS.format("1.0.0")}))
        self.nur("JS drei", 1, "1.0.0 und 1.1.0", "weicht ab")

    def test_kopie_zurueckgesetzt(self):
        self.kopie("1.0.0", "1.0.0")
        self.nur("Kopie", 1, "1.0.0", "weicht ab")

    def test_kopie_enthaelt_eine_andere_fassung_als_angegeben(self):
        self.kopie("1.1.0", "1.0.0")
        self.assertIn("in Wahrheit 1.0.0", self.nur("Kopie", 1, "1.1.0", "weicht ab"))

    def test_kopie_gleicht_keiner_fassung(self):
        self.kopie("1.1.0", "von Hand")
        self.assertIn("keiner veröffentlichten", self.nur("Kopie", 1, "1.1.0", "weicht ab"))

    def test_kopie_ohne_angabe(self):
        self.datei("Kopie", "vendor/jarvis-lizenz/VERSION.md").unlink()
        self.nur("Kopie", 2, "?", "nicht messbar")

    def test_kern_ohne_tags(self):
        self.git("tag", "-d", "v1.0.0", "v1.1.0")
        self.nur("Kopie", 2, "?", "nicht messbar")

    def test_ordner_fehlt(self):
        self.datei("JS vier", "package.json").unlink()
        self.datei("JS vier", "").rmdir()
        self.nur("JS vier", 2, "?", "nicht messbar")

    def test_kern_erwartet_aber_nirgends_genannt(self):
        schreibe(self.datei("JS eins", "package.json"), "{}")
        self.nur("JS eins", 2, "?", "nicht messbar")

    def test_angabe_ohne_fassung(self):
        for angabe in ("github:markusbreth/jarvis-lizenz#main", "^1.1.0", "1.1.0-rc1"):
            with self.subTest(angabe):
                schreibe(self.datei("JS eins", "package.json"), json.dumps(
                    {"dependencies": {"@markusbreth/jarvis-lizenz": angabe}}))
                self.nur("JS eins", 2, "?", "nicht messbar")

    def test_unlesbare_datei_neben_einer_guten(self):
        self.datei("JS eins", "package-lock.json").write_bytes(b"\xff\xfe\x00")
        self.nur("JS eins", 2, "1.1.0", "nicht messbar")

    def test_kein_kern_erwartet_aber_eingebunden(self):
        schreibe(self.datei("Ohne eins", "server.py"), "import jarvis_lizenz\n")
        self.nur("Ohne eins", 2, "?", "nicht messbar")

    def test_kein_kern_erwartet_und_nichts_gelesen(self):
        self.datei("Ohne eins", "server.py").unlink()
        self.nur("Ohne eins", 2, "?", "nicht messbar")

    def test_kein_kern_erwartet_aber_alter_kern_da(self):
        self.js("Ohne eins", "1.0.0")
        self.nur("Ohne eins", 1, "1.0.0", "weicht ab")

    def test_abweichung_geht_vor_nicht_messbar(self):
        self.js("JS zwei", "1.0.0")
        schreibe(self.datei("JS eins", "package.json"), "{}")
        code, liste, _ = self.lauf()
        self.assertEqual(code, 1)
        self.assertEqual(liste["JS eins"], ("?", "nicht messbar"))

    def test_testdaten_und_installiertes_zaehlen_nicht(self):
        for ordner in ("tests", "node_modules/x", ".venv"):
            schreibe(self.datei("JS eins", ordner + "/package.json"), URL_JS.format("1.0.0"))
        self.assertEqual(self.lauf()[0], 0)

    def test_kern_uneinig_oder_unlesbar(self):
        schreibe(self.kern / "paket/py/pyproject.toml", 'version = "1.0.0"\n')
        self.assertEqual(self.lauf()[0], 2)
        (self.kern / "paket/py/pyproject.toml").unlink()
        self.assertEqual(self.lauf()[0], 2)

    def test_programmliste_fehlt(self):
        self.liste.unlink()
        self.assertEqual(self.lauf()[0], 2)

    def test_programmliste_leer(self):
        schreibe(self.liste, "# nur ein Kommentar\n")
        self.assertEqual(self.lauf()[0], 2)

    def test_programmliste_mit_kaputter_zeile(self):
        gut = self.liste.read_text("utf-8")
        for zeile in ("JS fuenf\tordner/x", "JS fuenf\tordner/x\tvielleicht", "JS fuenf\t\tkern"):
            with self.subTest(zeile):
                schreibe(self.liste, gut + zeile + "\n")
                code, liste, ausgabe = self.lauf()
                self.assertEqual((code, liste), (2, {}), ausgabe)


if __name__ == "__main__":
    unittest.main()
