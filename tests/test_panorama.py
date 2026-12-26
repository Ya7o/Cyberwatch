"""Onglet Panorama : sélection, regroupement et plan des diapositives."""
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOGOS = ROOT / "assets" / "logos"
SCRIPT = r'''
const input = JSON.parse(require("fs").readFileSync(0, "utf8"));
require("./assets/dashboard-panorama.js");
const api = globalThis.CyberwatchPanorama;
const settings = {...api.defaults(), ...input.settings};
const rows = api.selectIncidents(input.incidents, input.facts || {}, settings, api.catalogue(input.logos || []));
const slides = settings.year ? api.buildSlides(rows, settings, "26/12/2026") : [];
const scenes = slides.map(slide => api.composeSlide(slide));
const calls = {shapes: 0, texts: [], notes: []};
const page = {addShape() {calls.shapes += 1;}, addText(text) {calls.texts.push(text);}, addImage() {}, addNotes(text) {calls.notes.push(text);}};
api.fillPowerpoint({addSlide: () => page}, slides, new Map());
console.log(JSON.stringify({
  names: rows.map(row => row.nom),
  years: api.yearsOf(rows),
  slides: slides.map(slide => ({year: slide.year, part: slide.part, count: slide.rows.length})),
  grounds: scenes.map(scene => scene.ground),
  outside: scenes.flatMap(scene => scene.items).filter(item => item.x < 0 || item.y < 0 || item.x + item.w > 13.34 || item.y + item.h > 7.51).length,
  texts: scenes.map(scene => scene.items.filter(item => item.type === "text").map(item => item.lines.join(" "))),
  logos: scenes.map(scene => scene.items.filter(item => item.type === "logo").map(item => item.file)),
  dashed: scenes.map(scene => scene.items.filter(item => item.dash).length),
  svg: scenes.map(scene => api.toSvg(scene, new Map(), "Panorama")),
  powerpoint: calls,
}));
'''


def panorama(incidents, **payload):
    payload = {"incidents": incidents, "settings": {}, **payload}
    result = subprocess.run(["node", "-e", SCRIPT], cwd=ROOT, check=True, text=True,
                            input=json.dumps(payload), capture_output=True)
    return json.loads(result.stdout)


def incident(number, **values):
    return {"id": f"INC-{number:03}", "org": f"Organisation {number}", "date": "2026-06-15",
            "location": "La Réunion", "admission": "ACCEPTED", "threat": "Fuite de données",
            "sector": "Santé", **values}


def test_panorama_se_limite_a_la_reunion_et_mayotte_et_exclut_les_candidats_par_defaut():
    rows = [incident(1), incident(2, location="Mayotte"), incident(3, location="France métropolitaine"),
            incident(4, admission="CANDIDATE")]
    assert panorama(rows)["names"] == ["Organisation 1", "Organisation 2"]
    assert panorama(rows, settings={"territory": "mayotte"})["names"] == ["Organisation 2"]
    included = panorama(rows, settings={"candidates": True, "year": "2026"})
    assert included["names"] == ["Organisation 1", "Organisation 2", "Organisation 4"]
    assert any("à confirmer" in text for text in included["texts"][0])
    # Un encadré pointillé sur la carte, un dans la légende.
    assert included["dashed"] == [2]


def test_revendication_rattachee_au_meme_dossier_ne_compte_pas_deux_fois():
    logos = [{"nom": "Ville du Tampon", "logo": "tampon.png", "organisations": ["Ville du Tampon", "Commune du Tampon"]}]
    rows = [incident(1, org="Ville du Tampon", date="2026-09-09"), incident(2, org="Commune Du Tampon", date="2026-10-15")]
    facts = {"INC-001": {"related_cases": [{"id": "INC-002"}]}, "INC-002": {"related_cases": [{"id": "INC-001"}]}}
    assert panorama(rows, logos=logos, facts=facts)["names"] == ["Ville du Tampon"]
    # Sans rapprochement publié, deux attaques d'une même victime restent distinctes.
    assert len(panorama(rows, logos=logos)["names"]) == 2


def test_une_diapositive_par_annee_et_decoupage_equilibre():
    rows = [incident(n) for n in range(20)] + [incident(99, date="2025-03-02")]
    assert panorama(rows, settings={"year": "all"})["slides"] == [
        {"year": "2025", "part": "", "count": 1},
        {"year": "2026", "part": "1/2", "count": 10},
        {"year": "2026", "part": "2/2", "count": 10},
    ]
    assert panorama(rows)["years"] == ["2026", "2025"]


def test_les_deux_formats_et_les_deux_fonds_tiennent_dans_la_diapositive():
    rows = [incident(n, org=f"Une organisation au nom particulièrement long numéro {n}",
                     threat=["Ransomware", "DDoS", "Intrusion", "Malware", "Inconnu", "Incident tiers"][n % 6])
            for n in range(18)]
    for layout in ("mur", "frise"):
        for theme, ground in (("blanc", "#FFFFFF"), ("noir", "#000000")):
            result = panorama(rows, settings={"year": "2026", "format": layout, "theme": theme})
            assert result["grounds"] == [ground]
            assert result["outside"] == 0


def test_nom_court_logo_et_initiales_de_secours():
    logos = [{"nom": "E.Leclerc", "logo": "e-leclerc.png", "organisations": ["E.Leclerc / détenteurs de carte"]}]
    rows = [incident(1, org="E.Leclerc / détenteurs de carte"), incident(2, org="Groupe Exemple")]
    result = panorama(rows, logos=logos, settings={"year": "2026"})
    assert result["logos"] == [["e-leclerc.png"]]
    assert {"E.Leclerc", "Groupe Exemple", "GE"} <= set(result["texts"][0])


def test_noms_publies_echappes_et_sources_en_notes_sans_lien_onion():
    rows = [incident(1, org="<script>alert(1)</script>",
                     source_links=[{"url": "http://exemple.onion/blog"}, {"url": "https://exemple.re/article"}])]
    result = panorama(rows, settings={"year": "2026"})
    assert "<script>" not in result["svg"][0]
    assert "https://exemple.re/article" in result["powerpoint"]["notes"][0]
    assert ".onion" not in result["powerpoint"]["notes"][0]


def test_catalogue_des_logos_est_coherent():
    entries = json.loads((LOGOS / "index.json").read_text(encoding="utf-8"))
    organisations = [name.casefold() for entry in entries for name in entry["organisations"]]
    assert len(organisations) == len(set(organisations))
    used = {entry["logo"] for entry in entries if entry["logo"]}
    assert used == {path.name for path in LOGOS.glob("*.png")}


def test_onglet_panorama_est_branche_sans_charger_l_export_au_demarrage():
    html = (ROOT / "index.html").read_text(encoding="utf-8")
    dashboard = (ROOT / "assets" / "dashboard-v2.js").read_text(encoding="utf-8")
    assert 'data-view="panorama"' in html
    assert html.index("assets/dashboard-panorama.js") < html.index("assets/dashboard-v2.js")
    assert "pptxgen" not in html
    # Aucun export proposé tant que la diapositive n'est pas composée.
    assert 'id="p-actions" class="panorama-actions" hidden' in html
    assert (ROOT / "assets" / "vendor" / "pptxgen.LICENSE").exists()
    assert 'state.view === "panorama"' in dashboard
