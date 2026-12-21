#!/usr/bin/env python3
"""Fabrique l'application HTML autonome (un seul fichier, aucune dépendance, utilisable hors ligne).

  python3 outils/application.py
      # écrit application.html à la racine, avec les noms d'exemple (ce que le dépôt publie)
  python3 outils/application.py --correspondance /chemin/prive/correspondance.locale.yaml --sortie /chemin/prive/application.html
      # même page, préremplie avec les noms réels d'un environnement : à garder hors du dépôt

La page contient : la bibliothèque de requêtes, les parcours d'investigation, un constructeur de requête AQL,
les tutoriels, et un onglet « Mes champs » où chacun saisit les noms de son SIEM (gardés dans son navigateur).
"""
import argparse
import html
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from rendre import RACINE, DOSSIERS, lire_correspondance, sections  # noqa: E402

CLE = re.compile(r"\{\{([a-z]+\.[a-z0-9_]+)\}\}")


def en_ligne(t: str) -> str:
    """Mise en forme à l'intérieur d'une ligne : code, gras, liens, renvois [[ID]], clés {{type.nom}}."""
    codes = []

    def garde(m):
        codes.append(m.group(1))
        return f"\x00{len(codes) - 1}\x00"
    t = re.sub(r"`([^`]+)`", garde, t)
    t = html.escape(t, quote=False)
    t = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"\[\[([A-Z0-9-]+)\]\]", r'<a class="lr" href="#r=\1" data-id="\1">\1</a>', t)

    def lien(m):
        texte, cible = m.group(1), m.group(2)
        if cible.startswith("http"):
            return f'<a href="{html.escape(cible)}" rel="noopener">{texte}</a>'
        if "CHAMPS" in cible:
            return f'<a href="#champs" data-vue="champs">{texte}</a>'
        return texte
    t = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", lien, t)
    t = re.sub(r"\x00(\d+)\x00", lambda m: "<code>" + html.escape(codes[int(m.group(1))], quote=False) + "</code>", t)
    return CLE.sub(r'<span class="k" data-k="\1"></span>', t)


def md(texte: str, niveau_min: int = 2) -> str:
    """Convertit le sous-ensemble de Markdown employé dans les sources."""
    lignes = texte.splitlines()
    sortie, i = [], 0
    while i < len(lignes):
        l = lignes[i]
        if l.startswith("```"):
            lang = l[3:].strip() or "txt"
            i += 1
            bloc = []
            while i < len(lignes) and not lignes[i].startswith("```"):
                bloc.append(lignes[i])
                i += 1
            i += 1
            sortie.append(f'<pre class="req" data-lang="{lang}">' + html.escape("\n".join(bloc), quote=False) + "</pre>")
        elif re.match(r"#{1,4} ", l):
            n = len(l.split(" ")[0])
            sortie.append(f"<h{max(n, niveau_min)}>{en_ligne(l[n + 1:].strip())}</h{max(n, niveau_min)}>")
            i += 1
        elif l.startswith("|"):
            rangs = []
            while i < len(lignes) and lignes[i].startswith("|"):
                rangs.append([c.strip() for c in re.split(r"(?<!\\)\|", lignes[i].strip().strip("|"))])
                i += 1
            corps = [r for r in rangs if not all(re.fullmatch(r":?-+:?", c) for c in r)]
            t = ["<div class='tab'><table><thead><tr>" + "".join(f"<th>{en_ligne(c)}</th>" for c in corps[0]) + "</tr></thead><tbody>"]
            t += ["<tr>" + "".join(f"<td>{en_ligne(c.replace(chr(92) + '|', '|'))}</td>" for c in r) + "</tr>" for r in corps[1:]]
            sortie.append("".join(t) + "</tbody></table></div>")
        elif re.match(r"(- |\d+\. )", l):
            ordonnee = not l.startswith("- ")
            motif = r"\d+\. " if ordonnee else r"- "
            items = []
            while i < len(lignes) and (re.match(motif, lignes[i]) or (lignes[i].startswith("  ") and lignes[i].strip())):
                if re.match(motif, lignes[i]):
                    items.append(re.sub("^" + motif, "", lignes[i]))
                else:
                    items[-1] += " " + lignes[i].strip()
                i += 1
            balise = "ol" if ordonnee else "ul"
            sortie.append(f"<{balise}>" + "".join(f"<li>{en_ligne(x)}</li>" for x in items) + f"</{balise}>")
        elif not l.strip():
            i += 1
        else:
            para = []
            while i < len(lignes) and lignes[i].strip() and not re.match(r"(```|#{1,4} |\||- |\d+\. )", lignes[i]):
                para.append(lignes[i].strip())
                i += 1
            sortie.append("<p>" + en_ligne(" ".join(para)) + "</p>")
    return "\n".join(sortie)


def donnees(table: dict, exemple: dict, prive: bool) -> dict:
    domaines = []
    sources = [(d, f) for d in DOSSIERS for f in sorted((RACINE / "sources" / d).glob("*.md"))]
    sources.sort(key=lambda df: (0 if "questions-frequentes" in df[1].name else 1))
    for d, f in sources:
        texte = f.read_text(encoding="utf-8")
        titre = texte.splitlines()[0].lstrip("# ").strip()
        intro = re.split(r"(?m)^### ", texte, maxsplit=1)[0].split("\n", 1)[1]
        intro = re.split(r"(?m)^## ", intro)[0]
        reqs = []
        for t, corps in sections(texte):
            ident, _, question = t.partition(" ")
            reqs.append({"id": ident, "q": question, "h": md(corps.split("\n", 1)[1] if "\n" in corps else "")})
        domaines.append({"fam": d, "titre": titre, "intro": md(intro), "reqs": reqs})
    parcours = []
    for f in sorted((RACINE / "sources" / "parcours").glob("*.md")):
        for bloc in re.split(r"(?m)^## ", f.read_text(encoding="utf-8"))[1:]:
            t, _, corps = bloc.partition("\n")
            parcours.append({"titre": t.strip(), "h": md(corps)})
    tutos = []
    for f in sorted((RACINE / "sources" / "tuto").glob("*.md")):
        texte = f.read_text(encoding="utf-8")
        t, _, corps = texte.partition("\n")
        tutos.append({"titre": t.lstrip("# ").strip(), "h": md(corps, 3)})
    return {"exemple": exemple, "defaut": table, "prive": prive, "domaines": domaines, "parcours": parcours, "tutos": tutos}


def fabriquer(correspondance: pathlib.Path) -> str:
    exemple = lire_correspondance(RACINE / "correspondance.exemple.yaml")
    table = lire_correspondance(correspondance)
    prive = correspondance.resolve() != (RACINE / "correspondance.exemple.yaml").resolve()
    manquants = sorted(set(exemple) - set(table))
    if manquants:
        print("clés absentes de la correspondance (nom d'exemple gardé) :", ", ".join(manquants))
    table = {k: table.get(k, v) for k, v in exemple.items()}
    gabarit = (RACINE / "outils" / "application.gabarit.html").read_text(encoding="utf-8")
    charge = json.dumps(donnees(table, exemple, prive), ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    return gabarit.replace("/*__DONNEES__*/null", charge)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--correspondance", type=pathlib.Path, default=RACINE / "correspondance.exemple.yaml")
    ap.add_argument("--sortie", type=pathlib.Path, default=RACINE / "application.html")
    args = ap.parse_args()
    page = fabriquer(args.correspondance)
    args.sortie.parent.mkdir(parents=True, exist_ok=True)
    args.sortie.write_text(page, encoding="utf-8")
    print(f"{args.sortie} : {len(page.encode('utf-8')) // 1024} Ko")
    return 0


if __name__ == "__main__":
    sys.exit(main())
