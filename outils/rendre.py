#!/usr/bin/env python3
"""Rend les requêtes du dépôt prêtes à coller, en remplaçant les noms neutres par ceux d'un environnement.

  python3 outils/rendre.py                                   # avec correspondance.exemple.yaml, vers rendu/
  python3 outils/rendre.py --correspondance /chemin/prive/correspondance.locale.yaml
  python3 outils/rendre.py --correspondance ... --sortie /chemin/prive/rendu
  python3 outils/rendre.py --liste                           # identifiants et titres de toutes les requêtes
  python3 outils/rendre.py --id WAF-07 --correspondance ...  # affiche une seule requête, prête à coller

Règles de remplacement :
  {{cp.nom}}   propriété personnalisée QRadar  -> "Nom réel" (entre guillemets doubles)
  {{val.nom}}, {{ls.nom}}, {{rs.nom}}, {{idx.nom}}, {{f.nom}} -> valeur telle quelle
Les variables de travail (<ip>, <hote>, <utilisateur>...) ne sont pas touchées : elles se remplacent à la main.
Le fichier de correspondance réel et le dossier de sortie ne doivent jamais être ajoutés au dépôt.
"""
import argparse
import pathlib
import re
import sys

RACINE = pathlib.Path(__file__).resolve().parent.parent
MOTIF = re.compile(r"\{\{([a-z]+)\.([a-z0-9_]+)\}\}")
DOSSIERS = ("aql", "elk")


def lire_correspondance(chemin: pathlib.Path) -> dict:
    table = {}
    for n, ligne in enumerate(chemin.read_text(encoding="utf-8").splitlines(), 1):
        ligne = ligne.strip()
        if not ligne or ligne.startswith("#"):
            continue
        if ":" not in ligne:
            sys.exit(f"{chemin}:{n} : ligne sans « : »")
        cle, valeur = ligne.split(":", 1)
        table[cle.strip()] = valeur.strip()
    return table


def rendre(texte: str, table: dict, manquants: set) -> str:
    def remplace(m):
        cle = f"{m.group(1)}.{m.group(2)}"
        if cle not in table:
            manquants.add(cle)
            return m.group(0)
        return f'"{table[cle]}"' if m.group(1) == "cp" else table[cle]
    return MOTIF.sub(remplace, texte)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--correspondance", type=pathlib.Path, default=RACINE / "correspondance.exemple.yaml")
    ap.add_argument("--sortie", type=pathlib.Path, default=RACINE / "rendu")
    ap.add_argument("--liste", action="store_true", help="liste les identifiants et les titres")
    ap.add_argument("--id", help="affiche une seule requête rendue (par exemple WAF-07)")
    args = ap.parse_args()
    table = lire_correspondance(args.correspondance)
    if args.liste or args.id:
        trouve = False
        for d in DOSSIERS:
            for f in sorted((RACINE / d).glob("*.md")):
                for section in re.split(r"(?m)^(?=### )", f.read_text(encoding="utf-8"))[1:]:
                    titre = section.splitlines()[0][4:]
                    if args.liste:
                        print(f"{titre}    [{d}/{f.name}]")
                    elif titre.split(" ")[0].lower() == args.id.lower():
                        print(rendre("### " + titre + section[len(titre) + 4:], table, set()).rstrip())
                        trouve = True
        if args.id and not trouve:
            sys.exit(f"requête inconnue : {args.id} (voir --liste)")
        return 0
    manquants, n = set(), 0
    for d in DOSSIERS:
        for f in sorted((RACINE / d).glob("*.md")):
            cible = args.sortie / d / f.name
            cible.parent.mkdir(parents=True, exist_ok=True)
            cible.write_text(rendre(f.read_text(encoding="utf-8"), table, manquants), encoding="utf-8")
            n += 1
    print(f"{n} fichier(s) rendu(s) dans {args.sortie}")
    if manquants:
        print("clés absentes de la correspondance (laissées telles quelles) :", ", ".join(sorted(manquants)))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
