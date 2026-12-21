#!/usr/bin/env python3
"""Fabrique les requêtes lisibles à partir des sources à clés neutres.

  python3 outils/rendre.py
      # reconstruit requetes/ et INDEX.md avec les noms d'exemple (ce que le dépôt publie)
  python3 outils/rendre.py --correspondance /chemin/prive/correspondance.locale.yaml --sortie /chemin/prive/requetes
      # même chose avec les noms réels d'un environnement, dans un dossier privé
  python3 outils/rendre.py --liste
      # identifiants et titres de toutes les requêtes
  python3 outils/rendre.py --id QF-01 [--correspondance ...]
      # affiche une seule requête, prête à coller

Règles de remplacement :
  {{cp.nom}}   propriété personnalisée QRadar  -> "Nom" (entre guillemets doubles)
  {{val.nom}}, {{ls.nom}}, {{rs.nom}}, {{idx.nom}}, {{f.nom}} -> valeur telle quelle
Chaque requête reçoit une ligne « À modifier » : les variables entre chevrons, la période, les seuils.
Le fichier de correspondance réel et son dossier de sortie ne doivent jamais être ajoutés au dépôt.
"""
import argparse
import pathlib
import re
import sys

RACINE = pathlib.Path(__file__).resolve().parent.parent
MOTIF = re.compile(r"\{\{([a-z]+)\.([a-z0-9_]+)\}\}")
BLOC = re.compile(r"```(sql|kql|esql|json)\n(.*?)```", re.S)
VARIABLE = re.compile(r"<[a-zà-ÿ][^<>\n=]{1,40}>")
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


def a_modifier(bloc: str) -> str:
    """Ligne qui dit quoi changer dans une requête avant de la lancer."""
    points = []
    for v in dict.fromkeys(VARIABLE.findall(bloc)):
        points.append(f"`{v}`")
    if "START '" in bloc:
        points.append("le créneau (`START '…' STOP '…'`)")
    else:
        m = re.search(r"\bLAST \d+ (?:MINUTES|HOURS|DAYS)\b", bloc)
        if m:
            points.append(f"la période (`{m.group(0)}`)")
        elif re.search(r'"gte": "now-[^"]+"', bloc):
            points.append("la période (`now-…`)")
    if re.search(r"\bHAVING\b|\| WHERE nb|bucket_selector", bloc):
        points.append("le seuil")
    return "**À modifier :** " + (", ".join(points) if points else "rien, sauf la période dans l'interface") + "\n\n"


def habiller(texte: str) -> str:
    return BLOC.sub(lambda m: a_modifier(m.group(2)) + m.group(0), texte)


def sections(texte: str):
    for section in re.split(r"(?m)^(?=### )", texte)[1:]:
        titre = section.splitlines()[0][4:].strip()
        corps = re.split(r"(?m)^## ", section)[0]
        yield titre, corps


def ancre(titre: str) -> str:
    a = re.sub(r"[^\w\- ]", "", titre.lower(), flags=re.UNICODE)
    return a.replace(" ", "-")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--correspondance", type=pathlib.Path, default=RACINE / "correspondance.exemple.yaml")
    ap.add_argument("--sortie", type=pathlib.Path, default=RACINE / "requetes")
    ap.add_argument("--liste", action="store_true", help="liste les identifiants et les titres")
    ap.add_argument("--id", help="affiche une seule requête rendue (par exemple QF-01)")
    args = ap.parse_args()
    table = lire_correspondance(args.correspondance)
    sources = [(d, f) for d in DOSSIERS for f in sorted((RACINE / "sources" / d).glob("*.md"))]
    sources.sort(key=lambda df: (0 if "questions-frequentes" in df[1].name else 1))  # les questions directes en tête

    if args.liste or args.id:
        trouve = False
        for d, f in sources:
            for titre, corps in sections(f.read_text(encoding="utf-8")):
                if args.liste:
                    print(f"{titre}    [{d}/{f.name}]")
                elif titre.split(" ")[0].lower() == args.id.lower():
                    print(habiller(rendre(corps, table, set())).rstrip())
                    trouve = True
        if args.id and not trouve:
            sys.exit(f"requête inconnue : {args.id} (voir --liste)")
        return 0

    manquants, total = set(), 0
    index = ["# Index des requêtes", "",
             "Chercher sa question dans la page (Ctrl+F), cliquer, copier la requête, changer ce qu'indique la ligne « À modifier ».", ""]
    for d, f in sources:
        texte = f.read_text(encoding="utf-8")
        cible = args.sortie / d / f.name
        cible.parent.mkdir(parents=True, exist_ok=True)
        cible.write_text(habiller(rendre(texte, table, manquants)), encoding="utf-8")
        index += [f"## {texte.splitlines()[0].lstrip('# ').strip()}", ""]
        for titre, _ in sections(texte):
            ident, _, question = titre.partition(" ")
            index.append(f"- [{question}]({args.sortie.name}/{d}/{f.name}#{ancre(titre)}) `{ident}`")
            total += 1
        index.append("")
    cibles = {}
    for d, f in sources:
        for titre, _ in sections(f.read_text(encoding="utf-8")):
            cibles[titre.split(" ")[0]] = (titre, f"{args.sortie.name}/{d}/{f.name}#{ancre(titre)}")

    def lier(texte: str) -> str:
        def lien(m):
            if m.group(1) not in cibles:
                manquants.add("lien " + m.group(1))
                return m.group(0)
            titre, chemin = cibles[m.group(1)]
            return f"[{titre}](../{chemin})"
        return re.sub(r"\[\[([A-Z0-9-]+)\]\]", lien, texte)

    extras = []
    for dossier, intitule in (("parcours", "Parcours d'investigation : quoi lancer, dans quel ordre"),
                              ("tuto", "Tutoriels : écrire soi-même une requête")):
        for f in sorted((RACINE / "sources" / dossier).glob("*.md")):
            texte = f.read_text(encoding="utf-8")
            cible = args.sortie.parent / dossier / f.name
            cible.parent.mkdir(parents=True, exist_ok=True)
            cible.write_text(lier(rendre(texte, table, manquants)), encoding="utf-8")
            if dossier == "parcours":
                for t in re.findall(r"(?m)^## (.+)$", texte):
                    extras.append((intitule, f"- [{t}]({dossier}/{f.name}#{ancre(t)})"))
            else:
                extras.append((intitule, f"- [{texte.splitlines()[0].lstrip('# ').strip()}]({dossier}/{f.name})"))
    tete, vu = [], None
    for intitule, ligne in extras:
        if intitule != vu:
            tete += ["", f"## {intitule}", ""]
            vu = intitule
        tete.append(ligne)
    index = index[:4] + tete[1:] + [""] + index[4:]
    (args.sortie.parent / "INDEX.md").write_text("\n".join(index), encoding="utf-8")
    familles = {"cp": "Propriétés QRadar (entre guillemets doubles dans les requêtes)", "val": "Valeurs propres au parsing",
                "ls": "Types et groupes de sources de journaux", "rs": "Jeux de référence",
                "idx": "Motifs d'index Elasticsearch", "f": "Champs Elasticsearch"}
    exemple = lire_correspondance(RACINE / "correspondance.exemple.yaml")
    prive = args.correspondance.resolve() != (RACINE / "correspondance.exemple.yaml").resolve()
    if prive:
        champs = ["# Mes noms de champs : correspondance avec le dépôt public", "",
                  "Colonne de gauche : le nom qu'on lit dans le dépôt public. Colonne du milieu : le nom à utiliser ici.",
                  "« à vérifier » : le nom est resté celui de l'exemple, il n'a pas encore été confirmé sur l'instance.", ""]
    else:
        champs = ["# Noms utilisés dans les requêtes", "",
                  "Ces noms sont des exemples : chaque environnement a les siens. Si une requête ne renvoie rien ou signale",
                  "un champ inconnu, remplacer le nom de la première colonne par celui de son SIEM.", ""]
    for prefixe, titre in familles.items():
        champs += [f"## {titre}", ""]
        if prive:
            champs += ["| Nom dans le dépôt public | Mon nom réel | État |", "|---|---|---|"]
            champs += [f"| `{exemple.get(k, '?')}` | **`{v}`** | {'à vérifier' if exemple.get(k) == v else 'relevé'} |"
                       for k, v in table.items() if k.split(".")[0] == prefixe]
        else:
            champs += ["| Nom dans les requêtes | Clé dans les sources |", "|---|---|"]
            champs += [f"| `{v}` | `{k}` |" for k, v in table.items() if k.split(".")[0] == prefixe]
        champs.append("")
    (args.sortie.parent / "CHAMPS.md").write_text("\n".join(champs), encoding="utf-8")
    print(f"{total} requêtes dans {args.sortie}, index : {args.sortie.parent / 'INDEX.md'}")
    if manquants:
        print("clés absentes de la correspondance (laissées telles quelles) :", ", ".join(sorted(manquants)))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
