#!/usr/bin/env python3
"""Contrôle du dépôt avant tout commit ou envoi.

  python3 outils/verifier.py
  python3 outils/verifier.py --interdits /chemin/prive/termes-interdits.txt

Vérifie :
  1. chaque clé {{type.nom}} utilisée existe dans correspondance.exemple.yaml, et inversement ;
  2. aucune requête AQL ne contient un nom de propriété écrit en dur entre guillemets doubles
     (seuls les alias après AS sont admis) : les propriétés passent par {{cp.nom}} ;
  3. aucun identifiant de requête en double ;
  4. aucune adresse IP publique, aucune adresse e-mail ;
  5. requetes/, INDEX.md et application.html sont à jour par rapport aux sources
     (relancer outils/rendre.py et outils/application.py sinon) ;
  6. avec --interdits : aucun des termes de la liste privée (une expression par ligne, insensible à la casse)
     n'apparaît dans les fichiers suivis. Cette liste contient par nature des termes identifiants :
     elle reste hors du dépôt.
Code de sortie 0 si tout est propre, 1 sinon.
"""
import argparse
import ipaddress
import pathlib
import re
import sys

RACINE = pathlib.Path(__file__).resolve().parent.parent
CLE = re.compile(r"\{\{([a-z]+\.[a-z0-9_]+)\}\}")
BLOC = re.compile(r"```(sql|aql|kql|esql|json)\n(.*?)```", re.S)
TITRE = re.compile(r"^### ([A-Z0-9]+(?:-[A-Z]+)?-[0-9]+[a-z]?) ", re.M)
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")


def fichiers():
    for f in sorted(RACINE.rglob("*")):
        if f.is_file() and ".git" not in f.parts and "rendu" not in f.parts and f.suffix in (".md", ".yaml", ".py", ".txt", ".html", ""):
            yield f


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--interdits", type=pathlib.Path)
    args = ap.parse_args()
    pb = []
    definies = set()
    for ligne in (RACINE / "correspondance.exemple.yaml").read_text(encoding="utf-8").splitlines():
        if ligne.strip() and not ligne.startswith("#") and ":" in ligne:
            definies.add(ligne.split(":", 1)[0].strip())
    utilisees, ids, nb = set(), {}, 0
    for d in ("aql", "elk"):
        for f in sorted((RACINE / "sources" / d).glob("*.md")):
            texte = f.read_text(encoding="utf-8")
            utilisees |= set(CLE.findall(texte))
            for i in TITRE.findall(texte):
                if i in ids:
                    pb.append(f"identifiant {i} en double : {ids[i]} et {f.name}")
                ids[i] = f.name
            for lang, bloc in BLOC.findall(texte):
                nb += 1
                if d == "aql":
                    sans_alias = re.sub(r'(?i)\bAS\s+"[^"]*"', "", bloc)
                    sans_cles = CLE.sub("", sans_alias)
                    for dur in re.findall(r'"[^"\n]+"', sans_cles):
                        pb.append(f"{f.name} : propriété en dur {dur} (utiliser une clé {{{{cp.nom}}}})")
    for d in ("tuto", "parcours"):
        for f in sorted((RACINE / "sources" / d).glob("*.md")):
            utilisees |= set(CLE.findall(f.read_text(encoding="utf-8")))
    for c in sorted(utilisees - definies):
        pb.append(f"clé utilisée mais absente de correspondance.exemple.yaml : {c}")
    for c in sorted(definies - utilisees):
        pb.append(f"clé définie mais jamais utilisée : {c}")
    import subprocess, tempfile
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, str(RACINE / "outils" / "rendre.py"), "--sortie", str(pathlib.Path(tmp) / "requetes")],
                       check=True, capture_output=True)
        for g in sorted(pathlib.Path(tmp).rglob("*.md")):
            rel = g.relative_to(tmp)
            actuel = RACINE / rel
            if not actuel.exists() or actuel.read_text(encoding="utf-8") != g.read_text(encoding="utf-8"):
                pb.append(f"{rel} n'est pas à jour : relancer python3 outils/rendre.py")
    sys.path.insert(0, str(RACINE / "outils"))
    import application
    page = RACINE / "application.html"
    if not page.exists() or page.read_text(encoding="utf-8") != application.fabriquer(RACINE / "correspondance.exemple.yaml"):
        pb.append("application.html n'est pas à jour : relancer python3 outils/application.py")
    interdits = []
    if args.interdits:
        interdits = [l.strip().lower() for l in args.interdits.read_text(encoding="utf-8").splitlines()
                     if l.strip() and not l.startswith("#")]
    for f in fichiers():
        texte = f.read_text(encoding="utf-8", errors="replace")
        rel = f.relative_to(RACINE)
        for ip in set(IP.findall(texte)):
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            documentaire = any(a in ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"))
            if not (a.is_private or a.is_loopback or a.is_unspecified or documentaire):
                pb.append(f"{rel} : adresse IP publique {ip}")
        for m in set(MAIL.findall(texte)):
            if not m.endswith(("example.org", "example.com", "exemple.fr")):
                pb.append(f"{rel} : adresse e-mail {m}")
        bas = texte.lower()
        for t in interdits:
            if t in bas:
                pb.append(f"{rel} : terme interdit présent ({t[:3]}…, {bas.count(t)} fois)")
    print(f"{len(ids)} requêtes identifiées, {nb} blocs de code, {len(utilisees)} clés utilisées, "
          f"{len(interdits)} termes interdits contrôlés")
    for p in pb:
        print("  PROBLÈME :", p)
    print("OK" if not pb else f"{len(pb)} problème(s)")
    return 1 if pb else 0


if __name__ == "__main__":
    sys.exit(main())
