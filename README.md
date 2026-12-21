# Requêtes SIEM : QRadar (AQL) et Elastic (KQL, ES|QL, DSL)

Bibliothèque de requêtes d'investigation et de contrôle pour un centre opérationnel de sécurité.
Elle couvre la collecte, le pare-feu applicatif, l'anti-DDoS, le DNS, l'authentification et l'annuaire,
le DHCP, la détection d'intrusion, le pare-feu, le proxy, le serveur web, les offenses et la chasse.

## Le principe : des noms neutres

Chaque environnement nomme à sa façon ses propriétés extraites, ses groupes de sources, ses jeux de référence
et ses index. Ce dépôt n'en contient aucun. Les requêtes utilisent des clés neutres entre doubles accolades :

| Clé | Ce qu'elle désigne | Rendu |
|---|---|---|
| `{{cp.nom}}` | propriété personnalisée QRadar | `"Nom réel"` entre guillemets doubles |
| `{{val.nom}}` | valeur propre au parsing (par exemple le code du mode bloquant) | valeur telle quelle |
| `{{ls.nom}}` | type ou groupe de sources de journaux | valeur telle quelle |
| `{{rs.nom}}` | jeu de référence | valeur telle quelle |
| `{{idx.nom}}` | motif d'index Elasticsearch | valeur telle quelle |
| `{{f.nom}}` | champ Elasticsearch | valeur telle quelle |

Les champs standards de QRadar (`sourceip`, `username`, `qid`, `starttime`...) et ses fonctions
(`LOGSOURCENAME`, `QIDNAME`, `REFERENCESETCONTAINS`...) sont écrits tels quels : ils sont les mêmes partout.

Les variables de travail sont entre chevrons (`<ip>`, `<hote>`, `<utilisateur>`) et se remplacent à la main
au moment de lancer la requête.

## Utilisation

1. Copier `correspondance.exemple.yaml` **en dehors du dépôt** et y mettre les noms réels de l'environnement.
2. Produire les requêtes prêtes à coller :

```bash
python3 outils/rendre.py --correspondance /chemin/prive/correspondance.locale.yaml --sortie /chemin/prive/rendu
```

3. Au quotidien, retrouver et afficher une seule requête :

```bash
python3 outils/rendre.py --liste | grep -i dns
python3 outils/rendre.py --id DNS-03 --correspondance /chemin/prive/correspondance.locale.yaml
```

Sans option, `rendre.py` utilise le fichier d'exemple et écrit dans `rendu/` (dossier ignoré par git) :
les requêtes sont alors lisibles, avec des noms fictifs.

## Contenu

| Fichier | Domaine | Requêtes |
|---|---|---|
| `aql/00-bases.md` | gabarits AQL | BASE-01 à 10 |
| `aql/01-sante-collecte.md` | santé de la collecte | COL-01 à 08 |
| `aql/02-waf.md` | pare-feu applicatif | WAF-01 à 15 |
| `aql/03-anti-ddos-dns.md` | anti-DDoS, DNS | DDOS-01 à 06, DNS-01 à 07 |
| `aql/04-authentification-annuaire.md` | Windows, annuaire | AUTH-01 à 15 |
| `aql/05-dhcp-ids.md` | DHCP, détection d'intrusion | DHCP-01 à 06, IDS-01 à 07 |
| `aql/06-pare-feu-proxy-web.md` | pare-feu, proxy, serveur web | PF-01 à 09, PROXY-01 à 04, WEB-01 à 06 |
| `aql/07-offenses-regles-chasse.md` | offenses, règles, chasse | OFF-01 à 08, CHA-01 à 06 |
| `elk/00-bases-kql.md` | filtres Kibana | KQL-01 à 23 |
| `elk/01-agregations-esql.md` | agrégations ES\|QL | ESQL-01 à 18 |
| `elk/02-agregations-dsl.md` | agrégations DSL | DSL-01 à 07 |

## État et limites

- Les requêtes sont écrites à partir de la syntaxe documentée des deux produits. Elles sont à valider sur
  l'instance visée avant de s'y fier : les fonctions disponibles et les noms de catégories varient selon les versions.
- Les seuils (`> 10`, `> 100`...) sont des points de départ à ajuster au volume de l'environnement.
- Une requête sur la charge utile brute (`UTF8(payload)`) est coûteuse : toujours borner par un type de source
  et une fenêtre courte.
- Une recherche qui ne renvoie rien ne prouve rien tant que la collecte n'a pas été vérifiée (`COL-01`).

## Règles de contribution

- Aucun nom d'organisation, d'application, de serveur, de compte ni d'adresse réelle.
- Aucun nom de propriété, de groupe, de jeu de référence ou d'index propre à un environnement : uniquement des clés.
- Toute nouvelle clé est ajoutée à `correspondance.exemple.yaml` avec une valeur fictive.
- Avant chaque commit : `python3 outils/verifier.py` (ajouter `--interdits` avec une liste privée de termes à proscrire).
