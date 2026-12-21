# Requêtes SIEM : QRadar (AQL) et Elastic (KQL, ES|QL, DSL)

217 requêtes d'investigation prêtes à copier, classées par question.

## Comment s'en servir

1. Ouvrir **[INDEX.md](INDEX.md)** et chercher sa question (Ctrl+F) : « le WAF a-t-il bloqué cette adresse »,
   « le proxy a-t-il bloqué cet utilisateur », « pourquoi ce compte est-il verrouillé »...
2. Copier la requête.
3. Changer ce qu'indique la ligne **À modifier** juste au-dessus : en général une adresse ou un nom entre
   chevrons (`<ip>`, `<utilisateur>`) et la période.
4. Lancer.

Exemple, « qu'est-ce que le WAF a bloqué pour cette adresse sur ce créneau ? » (`QF-01`) : on remplace `<ip>`
et les deux dates de la dernière ligne, rien d'autre.

## Si une requête ne renvoie rien

- **La période** : `LAST 24 HOURS` se remplace par `LAST 7 DAYS`, ou par un créneau exact
  `START '2026-01-15 08:00' STOP '2026-01-15 10:00'`.
- **Les noms de champs** : les noms entre guillemets doubles (`"WAF Action"`, `"HTTP Host"`) et les noms de
  sources (`'Web Proxy'`) sont des exemples. Chaque SIEM a les siens : la liste complète est dans
  **[CHAMPS.md](CHAMPS.md)**. Les champs sans guillemets (`sourceip`, `username`, `starttime`) sont standards.
- **La collecte** : une recherche vide ne prouve rien tant que la source envoie bien ses journaux (`COL-01`).

## Domaines couverts

| Domaine | Requêtes |
|---|---|
| Questions fréquentes (WAF, proxy, pare-feu, comptes, adresses) | QF-01 à 18 |
| Gabarits et santé de la collecte | BASE, COL |
| Pare-feu applicatif, anti-DDoS, DNS | WAF, DDOS, DNS |
| Authentification et annuaire, postes Windows, partages de fichiers | AUTH, POSTE, PART |
| DHCP, détection d'intrusion | DHCP, IDS |
| Pare-feu, proxy, serveur web | PF, PROXY, WEB |
| Messagerie, accès distant | MAIL, VPN |
| Protection des postes, Linux, bases de données | EDR, LINUX, BDD |
| Offenses, règles, chasse | OFF, CHA |
| Elastic : filtres Kibana, ES\|QL, DSL | KQL, ESQL, DSL |

## Adapter toute la bibliothèque à son SIEM en une fois

Pour ne pas remplacer les noms de champs à la main à chaque requête :

1. Copier `correspondance.exemple.yaml` **en dehors du dépôt** et y écrire ses vrais noms de champs, une ligne par nom.
2. Lancer :

```bash
python3 outils/rendre.py --correspondance /chemin/prive/correspondance.locale.yaml --sortie /chemin/prive/requetes
```

On obtient la même bibliothèque, index compris, avec ses propres noms : tout devient prêt à coller.
Une seule requête : `python3 outils/rendre.py --id QF-01 --correspondance /chemin/prive/correspondance.locale.yaml`.

## État et limites

- Requêtes écrites d'après la syntaxe documentée des deux produits, à valider sur l'instance visée : les fonctions
  et les noms de catégories varient selon les versions.
- Les seuils (`> 10`, `> 100`) sont des points de départ à ajuster.
- Une recherche dans la charge utile brute (`UTF8(payload)`) est coûteuse : fenêtre courte et type de source obligatoires.

## Organisation du dépôt et contribution

- `requetes/`, `INDEX.md`, `CHAMPS.md` : générés, ne pas les modifier à la main.
- `sources/` : les requêtes d'origine, écrites avec des clés neutres (`{{cp.nom}}`, `{{ls.nom}}`...) définies dans
  `correspondance.exemple.yaml`. Pour ajouter une requête : l'écrire dans `sources/`, puis `python3 outils/rendre.py`.
- Aucun nom d'organisation, d'application, de serveur, de compte ni d'adresse réelle ; aucun nom de champ propre
  à un environnement. Contrôle avant chaque commit : `python3 outils/verifier.py`.
