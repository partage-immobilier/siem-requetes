# Requêtes SIEM : QRadar (AQL) et Elastic (KQL, ES|QL, DSL)

314 requêtes prêtes à copier, en trois parties :

- **Questions** : la demande telle qu'on la reçoit (« le WAF a-t-il bloqué cette adresse », « le proxy a-t-il bloqué cet utilisateur »).
- **Investigation** : par équipement et par protocole (pare-feu, DNS, VPN, Kerberos, NTLM, LDAP, Samba, SSH, bureau à distance, RADIUS, commutateurs, flux).
- **Détections** : des fiches au format des bibliothèques publiques de détection, avec la technique MITRE ATT&CK,
  les sources nécessaires et les faux positifs connus, à lancer en recherche planifiée ou à transformer en règle.

## L'application : tout dans une page

**`application.html`** réunit la bibliothèque, les parcours, les tutoriels et un **constructeur de requête AQL**
dans un seul fichier, sans installation ni connexion : le télécharger (bouton « Download raw file » sur sa page
GitHub) et l'ouvrir dans un navigateur.

- **Requêtes** : chercher sa question, saisir l'adresse, le compte et le créneau dans le bandeau, copier.
- **Parcours** : une alerte de bout en bout, chaque étape dépliée avec sa requête déjà remplie.
- **Constructeur AQL** : quatre questions (où chercher, quels filtres, lister ou compter, quelle période), la requête s'écrit.
- **Mes champs** : écrire une fois les noms de son SIEM, toutes les requêtes et le constructeur les emploient.
  Ces noms restent dans le navigateur (stockage local), ils ne sont envoyés nulle part ; export et import par fichier.

## Par où entrer

| Ton besoin | Où aller |
|---|---|
| Une alerte à traiter de bout en bout (contournement du WAF, compte compromis, hameçonnage, poste suspect...) | **[Parcours d'investigation](parcours/parcours-d-investigation.md)** : les requêtes à lancer dans l'ordre, et la décision à la fin |
| Une question précise (« le proxy a-t-il bloqué cet utilisateur ? ») | **[INDEX.md](INDEX.md)**, recherche dans la page |
| Apprendre à écrire ses propres requêtes | **[Tutoriel AQL](tuto/01-ecrire-une-requete-aql.md)** et **[tutoriel Elastic](tuto/02-ecrire-une-requete-elastic.md)** |
| Une requête ne renvoie rien, un champ est inconnu | **[CHAMPS.md](CHAMPS.md)** |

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

| Partie | Domaine | Requêtes |
|---|---|---|
| Questions | WAF, proxy, pare-feu, comptes, adresses | QF |
| Investigation | gabarits, santé de la collecte | BASE, COL |
| Investigation | pare-feu applicatif, anti-DDoS, DNS | WAF, DDOS, DNS |
| Investigation | authentification et annuaire, postes Windows, partages | AUTH, POSTE, PART |
| Investigation | Kerberos, NTLM, LDAP, Samba, SSH, bureau à distance, RADIUS | KRB, NTLM, LDAP, SMB, SSH, RDP, RAD |
| Investigation | commutateurs, flux et autres protocoles | L2, NET |
| Investigation | DHCP, détection d'intrusion, pare-feu, proxy, serveur web | DHCP, IDS, PF, PROXY, WEB |
| Investigation | messagerie, accès distant, protection des postes, Linux, bases de données | MAIL, VPN, EDR, LINUX, BDD |
| Investigation | offenses, règles, chasse | OFF, CHA |
| Détections | identité et annuaire | DET-ID |
| Détections | réseau | DET-NET |
| Détections | Windows, Linux, web | DET-WIN, DET-LIN, DET-WEB |
| Elastic | filtres Kibana, ES\|QL, DSL | KQL, ESQL, DSL |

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

- `requetes/`, `parcours/`, `tuto/`, `INDEX.md`, `CHAMPS.md` : générés, ne pas les modifier à la main.
- `application.html` : généré par `python3 outils/application.py` à partir de `outils/application.gabarit.html` et des sources.
- `sources/` : les requêtes d'origine, écrites avec des clés neutres (`{{cp.nom}}`, `{{ls.nom}}`...) définies dans
  `correspondance.exemple.yaml`. Pour ajouter une requête : l'écrire dans `sources/`, puis `python3 outils/rendre.py` et `python3 outils/application.py`.
- Aucun nom d'organisation, d'application, de serveur, de compte ni d'adresse réelle ; aucun nom de champ propre
  à un environnement. Contrôle avant chaque commit : `python3 outils/verifier.py`.
