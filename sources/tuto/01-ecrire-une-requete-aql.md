# Tutoriel : écrire soi-même une requête AQL (QRadar)

Objectif : savoir construire une requête à partir d'une question, sans partir d'un modèle.
Les noms entre guillemets doubles sont des exemples de propriétés ; les tiens sont dans [CHAMPS.md](../CHAMPS.md).

## 1. Le squelette

Une requête AQL se lit dans cet ordre, et s'écrit dans cet ordre :

```sql
SELECT   ce que je veux voir (colonnes)
FROM     events ou flows
WHERE    quelles lignes je garde (filtres)
GROUP BY comment je regroupe (si je compte)
HAVING   quel groupe je garde (filtre sur un comptage)
ORDER BY dans quel ordre
LIMIT    combien de lignes
LAST     sur quelle période
```

Seuls `SELECT` et `FROM` sont obligatoires. Sans période, QRadar ne regarde que les cinq dernières minutes :
c'est la première cause de « ça ne renvoie rien ».

## 2. FROM : événements ou flux

- `FROM events` : les journaux envoyés par les équipements (WAF, pare-feu, Windows, proxy...). Neuf fois sur dix.
- `FROM flows` : les conversations réseau vues par les sondes (qui parle à qui, combien d'octets). Pas de contenu.

## 3. SELECT : choisir les colonnes

Trois sortes de colonnes :

| Sorte | Exemple | Remarque |
|---|---|---|
| Champ standard | `sourceip`, `destinationip`, `destinationport`, `username`, `starttime` | identique sur tous les QRadar, sans guillemets |
| Fonction de traduction | `QIDNAME(qid)`, `LOGSOURCENAME(logsourceid)`, `CATEGORYNAME(category)` | transforme un numéro interne en nom lisible |
| Propriété personnalisée | `{{cp.http_host}}`, `{{cp.waf_action}}` | extraite par le parsing, toujours entre guillemets doubles |

`AS` renomme une colonne : `QIDNAME(qid) AS evenement`. Pour une date lisible :
`DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure`.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, QIDNAME(qid) AS evenement, {{cp.http_host}} AS application
FROM events
LIMIT 20
LAST 15 MINUTES
```

## 4. WHERE : filtrer

| Besoin | Écriture |
|---|---|
| Égalité | `sourceip = '192.0.2.10'` |
| Différent | `{{cp.waf_action}} <> '{{val.waf_passif}}'` |
| Liste de valeurs | `destinationport IN (80, 443)` |
| Contient (sans tenir compte de la casse) | `{{cp.http_uri}} ILIKE '%login%'` |
| Commence par, finit par | `ILIKE 'admin%'`, `ILIKE '%.php'` |
| Vide ou non | `username IS NULL`, `username IS NOT NULL` |
| Plage d'adresses | `INCIDR('10.0.0.0/8', sourceip)` |
| Dans un jeu de référence | `REFERENCESETCONTAINS('{{rs.ip_menace}}', sourceip)` |
| Combinaison | `AND`, `OR`, `NOT (...)`, avec des parenthèses dès qu'on mélange `AND` et `OR` |

Les textes sont entre guillemets **simples**, les propriétés personnalisées entre guillemets **doubles**.
Inverser les deux est l'erreur la plus fréquente.

Toujours commencer le `WHERE` par la source, pour que QRadar n'ait pas à lire tous les journaux :

```sql
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.pf_type}}'      -- par type d'équipement
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'   -- par groupe de sources
WHERE LOGSOURCENAME(logsourceid) ILIKE '%nom%'              -- une source précise
```

## 5. La période

| Écriture | Usage |
|---|---|
| `LAST 15 MINUTES`, `LAST 24 HOURS`, `LAST 7 DAYS` | glissant, pour explorer |
| `START '2026-01-15 08:00' STOP '2026-01-15 10:00'` | créneau exact d'un incident |

La période se place en dernier. Plus elle est longue, plus la recherche est lente : commencer court, élargir ensuite.

## 6. Compter : GROUP BY et les agrégats

Dès qu'on veut « combien » ou « les plus actifs », on regroupe.

| Agrégat | Sens |
|---|---|
| `SUM(eventcount)` | nombre réel d'événements (QRadar regroupe les événements identiques, `COUNT(*)` les sous-estime) |
| `COUNT(*)` | nombre de lignes |
| `UNIQUECOUNT(x)` | nombre de valeurs différentes de x |
| `MIN(starttime)`, `MAX(starttime)` | premier et dernier |
| `AVG(x)`, `SUM(x)` | moyenne, total |

Règle : toute colonne du `SELECT` qui n'est pas un agrégat doit être dans le `GROUP BY`.

```sql
SELECT sourceip, SUM(eventcount) AS nb, UNIQUECOUNT({{cp.http_uri}}) AS nb_uri
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
GROUP BY sourceip
ORDER BY nb DESC
LIMIT 20
LAST 24 HOURS
```

`HAVING` filtre après le comptage (« seulement ceux qui dépassent 100 ») :

```sql
GROUP BY sourceip
HAVING UNIQUECOUNT({{cp.http_uri}}) > 100
```

Pour une courbe dans le temps, on regroupe sur une date tronquée :

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH') AS heure, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
GROUP BY DATEFORMAT(starttime,'yyyy-MM-dd HH')
ORDER BY heure
LAST 3 DAYS
```

## 7. La méthode en cinq étapes

Exemple : « des requêtes arrivent-elles sur nos applications sans passer par le bon nom d'hôte ? »

**Étape 1, regarder ce qui existe.** Vingt lignes brutes de la source, pour voir les champs remplis.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, QIDNAME(qid) AS evenement,
       {{cp.http_host}} AS hote_demande, {{cp.waf_politique}} AS politique, {{cp.waf_action}} AS action
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
LIMIT 20
LAST 15 MINUTES
```

**Étape 2, poser le filtre qui traduit la question.** Ici : le nom demandé n'est pas dans la liste des noms protégés.

```sql
  AND NOT REFERENCESETCONTAINS('{{rs.waf_hotes_proteges}}', {{cp.http_host}})
```

**Étape 3, compter pour voir l'ampleur.** On regroupe par nom demandé.

```sql
SELECT {{cp.http_host}} AS hote_demande, {{cp.waf_action}} AS action, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_adresses
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND NOT REFERENCESETCONTAINS('{{rs.waf_hotes_proteges}}', {{cp.http_host}})
GROUP BY {{cp.http_host}}, {{cp.waf_action}}
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

**Étape 4, zoomer sur une ligne du résultat.** On reprend la requête de l'étape 1 avec un filtre de plus
(`AND {{cp.http_host}} = '<valeur vue>'`) et un `ORDER BY starttime`.

**Étape 5, recouper avec une autre source.** Même adresse, même créneau, sur le serveur web : la requête
est-elle arrivée et qu'a répondu le serveur ?

Ce va-et-vient (lignes brutes, filtre, comptage, zoom, recoupement) sert pour toutes les investigations.

## 8. Fonctions utiles

| Fonction | Rôle |
|---|---|
| `QIDNAME(qid)` | nom de l'événement |
| `CATEGORYNAME(category)` | catégorie de l'événement |
| `LOGSOURCENAME(logsourceid)` | nom de la source de journaux |
| `LOGSOURCETYPENAME(devicetype)` | type d'équipement |
| `LOGSOURCEGROUPNAME(devicegrouplist)` | groupe de sources |
| `RULENAME(creeventlist)` | règles déclenchées par l'événement |
| `INOFFENSE(n)` | l'événement appartient à l'offense n |
| `NETWORKNAME(sourceip)` | réseau déclaré dans la hiérarchie |
| `ASSETHOSTNAME(sourceip)` | nom de la machine connue |
| `PROTOCOLNAME(protocolid)`, `APPLICATIONNAME(applicationid)` | protocole, application (flux) |
| `UTF8(payload)` | le journal brut, pour chercher ce que le parsing n'a pas extrait |
| `STRLEN(x)`, `LOWER(x)`, `SUBSTRING(x, debut, longueur)` | manipuler du texte |

## 9. Quand ça ne marche pas

| Symptôme | Cause probable |
|---|---|
| Aucun résultat | pas de période (cinq minutes par défaut), nom de propriété faux, casse d'une valeur (`=` est strict, `ILIKE` ne l'est pas) |
| Erreur sur un nom | propriété entre guillemets simples au lieu de doubles, ou nom qui n'existe pas sur cette instance |
| Erreur de regroupement | une colonne du `SELECT` manque dans le `GROUP BY` |
| Recherche interminable | période trop longue, pas de filtre sur la source, recherche dans `UTF8(payload)` |
| Comptage trop bas | `COUNT(*)` au lieu de `SUM(eventcount)` |

Pour savoir quelles propriétés existent : ouvrir un événement dans l'activité des journaux, toutes ses
propriétés y sont listées avec leur nom exact.
