# AQL : pare-feu applicatif (WAF)

Vocabulaire neutre : une **politique** protège une application ; un **module** est une famille de contrôles ;
une **signature** est le contrôle qui s'est déclenché ; l'**action** dit si la requête a été seulement
signalée (mode passif) ou bloquée.

### WAF-01 Vue d'ensemble par politique et par action

Le tableau de bord de départ : qui déclenche, et est-ce bloqué.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT "WAF Policy" AS politique, "WAF Action" AS action, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
GROUP BY "WAF Policy", "WAF Action"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### WAF-02 Ce que le mode passif aurait bloqué

Base de toute décision de passage en mode bloquant.

**À modifier :** `<politique>`, la période (`LAST 30 DAYS`)

```sql
SELECT "WAF Module" AS module, "WAF Signature" AS signature, SUM(eventcount) AS nb,
       UNIQUECOUNT(sourceip) AS nb_sources, UNIQUECOUNT("HTTP URI") AS nb_uri
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND "WAF Policy" = '<politique>'
  AND "WAF Action" = 'detect'
GROUP BY "WAF Module", "WAF Signature"
ORDER BY nb DESC
LIMIT 100
LAST 30 DAYS
```

### WAF-03 Adresses les plus actives sur une politique

**À modifier :** `<politique>`, la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, SUM(eventcount) AS nb, UNIQUECOUNT("WAF Signature") AS nb_signatures, UNIQUECOUNT("HTTP URI") AS nb_uri,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND "WAF Policy" = '<politique>'
GROUP BY sourceip
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### WAF-04 URI les plus visées et par quelles signatures

Sépare le bruit de scanner (URI inexistantes) du faux positif (URI légitime de l'application).

**À modifier :** `<politique>`, la période (`LAST 7 DAYS`)

```sql
SELECT "HTTP URI" AS uri, "WAF Signature" AS signature, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND "WAF Policy" = '<politique>'
GROUP BY "HTTP URI", "WAF Signature"
ORDER BY nb DESC
LIMIT 100
LAST 7 DAYS
```

### WAF-05 Candidat faux positif : une signature, beaucoup d'utilisateurs différents

Une signature déclenchée par de très nombreuses adresses sur la même URI est rarement une attaque.

**À modifier :** `<politique>`, la période (`LAST 7 DAYS`), le seuil

```sql
SELECT "WAF Signature" AS signature, "HTTP URI" AS uri, UNIQUECOUNT(sourceip) AS nb_sources, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND "WAF Policy" = '<politique>'
GROUP BY "WAF Signature", "HTTP URI"
HAVING UNIQUECOUNT(sourceip) > 30
ORDER BY nb_sources DESC
LIMIT 50
LAST 7 DAYS
```

### WAF-06 Candidat scanner : une adresse, beaucoup de signatures

**À modifier :** la période (`LAST 24 HOURS`), le seuil

```sql
SELECT sourceip, UNIQUECOUNT("WAF Signature") AS nb_signatures, UNIQUECOUNT("WAF Policy") AS nb_politiques, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
GROUP BY sourceip
HAVING UNIQUECOUNT("WAF Signature") >= 5
ORDER BY nb_signatures DESC
LIMIT 50
LAST 24 HOURS
```

### WAF-07 Requêtes adressées à l'adresse IP et non au nom de l'application

Contournement classique : l'en-tête d'hôte ne figure pas dans la liste des noms protégés.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT "HTTP Host" AS hote_demande, "WAF Policy" AS politique, "WAF Action" AS action,
       SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND NOT REFERENCESETCONTAINS('WAF_Protected_Hosts', "HTTP Host")
GROUP BY "HTTP Host", "WAF Policy", "WAF Action"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### WAF-08 Contrôle de la liste des noms protégés

Noms d'hôte vus par le WAF, avec leur présence ou non dans le jeu de référence. Sert à compléter la liste.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT "HTTP Host" AS hote_demande, REFERENCESETCONTAINS('WAF_Protected_Hosts', "HTTP Host") AS dans_liste,
       SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
GROUP BY "HTTP Host"
ORDER BY nb DESC
LIMIT 200
LAST 7 DAYS
```

### WAF-09 Adresse réelle du client derrière un relais

Quand un relais ou un réseau de diffusion masque l'adresse, `sourceip` est celle du relais.

**À modifier :** `<politique>`, la période (`LAST 24 HOURS`)

```sql
SELECT "Client IP" AS client_reel, sourceip AS relais, SUM(eventcount) AS nb, UNIQUECOUNT("WAF Signature") AS nb_signatures
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND "WAF Policy" = '<politique>'
  AND "Client IP" IS NOT NULL
GROUP BY "Client IP", sourceip
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### WAF-10 Le WAF a-t-il vu cette requête ? (levée de doute)

Après la découverte d'une faille : chercher la trace de l'URI vulnérable, quel que soit le résultat.

**À modifier :** `<chemin vulnerable>`, la période (`LAST 30 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, "HTTP Method" AS methode, "HTTP URI" AS uri,
       "WAF Module" AS module, "WAF Signature" AS signature, "WAF Action" AS action
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND "HTTP URI" ILIKE '%<chemin vulnerable>%'
ORDER BY starttime
LIMIT 500
LAST 30 DAYS
```

Lecture : aucune ligne signifie que le WAF n'a rien signalé (contrôle désactivé, ou requête jugée normale) ;
des lignes en mode passif signifient « vu et transmis » ; des lignes en mode bloquant, « arrêté ».

### WAF-11 Recoupement avec le serveur web derrière le WAF

La requête signalée est-elle arrivée jusqu'au serveur, et avec quel code de réponse.

**À modifier :** `<chemin>`, `<ip>`, la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCETYPENAME(devicetype) AS type_source,
       sourceip, "HTTP URI" AS uri, "HTTP Status" AS code, "WAF Action" AS action
FROM events
WHERE (LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF' OR LOGSOURCETYPENAME(devicetype) = 'Apache HTTP Server')
  AND "HTTP URI" ILIKE '%<chemin>%'
  AND sourceip = '<ip>'
ORDER BY starttime
LIMIT 500
LAST 24 HOURS
```

### WAF-12 Évolution d'une signature dans le temps

Avant et après un réglage : la courbe doit tomber.

**À modifier :** `<identifiant de signature>`, la période (`LAST 30 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd') AS jour, "WAF Action" AS action, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND "WAF Signature ID" = '<identifiant de signature>'
GROUP BY DATEFORMAT(starttime,'yyyy-MM-dd'), "WAF Action"
ORDER BY jour
LAST 30 DAYS
```

### WAF-13 Agents utilisateurs d'outils connus

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT "HTTP User Agent" AS agent, UNIQUECOUNT(sourceip) AS nb_sources, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND REFERENCESETCONTAINS('Suspicious_User_Agents', "HTTP User Agent")
GROUP BY "HTTP User Agent"
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### WAF-14 Politiques encore en mode passif

Inventaire : les politiques qui n'ont émis aucun blocage sur la période.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT "WAF Policy" AS politique,
       SUM(CASE WHEN "WAF Action" = 'block' THEN eventcount ELSE 0 END) AS nb_bloques,
       SUM(CASE WHEN "WAF Action" = 'detect' THEN eventcount ELSE 0 END) AS nb_passifs
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
GROUP BY "WAF Policy"
ORDER BY nb_passifs DESC
LIMIT 200
LAST 7 DAYS
```

### WAF-15 Provenance des requêtes par site référent

Utile pour les contrôles de falsification de requête intersite : d'où viennent les requêtes signalées.

**À modifier :** `<politique>`, `<signature>`, la période (`LAST 7 DAYS`)

```sql
SELECT "HTTP Referer" AS referent, "HTTP URI" AS uri, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND "WAF Policy" = '<politique>'
  AND "WAF Signature" ILIKE '%<signature>%'
GROUP BY "HTTP Referer", "HTTP URI"
ORDER BY nb DESC
LIMIT 100
LAST 7 DAYS
```
