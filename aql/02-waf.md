# AQL : pare-feu applicatif (WAF)

Vocabulaire neutre : une **politique** protège une application ; un **module** est une famille de contrôles ;
une **signature** est le contrôle qui s'est déclenché ; l'**action** dit si la requête a été seulement
signalée (mode passif) ou bloquée.

### WAF-01 Vue d'ensemble par politique et par action

Le tableau de bord de départ : qui déclenche, et est-ce bloqué.

```sql
SELECT {{cp.waf_politique}} AS politique, {{cp.waf_action}} AS action, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
GROUP BY {{cp.waf_politique}}, {{cp.waf_action}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### WAF-02 Ce que le mode passif aurait bloqué

Base de toute décision de passage en mode bloquant.

```sql
SELECT {{cp.waf_module}} AS module, {{cp.waf_signature}} AS signature, SUM(eventcount) AS nb,
       UNIQUECOUNT(sourceip) AS nb_sources, UNIQUECOUNT({{cp.http_uri}}) AS nb_uri
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND {{cp.waf_politique}} = '<politique>'
  AND {{cp.waf_action}} = '{{val.waf_passif}}'
GROUP BY {{cp.waf_module}}, {{cp.waf_signature}}
ORDER BY nb DESC
LIMIT 100
LAST 30 DAYS
```

### WAF-03 Adresses les plus actives sur une politique

```sql
SELECT sourceip, SUM(eventcount) AS nb, UNIQUECOUNT({{cp.waf_signature}}) AS nb_signatures, UNIQUECOUNT({{cp.http_uri}}) AS nb_uri,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND {{cp.waf_politique}} = '<politique>'
GROUP BY sourceip
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### WAF-04 URI les plus visées et par quelles signatures

Sépare le bruit de scanner (URI inexistantes) du faux positif (URI légitime de l'application).

```sql
SELECT {{cp.http_uri}} AS uri, {{cp.waf_signature}} AS signature, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND {{cp.waf_politique}} = '<politique>'
GROUP BY {{cp.http_uri}}, {{cp.waf_signature}}
ORDER BY nb DESC
LIMIT 100
LAST 7 DAYS
```

### WAF-05 Candidat faux positif : une signature, beaucoup d'utilisateurs différents

Une signature déclenchée par de très nombreuses adresses sur la même URI est rarement une attaque.

```sql
SELECT {{cp.waf_signature}} AS signature, {{cp.http_uri}} AS uri, UNIQUECOUNT(sourceip) AS nb_sources, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND {{cp.waf_politique}} = '<politique>'
GROUP BY {{cp.waf_signature}}, {{cp.http_uri}}
HAVING UNIQUECOUNT(sourceip) > 30
ORDER BY nb_sources DESC
LIMIT 50
LAST 7 DAYS
```

### WAF-06 Candidat scanner : une adresse, beaucoup de signatures

```sql
SELECT sourceip, UNIQUECOUNT({{cp.waf_signature}}) AS nb_signatures, UNIQUECOUNT({{cp.waf_politique}}) AS nb_politiques, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
GROUP BY sourceip
HAVING UNIQUECOUNT({{cp.waf_signature}}) >= 5
ORDER BY nb_signatures DESC
LIMIT 50
LAST 24 HOURS
```

### WAF-07 Requêtes adressées à l'adresse IP et non au nom de l'application

Contournement classique : l'en-tête d'hôte ne figure pas dans la liste des noms protégés.

```sql
SELECT {{cp.http_host}} AS hote_demande, {{cp.waf_politique}} AS politique, {{cp.waf_action}} AS action,
       SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND NOT REFERENCESETCONTAINS('{{rs.waf_hotes_proteges}}', {{cp.http_host}})
GROUP BY {{cp.http_host}}, {{cp.waf_politique}}, {{cp.waf_action}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### WAF-08 Contrôle de la liste des noms protégés

Noms d'hôte vus par le WAF, avec leur présence ou non dans le jeu de référence. Sert à compléter la liste.

```sql
SELECT {{cp.http_host}} AS hote_demande, REFERENCESETCONTAINS('{{rs.waf_hotes_proteges}}', {{cp.http_host}}) AS dans_liste,
       SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
GROUP BY {{cp.http_host}}
ORDER BY nb DESC
LIMIT 200
LAST 7 DAYS
```

### WAF-09 Adresse réelle du client derrière un relais

Quand un relais ou un réseau de diffusion masque l'adresse, `sourceip` est celle du relais.

```sql
SELECT {{cp.client_ip_reelle}} AS client_reel, sourceip AS relais, SUM(eventcount) AS nb, UNIQUECOUNT({{cp.waf_signature}}) AS nb_signatures
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND {{cp.waf_politique}} = '<politique>'
  AND {{cp.client_ip_reelle}} IS NOT NULL
GROUP BY {{cp.client_ip_reelle}}, sourceip
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### WAF-10 Le WAF a-t-il vu cette requête ? (levée de doute)

Après la découverte d'une faille : chercher la trace de l'URI vulnérable, quel que soit le résultat.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, {{cp.http_method}} AS methode, {{cp.http_uri}} AS uri,
       {{cp.waf_module}} AS module, {{cp.waf_signature}} AS signature, {{cp.waf_action}} AS action
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND {{cp.http_uri}} ILIKE '%<chemin vulnerable>%'
ORDER BY starttime
LIMIT 500
LAST 30 DAYS
```

Lecture : aucune ligne signifie que le WAF n'a rien signalé (contrôle désactivé, ou requête jugée normale) ;
des lignes en mode passif signifient « vu et transmis » ; des lignes en mode bloquant, « arrêté ».

### WAF-11 Recoupement avec le serveur web derrière le WAF

La requête signalée est-elle arrivée jusqu'au serveur, et avec quel code de réponse.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCETYPENAME(devicetype) AS type_source,
       sourceip, {{cp.http_uri}} AS uri, {{cp.http_status}} AS code, {{cp.waf_action}} AS action
FROM events
WHERE (LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}' OR LOGSOURCETYPENAME(devicetype) = '{{ls.web_type}}')
  AND {{cp.http_uri}} ILIKE '%<chemin>%'
  AND sourceip = '<ip>'
ORDER BY starttime
LIMIT 500
LAST 24 HOURS
```

### WAF-12 Évolution d'une signature dans le temps

Avant et après un réglage : la courbe doit tomber.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd') AS jour, {{cp.waf_action}} AS action, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND {{cp.waf_signature_id}} = '<identifiant de signature>'
GROUP BY DATEFORMAT(starttime,'yyyy-MM-dd'), {{cp.waf_action}}
ORDER BY jour
LAST 30 DAYS
```

### WAF-13 Agents utilisateurs d'outils connus

```sql
SELECT {{cp.http_user_agent}} AS agent, UNIQUECOUNT(sourceip) AS nb_sources, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND REFERENCESETCONTAINS('{{rs.agents_suspects}}', {{cp.http_user_agent}})
GROUP BY {{cp.http_user_agent}}
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### WAF-14 Politiques encore en mode passif

Inventaire : les politiques qui n'ont émis aucun blocage sur la période.

```sql
SELECT {{cp.waf_politique}} AS politique,
       SUM(CASE WHEN {{cp.waf_action}} = '{{val.waf_bloquant}}' THEN eventcount ELSE 0 END) AS nb_bloques,
       SUM(CASE WHEN {{cp.waf_action}} = '{{val.waf_passif}}' THEN eventcount ELSE 0 END) AS nb_passifs
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
GROUP BY {{cp.waf_politique}}
ORDER BY nb_passifs DESC
LIMIT 200
LAST 7 DAYS
```

### WAF-15 Provenance des requêtes par site référent

Utile pour les contrôles de falsification de requête intersite : d'où viennent les requêtes signalées.

```sql
SELECT {{cp.http_referer}} AS referent, {{cp.http_uri}} AS uri, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND {{cp.waf_politique}} = '<politique>'
  AND {{cp.waf_signature}} ILIKE '%<signature>%'
GROUP BY {{cp.http_referer}}, {{cp.http_uri}}
ORDER BY nb DESC
LIMIT 100
LAST 7 DAYS
```
