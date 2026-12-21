# AQL : santé de la collecte

À lancer avant toute conclusion du type « il ne s'est rien passé » : une source muette ne prouve rien.

### COL-01 Dernier événement reçu par source d'un type

Repère les sources muettes.

**À modifier :** `<type de source>`, la période (`LAST 7 DAYS`)

```sql
SELECT LOGSOURCENAME(logsourceid) AS source_journal, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '<type de source>'
GROUP BY logsourceid
ORDER BY dernier
LIMIT 200
LAST 7 DAYS
```

### COL-02 Volume par type de source

Qui remplit le SIEM. Sert aussi à repérer une source qui s'emballe.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT LOGSOURCETYPENAME(devicetype) AS type_source, UNIQUECOUNT(logsourceid) AS nb_sources, SUM(eventcount) AS nb
FROM events
GROUP BY devicetype
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### COL-03 Volume par groupe de sources

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT LOGSOURCEGROUPNAME(devicegrouplist) AS groupe, UNIQUECOUNT(logsourceid) AS nb_sources, SUM(eventcount) AS nb
FROM events
GROUP BY devicegrouplist
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### COL-04 Courbe horaire d'une source

Trou de collecte ou emballement.

**À modifier :** `<nom de la source>`, la période (`LAST 3 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH') AS heure, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCENAME(logsourceid) ILIKE '%<nom de la source>%'
GROUP BY DATEFORMAT(starttime,'yyyy-MM-dd HH')
ORDER BY heure
LAST 3 DAYS
```

### COL-05 Événements stockés sans être reconnus

Signe d'un parsing incomplet. Le nom exact de la catégorie peut varier selon la version : à vérifier avec BASE-04.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT LOGSOURCENAME(logsourceid) AS source_journal, LOGSOURCETYPENAME(devicetype) AS type_source, SUM(eventcount) AS nb
FROM events
WHERE CATEGORYNAME(category) = 'Stored' OR QIDNAME(qid) ILIKE '%unknown%'
GROUP BY logsourceid, devicetype
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### COL-06 Taux de remplissage d'une propriété personnalisée

Mesure si une extraction fonctionne : part des événements où la propriété est vide.

**À modifier :** la période (`LAST 6 HOURS`)

```sql
SELECT QIDNAME(qid) AS evenement, COUNT(*) AS nb, COUNT("HTTP Host") AS nb_remplis
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Web Application Firewall'
GROUP BY qid
ORDER BY nb DESC
LIMIT 50
LAST 6 HOURS
```

### COL-07 Décalage entre l'heure de l'équipement et l'heure de réception

Un écart important fausse toutes les corrélations dans le temps. Les deux champs sont en millisecondes.

**À modifier :** `<type de source>`, la période (`LAST 1 HOURS`)

```sql
SELECT LOGSOURCENAME(logsourceid) AS source_journal, AVG((starttime - devicetime) / 1000) AS ecart_moyen_s,
       MAX((starttime - devicetime) / 1000) AS ecart_max_s
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '<type de source>'
GROUP BY logsourceid
ORDER BY ecart_max_s DESC
LIMIT 50
LAST 1 HOURS
```

### COL-08 Sources qui se présentent sous une adresse inattendue

Événements d'un type donné dont la source de journal n'est pas dans le groupe attendu.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT LOGSOURCENAME(logsourceid) AS source_journal, LOGSOURCEGROUPNAME(devicegrouplist) AS groupe, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Web Application Firewall'
  AND LOGSOURCEGROUPNAME(devicegrouplist) <> 'WAF'
GROUP BY logsourceid, devicegrouplist
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```
