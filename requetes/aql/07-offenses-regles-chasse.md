# AQL : offenses, règles et chasse

## Offenses et règles

### OFF-01 Événements rattachés à une offense

**À modifier :** `<numero offense>`, la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCENAME(logsourceid) AS source_journal,
       QIDNAME(qid) AS evenement, sourceip, destinationip, username
FROM events
WHERE INOFFENSE(<numero offense>)
ORDER BY starttime
LIMIT 1000
LAST 7 DAYS
```

### OFF-02 Résumé d'une offense avant de l'ouvrir

**À modifier :** `<numero offense>`, la période (`LAST 7 DAYS`)

```sql
SELECT LOGSOURCETYPENAME(devicetype) AS type_source, QIDNAME(qid) AS evenement, SUM(eventcount) AS nb,
       UNIQUECOUNT(sourceip) AS nb_sources, UNIQUECOUNT(destinationip) AS nb_cibles,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE INOFFENSE(<numero offense>)
GROUP BY devicetype, qid
ORDER BY nb DESC
LAST 7 DAYS
```

### OFF-03 Déclenchements par règle

Quelles règles tirent le plus. Les événements produits par le moteur de règles ont leur propre type de source.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT QIDNAME(qid) AS regle, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Custom Rule Engine'
GROUP BY qid
ORDER BY nb DESC
LIMIT 100
LAST 7 DAYS
```

### OFF-04 Événements qui ont satisfait une règle donnée

**À modifier :** `<nom de la regle>`, la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCENAME(logsourceid) AS source_journal,
       QIDNAME(qid) AS evenement, sourceip, destinationip
FROM events
WHERE RULENAME(creeventlist) ILIKE '%<nom de la regle>%'
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### OFF-05 Courbe d'une règle : avant et après un réglage

**À modifier :** `<nom de la regle>`, la période (`LAST 30 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd') AS jour, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Custom Rule Engine'
  AND QIDNAME(qid) ILIKE '%<nom de la regle>%'
GROUP BY DATEFORMAT(starttime,'yyyy-MM-dd')
ORDER BY jour
LAST 30 DAYS
```

### OFF-06 Qui alimente une règle bruyante

Les quelques couples source et cible qui font l'essentiel du volume : candidats à une exclusion documentée.

**À modifier :** `<nom de la regle>`, la période (`LAST 7 DAYS`)

```sql
SELECT sourceip, destinationip, LOGSOURCENAME(logsourceid) AS source_journal, SUM(eventcount) AS nb
FROM events
WHERE RULENAME(creeventlist) ILIKE '%<nom de la regle>%'
GROUP BY sourceip, destinationip, logsourceid
ORDER BY nb DESC
LIMIT 50
LAST 7 DAYS
```

### OFF-07 Événements de forte magnitude sans offense

Ce que les règles laissent passer.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT LOGSOURCETYPENAME(devicetype) AS type_source, QIDNAME(qid) AS evenement, SUM(eventcount) AS nb
FROM events
WHERE magnitude >= 7 AND hasoffense = false
GROUP BY devicetype, qid
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### OFF-08 Essai à blanc d'une condition de règle

Avant de créer ou de modifier une règle : combien de fois aurait-elle tiré sur trente jours.

**À modifier :** `<type de source>`, `<condition de la regle>`, la période (`LAST 30 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd') AS jour, COUNT(*) AS nb_declenchements, UNIQUECOUNT(sourceip) AS nb_sources
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '<type de source>'
  AND <condition de la regle>
GROUP BY DATEFORMAT(starttime,'yyyy-MM-dd')
ORDER BY jour
LAST 30 DAYS
```

## Chasse

### CHA-01 Une adresse vue par plusieurs couches de défense

Plus une adresse est signalée par des équipements différents, plus elle mérite l'attention.

**À modifier :** la période (`LAST 24 HOURS`), le seuil

```sql
SELECT sourceip, UNIQUECOUNT(devicetype) AS nb_types_source, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) IN ('Web Application Firewall', 'Intrusion Detection System', 'Anti DDoS', 'Firewall')
  AND NOT REFERENCESETCONTAINS('Authorized_Scanners', sourceip)
GROUP BY sourceip
HAVING UNIQUECOUNT(devicetype) >= 3
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### CHA-02 Premier et dernier passage d'une adresse sur trente jours

**À modifier :** `<ip>`, la période (`LAST 30 DAYS`)

```sql
SELECT LOGSOURCETYPENAME(devicetype) AS type_source, DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier,
       DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier, SUM(eventcount) AS nb
FROM events
WHERE sourceip = '<ip>'
GROUP BY devicetype
ORDER BY premier
LAST 30 DAYS
```

### CHA-03 Chronologie complète autour d'un instant

Dix minutes avant et après, toutes sources, pour une machine.

**À modifier :** `<ip>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCETYPENAME(devicetype) AS type_source,
       QIDNAME(qid) AS evenement, sourceip, destinationip, destinationport, username
FROM events
WHERE sourceip = '<ip>' OR destinationip = '<ip>'
ORDER BY starttime
LIMIT 2000
START '2026-01-15 08:50' STOP '2026-01-15 09:10'
```

### CHA-04 Un compte utilisé depuis plusieurs adresses en peu de temps

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT username, UNIQUECOUNT(sourceip) AS nb_adresses, SUM(eventcount) AS nb
FROM events
WHERE username IS NOT NULL
  AND LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4624'
GROUP BY username
HAVING UNIQUECOUNT(sourceip) > 5
ORDER BY nb_adresses DESC
LIMIT 50
LAST 1 HOURS
```

### CHA-05 Machines internes qui parlent à une adresse connue comme malveillante

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT sourceip, destinationip, LOGSOURCETYPENAME(devicetype) AS type_source, SUM(eventcount) AS nb,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier
FROM events
WHERE REFERENCESETCONTAINS('Threat_IPs', destinationip)
  AND INCIDR('10.0.0.0/8', sourceip)
GROUP BY sourceip, destinationip, devicetype
ORDER BY nb DESC
LIMIT 100
LAST 7 DAYS
```

### CHA-06 Recherche d'un indicateur dans toutes les sources

Dernier recours, coûteux : fenêtre courte obligatoire.

**À modifier :** `<indicateur>`, la période (`LAST 1 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCETYPENAME(devicetype) AS type_source,
       LOGSOURCENAME(logsourceid) AS source_journal, sourceip, destinationip
FROM events
WHERE UTF8(payload) ILIKE '%<indicateur>%'
LIMIT 200
LAST 1 HOURS
```
