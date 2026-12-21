# AQL : questions fréquentes, réponses directes

Les demandes qu'on reçoit telles quelles : « regarde cette adresse », « ce compte a-t-il été bloqué »,
« que s'est-il passé à telle heure ». Dans chaque requête, on ne change que ce qui est entre chevrons et la période.

### QF-01 Qu'est-ce que le WAF a bloqué pour cette adresse sur ce créneau ?

**À modifier :** `<ip>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "HTTP Host" AS application, "HTTP Method" AS methode,
       "HTTP URI" AS uri, "WAF Signature" AS signature, "WAF Action" AS action
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND sourceip = '<ip>'
  AND "WAF Action" = 'block'
ORDER BY starttime
LIMIT 1000
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### QF-02 Tout ce que le WAF a vu de cette adresse sur ce créneau, bloqué ou non ?

**À modifier :** `<ip>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "HTTP Host" AS application, "HTTP URI" AS uri,
       "WAF Signature" AS signature, "WAF Action" AS action
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND sourceip = '<ip>'
ORDER BY starttime
LIMIT 1000
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### QF-03 Résumé en une ligne par signature : cette adresse est-elle un attaquant ?

**À modifier :** `<ip>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT "WAF Signature" AS signature, "WAF Action" AS action, SUM(eventcount) AS nb,
       UNIQUECOUNT("HTTP Host") AS nb_applications, UNIQUECOUNT("HTTP URI") AS nb_uri
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND sourceip = '<ip>'
GROUP BY "WAF Signature", "WAF Action"
ORDER BY nb DESC
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### QF-04 Le WAF a-t-il bloqué des utilisateurs légitimes sur cette application ?

Beaucoup d'adresses différentes bloquées par la même signature sur la même URI : faux positif probable.

**À modifier :** `<application>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT "WAF Signature" AS signature, "HTTP URI" AS uri, UNIQUECOUNT(sourceip) AS nb_adresses, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND "HTTP Host" = '<application>'
  AND "WAF Action" = 'block'
GROUP BY "WAF Signature", "HTTP URI"
ORDER BY nb_adresses DESC
LIMIT 50
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### QF-05 Le proxy a-t-il bloqué cet utilisateur ?

**À modifier :** `<utilisateur>`, la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, "HTTP Host" AS site,
       "HTTP URI" AS uri, "URL Category" AS categorie, "Proxy Action" AS action
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Web Proxy'
  AND username ILIKE '<utilisateur>'
  AND "Proxy Action" = 'blocked'
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### QF-06 Sur quels sites cet utilisateur est-il allé ?

**À modifier :** `<utilisateur>`, la période (`LAST 24 HOURS`)

```sql
SELECT "HTTP Host" AS site, "URL Category" AS categorie, "Proxy Action" AS action, SUM(eventcount) AS nb,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Web Proxy'
  AND username ILIKE '<utilisateur>'
GROUP BY "HTTP Host", "URL Category", "Proxy Action"
ORDER BY nb DESC
LIMIT 200
LAST 24 HOURS
```

### QF-07 Qui a essayé d'aller sur ce site, et le proxy l'a-t-il laissé passer ?

**À modifier :** `<domaine>`, la période (`LAST 7 DAYS`)

```sql
SELECT username, sourceip, "Proxy Action" AS action, SUM(eventcount) AS nb,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Web Proxy'
  AND "HTTP Host" ILIKE '%<domaine>%'
GROUP BY username, sourceip, "Proxy Action"
ORDER BY premier
LIMIT 200
LAST 7 DAYS
```

### QF-08 Le pare-feu a-t-il bloqué cette adresse ?

**À modifier :** `<ip>`, la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, destinationip, destinationport,
       "Firewall Rule" AS regle, "Firewall Action" AS action
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Firewall'
  AND (sourceip = '<ip>' OR destinationip = '<ip>')
  AND "Firewall Action" = 'deny'
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### QF-09 Ces deux machines se sont-elles parlé ?

**À modifier :** `<ip a>`, `<ip b>`, la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCETYPENAME(devicetype) AS type_source,
       sourceip, destinationip, destinationport, QIDNAME(qid) AS evenement
FROM events
WHERE (sourceip = '<ip a>' AND destinationip = '<ip b>') OR (sourceip = '<ip b>' AND destinationip = '<ip a>')
ORDER BY starttime
LIMIT 1000
LAST 24 HOURS
```

### QF-10 Ce compte s'est-il connecté, d'où et quand ?

**À modifier :** `<utilisateur>`, la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Event ID" AS numero, sourceip,
       "Logon Type" AS type_session, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND username ILIKE '<utilisateur>'
  AND "Event ID" IN ('4624', '4625', '4634', '4647')
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### QF-11 Pourquoi ce compte est-il verrouillé ?

La machine qui provoque les échecs est dans la colonne `sourceip` ou dans le nom de la source.

**À modifier :** `<utilisateur>`, la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Event ID" AS numero, sourceip,
       "Status Code" AS code_statut, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND username ILIKE '<utilisateur>'
  AND "Event ID" IN ('4625', '4771', '4776', '4740')
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### QF-12 Qui utilisait cette adresse à cette heure ?

**À modifier :** `<ip>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCETYPENAME(devicetype) AS type_source,
       username, QIDNAME(qid) AS evenement
FROM events
WHERE sourceip = '<ip>' AND username IS NOT NULL
ORDER BY starttime
LIMIT 500
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### QF-13 Que s'est-il passé sur ce serveur entre telle et telle heure ?

**À modifier :** `<nom du serveur>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, QIDNAME(qid) AS evenement, CATEGORYNAME(category) AS categorie,
       sourceip, username
FROM events
WHERE LOGSOURCENAME(logsourceid) ILIKE '%<nom du serveur>%'
ORDER BY starttime
LIMIT 2000
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### QF-14 Cette adresse est-elle déjà venue, et depuis quand ?

**À modifier :** `<ip>`, la période (`LAST 30 DAYS`)

```sql
SELECT LOGSOURCETYPENAME(devicetype) AS type_source, SUM(eventcount) AS nb,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premiere_fois, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS derniere_fois
FROM events
WHERE sourceip = '<ip>'
GROUP BY devicetype
ORDER BY premiere_fois
LAST 30 DAYS
```

### QF-15 Y a-t-il une offense ouverte sur cette adresse ?

Les événements de cette adresse qui ont alimenté une offense, et par quelle règle.

**À modifier :** `<ip>`, la période (`LAST 7 DAYS`)

```sql
SELECT RULENAME(creeventlist) AS regles, QIDNAME(qid) AS evenement, SUM(eventcount) AS nb,
       DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE sourceip = '<ip>' AND hasoffense = true
GROUP BY creeventlist, qid
ORDER BY nb DESC
LIMIT 50
LAST 7 DAYS
```

### QF-16 Cette attaque a-t-elle touché d'autres applications ?

**À modifier :** `<signature>`, la période (`LAST 24 HOURS`)

```sql
SELECT "HTTP Host" AS application, "WAF Action" AS action, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_adresses
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND "WAF Signature" ILIKE '%<signature>%'
GROUP BY "HTTP Host", "WAF Action"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### QF-17 Quel volume cette adresse a-t-elle échangé, et avec qui ?

**À modifier :** `<ip>`, la période (`LAST 24 HOURS`)

```sql
SELECT destinationip, destinationport, APPLICATIONNAME(applicationid) AS application,
       SUM(sourcebytes) AS octets_envoyes, SUM(destinationbytes) AS octets_recus, COUNT(*) AS nb_flux
FROM flows
WHERE sourceip = '<ip>'
GROUP BY destinationip, destinationport, applicationid
ORDER BY octets_envoyes DESC
LIMIT 100
LAST 24 HOURS
```

### QF-18 Ce nom de fichier ou cette empreinte apparaît-il quelque part ?

**À modifier :** `<empreinte>`, `<nom du fichier>`, la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCETYPENAME(devicetype) AS type_source,
       LOGSOURCENAME(logsourceid) AS source_journal, username, "File Path" AS fichier
FROM events
WHERE "File Hash" = '<empreinte>' OR "File Path" ILIKE '%<nom du fichier>%'
ORDER BY starttime
LIMIT 500
LAST 7 DAYS
```
