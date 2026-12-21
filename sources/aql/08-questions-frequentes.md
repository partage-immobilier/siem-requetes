# AQL : questions fréquentes, réponses directes

Les demandes qu'on reçoit telles quelles : « regarde cette adresse », « ce compte a-t-il été bloqué »,
« que s'est-il passé à telle heure ». Dans chaque requête, on ne change que ce qui est entre chevrons et la période.

### QF-01 Qu'est-ce que le WAF a bloqué pour cette adresse sur ce créneau ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.http_host}} AS application, {{cp.http_method}} AS methode,
       {{cp.http_uri}} AS uri, {{cp.waf_signature}} AS signature, {{cp.waf_action}} AS action
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND sourceip = '<ip>'
  AND {{cp.waf_action}} = '{{val.waf_bloquant}}'
ORDER BY starttime
LIMIT 1000
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### QF-02 Tout ce que le WAF a vu de cette adresse sur ce créneau, bloqué ou non ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.http_host}} AS application, {{cp.http_uri}} AS uri,
       {{cp.waf_signature}} AS signature, {{cp.waf_action}} AS action
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND sourceip = '<ip>'
ORDER BY starttime
LIMIT 1000
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### QF-03 Résumé en une ligne par signature : cette adresse est-elle un attaquant ?

```sql
SELECT {{cp.waf_signature}} AS signature, {{cp.waf_action}} AS action, SUM(eventcount) AS nb,
       UNIQUECOUNT({{cp.http_host}}) AS nb_applications, UNIQUECOUNT({{cp.http_uri}}) AS nb_uri
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND sourceip = '<ip>'
GROUP BY {{cp.waf_signature}}, {{cp.waf_action}}
ORDER BY nb DESC
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### QF-04 Le WAF a-t-il bloqué des utilisateurs légitimes sur cette application ?

Beaucoup d'adresses différentes bloquées par la même signature sur la même URI : faux positif probable.

```sql
SELECT {{cp.waf_signature}} AS signature, {{cp.http_uri}} AS uri, UNIQUECOUNT(sourceip) AS nb_adresses, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND {{cp.http_host}} = '<application>'
  AND {{cp.waf_action}} = '{{val.waf_bloquant}}'
GROUP BY {{cp.waf_signature}}, {{cp.http_uri}}
ORDER BY nb_adresses DESC
LIMIT 50
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### QF-05 Le proxy a-t-il bloqué cet utilisateur ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, {{cp.http_host}} AS site,
       {{cp.http_uri}} AS uri, {{cp.proxy_categorie}} AS categorie, {{cp.proxy_action}} AS action
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.proxy_type}}'
  AND username ILIKE '<utilisateur>'
  AND {{cp.proxy_action}} = '{{val.proxy_bloque}}'
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### QF-06 Sur quels sites cet utilisateur est-il allé ?

```sql
SELECT {{cp.http_host}} AS site, {{cp.proxy_categorie}} AS categorie, {{cp.proxy_action}} AS action, SUM(eventcount) AS nb,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.proxy_type}}'
  AND username ILIKE '<utilisateur>'
GROUP BY {{cp.http_host}}, {{cp.proxy_categorie}}, {{cp.proxy_action}}
ORDER BY nb DESC
LIMIT 200
LAST 24 HOURS
```

### QF-07 Qui a essayé d'aller sur ce site, et le proxy l'a-t-il laissé passer ?

```sql
SELECT username, sourceip, {{cp.proxy_action}} AS action, SUM(eventcount) AS nb,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.proxy_type}}'
  AND {{cp.http_host}} ILIKE '%<domaine>%'
GROUP BY username, sourceip, {{cp.proxy_action}}
ORDER BY premier
LIMIT 200
LAST 7 DAYS
```

### QF-08 Le pare-feu a-t-il bloqué cette adresse ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, destinationip, destinationport,
       {{cp.pf_regle}} AS regle, {{cp.pf_action}} AS action
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.pf_type}}'
  AND (sourceip = '<ip>' OR destinationip = '<ip>')
  AND {{cp.pf_action}} = '{{val.pf_refus}}'
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### QF-09 Ces deux machines se sont-elles parlé ?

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

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_event_id}} AS numero, sourceip,
       {{cp.win_logon_type}} AS type_session, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND username ILIKE '<utilisateur>'
  AND {{cp.win_event_id}} IN ('4624', '4625', '4634', '4647')
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### QF-11 Pourquoi ce compte est-il verrouillé ?

La machine qui provoque les échecs est dans la colonne `sourceip` ou dans le nom de la source.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_event_id}} AS numero, sourceip,
       {{cp.win_statut}} AS code_statut, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND username ILIKE '<utilisateur>'
  AND {{cp.win_event_id}} IN ('4625', '4771', '4776', '4740')
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### QF-12 Qui utilisait cette adresse à cette heure ?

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

```sql
SELECT {{cp.http_host}} AS application, {{cp.waf_action}} AS action, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_adresses
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND {{cp.waf_signature}} ILIKE '%<signature>%'
GROUP BY {{cp.http_host}}, {{cp.waf_action}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### QF-17 Quel volume cette adresse a-t-elle échangé, et avec qui ?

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

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCETYPENAME(devicetype) AS type_source,
       LOGSOURCENAME(logsourceid) AS source_journal, username, {{cp.fichier_chemin}} AS fichier
FROM events
WHERE {{cp.fichier_empreinte}} = '<empreinte>' OR {{cp.fichier_chemin}} ILIKE '%<nom du fichier>%'
ORDER BY starttime
LIMIT 500
LAST 7 DAYS
```
