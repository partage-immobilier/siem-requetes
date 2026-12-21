# AQL : DHCP et détection d'intrusion (IDS, IPS)

## DHCP

### DHCP-01 Historique des adresses d'une carte réseau

Qui avait telle adresse à telle heure : la base de toute attribution.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, QIDNAME(qid) AS evenement, sourceip,
       {{cp.dhcp_mac}} AS mac, {{cp.dhcp_nom_hote}} AS nom_hote
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dhcp_type}}'
  AND {{cp.dhcp_mac}} ILIKE '<adresse mac>'
ORDER BY starttime
LIMIT 500
LAST 30 DAYS
```

### DHCP-02 Quelle machine avait cette adresse

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, QIDNAME(qid) AS evenement,
       {{cp.dhcp_mac}} AS mac, {{cp.dhcp_nom_hote}} AS nom_hote
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dhcp_type}}'
  AND (sourceip = '<ip>' OR destinationip = '<ip>')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### DHCP-03 Cartes réseau jamais vues auparavant

Nouvelles machines sur le réseau : comparer la journée aux trente jours précédents se fait en deux recherches ;
celle-ci donne la première apparition de chaque carte.

```sql
SELECT {{cp.dhcp_mac}} AS mac, {{cp.dhcp_nom_hote}} AS nom_hote, DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premiere_vue,
       SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dhcp_type}}'
GROUP BY {{cp.dhcp_mac}}, {{cp.dhcp_nom_hote}}
ORDER BY premiere_vue DESC
LIMIT 200
LAST 30 DAYS
```

### DHCP-04 Une carte réseau, plusieurs noms de machine

Usurpation d'adresse matérielle ou machine réinstallée.

```sql
SELECT {{cp.dhcp_mac}} AS mac, UNIQUECOUNT({{cp.dhcp_nom_hote}}) AS nb_noms, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dhcp_type}}'
GROUP BY {{cp.dhcp_mac}}
HAVING UNIQUECOUNT({{cp.dhcp_nom_hote}}) > 1
ORDER BY nb_noms DESC
LIMIT 100
LAST 30 DAYS
```

### DHCP-05 Épuisement de plage : rafale de demandes

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS minute, UNIQUECOUNT({{cp.dhcp_mac}}) AS nb_cartes, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dhcp_type}}'
GROUP BY DATEFORMAT(starttime,'yyyy-MM-dd HH:mm')
HAVING UNIQUECOUNT({{cp.dhcp_mac}}) > 50
ORDER BY minute
LAST 24 HOURS
```

### DHCP-06 Serveur DHCP non autorisé

Par le pare-feu ou la sonde : réponses DHCP (port source 67) venant d'une machine hors liste.

```sql
SELECT sourceip, sourcemac, SUM(eventcount) AS nb, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE sourceport = 67
  AND NOT REFERENCESETCONTAINS('{{rs.serveurs_dhcp_autorises}}', sourceip)
GROUP BY sourceip, sourcemac
ORDER BY nb DESC
LIMIT 50
LAST 7 DAYS
```

## IDS et IPS

### IDS-01 Signatures les plus déclenchées

```sql
SELECT {{cp.ids_signature}} AS signature, {{cp.ids_classification}} AS classification, {{cp.ids_priorite}} AS priorite,
       SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources, UNIQUECOUNT(destinationip) AS nb_cibles
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ids_type}}'
GROUP BY {{cp.ids_signature}}, {{cp.ids_classification}}, {{cp.ids_priorite}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### IDS-02 Signatures de priorité haute seulement

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.ids_signature}} AS signature,
       sourceip, destinationip, destinationport
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ids_type}}'
  AND {{cp.ids_priorite}} IN ('1', 'high')
ORDER BY starttime DESC
LIMIT 200
LAST 24 HOURS
```

### IDS-03 Sens de l'alerte : de l'intérieur vers l'extérieur

Une machine interne qui déclenche une signature vers l'extérieur est plus préoccupante que l'inverse.

```sql
SELECT sourceip, {{cp.ids_signature}} AS signature, UNIQUECOUNT(destinationip) AS nb_cibles, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ids_type}}'
  AND eventdirection = 'L2R'
GROUP BY sourceip, {{cp.ids_signature}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### IDS-04 Scanner de masse ou attaque ciblée

Mêmes adresses sur beaucoup de cibles : balayage. Une adresse, une cible, plusieurs signatures : ciblé.

```sql
SELECT sourceip, UNIQUECOUNT(destinationip) AS nb_cibles, UNIQUECOUNT({{cp.ids_signature}}) AS nb_signatures, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ids_type}}'
  AND eventdirection = 'R2L'
GROUP BY sourceip
ORDER BY nb_cibles DESC
LIMIT 100
LAST 24 HOURS
```

### IDS-05 Nouvelles signatures apparues aujourd'hui

Première apparition de chaque signature sur trente jours ; les lignes du jour sont les nouveautés.

```sql
SELECT {{cp.ids_signature}} AS signature, DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premiere_vue, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ids_type}}'
GROUP BY {{cp.ids_signature}}
ORDER BY premiere_vue DESC
LIMIT 50
LAST 30 DAYS
```

### IDS-06 Signature bruyante : candidat au réglage

Une signature, une poignée de couples source et cible, des milliers d'occurrences.

```sql
SELECT {{cp.ids_signature}} AS signature, sourceip, destinationip, destinationport, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ids_type}}'
GROUP BY {{cp.ids_signature}}, sourceip, destinationip, destinationport
HAVING SUM(eventcount) > 1000
ORDER BY nb DESC
LIMIT 50
LAST 7 DAYS
```

### IDS-07 Second avis : l'IDS a-t-il vu ce que le WAF a signalé

```sql
SELECT LOGSOURCETYPENAME(devicetype) AS type_source, QIDNAME(qid) AS evenement, SUM(eventcount) AS nb,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE sourceip = '<ip>'
  AND LOGSOURCETYPENAME(devicetype) IN ('{{ls.ids_type}}', '{{ls.waf_type}}', '{{ls.pf_type}}')
GROUP BY devicetype, qid
ORDER BY premier
LIMIT 100
LAST 24 HOURS
```
