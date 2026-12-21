# AQL : DHCP et détection d'intrusion (IDS, IPS)

## DHCP

### DHCP-01 Historique des adresses d'une carte réseau

Qui avait telle adresse à telle heure : la base de toute attribution.

**À modifier :** `<adresse mac>`, la période (`LAST 30 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, QIDNAME(qid) AS evenement, sourceip,
       "MAC Address" AS mac, "Client Hostname" AS nom_hote
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DHCP Server'
  AND "MAC Address" ILIKE '<adresse mac>'
ORDER BY starttime
LIMIT 500
LAST 30 DAYS
```

### DHCP-02 Quelle machine avait cette adresse

**À modifier :** `<ip>`, la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, QIDNAME(qid) AS evenement,
       "MAC Address" AS mac, "Client Hostname" AS nom_hote
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DHCP Server'
  AND (sourceip = '<ip>' OR destinationip = '<ip>')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### DHCP-03 Cartes réseau jamais vues auparavant

Nouvelles machines sur le réseau : comparer la journée aux trente jours précédents se fait en deux recherches ;
celle-ci donne la première apparition de chaque carte.

**À modifier :** la période (`LAST 30 DAYS`)

```sql
SELECT "MAC Address" AS mac, "Client Hostname" AS nom_hote, DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premiere_vue,
       SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DHCP Server'
GROUP BY "MAC Address", "Client Hostname"
ORDER BY premiere_vue DESC
LIMIT 200
LAST 30 DAYS
```

### DHCP-04 Une carte réseau, plusieurs noms de machine

Usurpation d'adresse matérielle ou machine réinstallée.

**À modifier :** la période (`LAST 30 DAYS`), le seuil

```sql
SELECT "MAC Address" AS mac, UNIQUECOUNT("Client Hostname") AS nb_noms, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DHCP Server'
GROUP BY "MAC Address"
HAVING UNIQUECOUNT("Client Hostname") > 1
ORDER BY nb_noms DESC
LIMIT 100
LAST 30 DAYS
```

### DHCP-05 Épuisement de plage : rafale de demandes

**À modifier :** la période (`LAST 24 HOURS`), le seuil

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS minute, UNIQUECOUNT("MAC Address") AS nb_cartes, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DHCP Server'
GROUP BY DATEFORMAT(starttime,'yyyy-MM-dd HH:mm')
HAVING UNIQUECOUNT("MAC Address") > 50
ORDER BY minute
LAST 24 HOURS
```

### DHCP-06 Serveur DHCP non autorisé

Par le pare-feu ou la sonde : réponses DHCP (port source 67) venant d'une machine hors liste.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT sourceip, sourcemac, SUM(eventcount) AS nb, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE sourceport = 67
  AND NOT REFERENCESETCONTAINS('Authorized_DHCP_Servers', sourceip)
GROUP BY sourceip, sourcemac
ORDER BY nb DESC
LIMIT 50
LAST 7 DAYS
```

## IDS et IPS

### IDS-01 Signatures les plus déclenchées

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT "IDS Signature" AS signature, "IDS Classification" AS classification, "IDS Priority" AS priorite,
       SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources, UNIQUECOUNT(destinationip) AS nb_cibles
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Intrusion Detection System'
GROUP BY "IDS Signature", "IDS Classification", "IDS Priority"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### IDS-02 Signatures de priorité haute seulement

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "IDS Signature" AS signature,
       sourceip, destinationip, destinationport
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Intrusion Detection System'
  AND "IDS Priority" IN ('1', 'high')
ORDER BY starttime DESC
LIMIT 200
LAST 24 HOURS
```

### IDS-03 Sens de l'alerte : de l'intérieur vers l'extérieur

Une machine interne qui déclenche une signature vers l'extérieur est plus préoccupante que l'inverse.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, "IDS Signature" AS signature, UNIQUECOUNT(destinationip) AS nb_cibles, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Intrusion Detection System'
  AND eventdirection = 'L2R'
GROUP BY sourceip, "IDS Signature"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### IDS-04 Scanner de masse ou attaque ciblée

Mêmes adresses sur beaucoup de cibles : balayage. Une adresse, une cible, plusieurs signatures : ciblé.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, UNIQUECOUNT(destinationip) AS nb_cibles, UNIQUECOUNT("IDS Signature") AS nb_signatures, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Intrusion Detection System'
  AND eventdirection = 'R2L'
GROUP BY sourceip
ORDER BY nb_cibles DESC
LIMIT 100
LAST 24 HOURS
```

### IDS-05 Nouvelles signatures apparues aujourd'hui

Première apparition de chaque signature sur trente jours ; les lignes du jour sont les nouveautés.

**À modifier :** la période (`LAST 30 DAYS`)

```sql
SELECT "IDS Signature" AS signature, DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premiere_vue, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Intrusion Detection System'
GROUP BY "IDS Signature"
ORDER BY premiere_vue DESC
LIMIT 50
LAST 30 DAYS
```

### IDS-06 Signature bruyante : candidat au réglage

Une signature, une poignée de couples source et cible, des milliers d'occurrences.

**À modifier :** la période (`LAST 7 DAYS`), le seuil

```sql
SELECT "IDS Signature" AS signature, sourceip, destinationip, destinationport, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Intrusion Detection System'
GROUP BY "IDS Signature", sourceip, destinationip, destinationport
HAVING SUM(eventcount) > 1000
ORDER BY nb DESC
LIMIT 50
LAST 7 DAYS
```

### IDS-07 Second avis : l'IDS a-t-il vu ce que le WAF a signalé

**À modifier :** `<ip>`, la période (`LAST 24 HOURS`)

```sql
SELECT LOGSOURCETYPENAME(devicetype) AS type_source, QIDNAME(qid) AS evenement, SUM(eventcount) AS nb,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE sourceip = '<ip>'
  AND LOGSOURCETYPENAME(devicetype) IN ('Intrusion Detection System', 'Web Application Firewall', 'Firewall')
GROUP BY devicetype, qid
ORDER BY premier
LIMIT 100
LAST 24 HOURS
```
