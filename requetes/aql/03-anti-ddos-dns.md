# AQL : anti-DDoS et DNS

## Anti-DDoS

### DDOS-01 Attaques détectées par nom et par action

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT "DDoS Attack Name" AS attaque, "DDoS Action" AS action, SUM(eventcount) AS nb,
       UNIQUECOUNT(sourceip) AS nb_sources, UNIQUECOUNT(destinationip) AS nb_cibles
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Anti DDoS'
GROUP BY "DDoS Attack Name", "DDoS Action"
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### DDOS-02 Cibles les plus visées

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT destinationip, destinationport, "DDoS Attack Name" AS attaque, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Anti DDoS'
GROUP BY destinationip, destinationport, "DDoS Attack Name"
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### DDOS-03 Courbe à la minute pendant un incident

**À modifier :** `<ip cible>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS minute, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Anti DDoS'
  AND destinationip = '<ip cible>'
GROUP BY DATEFORMAT(starttime,'yyyy-MM-dd HH:mm')
ORDER BY minute
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### DDOS-04 Sources d'une attaque : concentrées ou réparties

Peu de sources très actives : filtrage par adresse possible. Des milliers de sources faibles : attaque répartie.

**À modifier :** `<attaque>`, la période (`LAST 6 HOURS`)

```sql
SELECT sourceip, NETWORKNAME(sourceip) AS reseau, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Anti DDoS'
  AND "DDoS Attack Name" ILIKE '%<attaque>%'
GROUP BY sourceip
ORDER BY nb DESC
LIMIT 100
LAST 6 HOURS
```

### DDOS-05 L'attaque a-t-elle atteint le WAF ou le serveur ?

Compare le volume vu par chaque couche sur la même fenêtre.

**À modifier :** `<ip cible>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT LOGSOURCETYPENAME(devicetype) AS couche, DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS minute, SUM(eventcount) AS nb
FROM events
WHERE destinationip = '<ip cible>'
  AND LOGSOURCETYPENAME(devicetype) IN ('Anti DDoS', 'Web Application Firewall', 'Apache HTTP Server')
GROUP BY devicetype, DATEFORMAT(starttime,'yyyy-MM-dd HH:mm')
ORDER BY minute
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### DDOS-06 Volume de trafic par flux vers une cible

Requête sur les flux, pas sur les événements.

**À modifier :** `<ip cible>`, la période (`LAST 1 HOURS`)

```sql
SELECT sourceip, PROTOCOLNAME(protocolid) AS protocole, destinationport,
       SUM(sourcebytes) AS octets_envoyes, SUM(sourcepackets) AS paquets, COUNT(*) AS nb_flux
FROM flows
WHERE destinationip = '<ip cible>'
GROUP BY sourceip, protocolid, destinationport
ORDER BY octets_envoyes DESC
LIMIT 50
LAST 1 HOURS
```

## DNS

### DNS-01 Domaines les plus demandés

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT "DNS Query" AS domaine, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_clients
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DNS Server'
GROUP BY "DNS Query"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DNS-02 Clients qui génèrent beaucoup de réponses « domaine inexistant »

Signe d'un algorithme de génération de domaines ou d'un poste mal configuré.

**À modifier :** la période (`LAST 24 HOURS`), le seuil

```sql
SELECT sourceip, SUM(eventcount) AS nb_echecs, UNIQUECOUNT("DNS Query") AS nb_domaines
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DNS Server'
  AND "DNS Response Code" ILIKE '%NXDOMAIN%'
GROUP BY sourceip
HAVING UNIQUECOUNT("DNS Query") > 100
ORDER BY nb_domaines DESC
LIMIT 50
LAST 24 HOURS
```

### DNS-03 Noms anormalement longs (canal caché dans le DNS)

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, "DNS Query" AS domaine, STRLEN("DNS Query") AS longueur, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DNS Server'
  AND STRLEN("DNS Query") > 60
GROUP BY sourceip, "DNS Query"
ORDER BY longueur DESC
LIMIT 100
LAST 24 HOURS
```

### DNS-04 Types d'enregistrement rares

Beaucoup de requêtes TXT ou NULL depuis un poste : à regarder.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, "DNS Query Type" AS type_requete, SUM(eventcount) AS nb, UNIQUECOUNT("DNS Query") AS nb_domaines
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DNS Server'
  AND "DNS Query Type" IN ('TXT', 'NULL', 'ANY', 'AXFR')
GROUP BY sourceip, "DNS Query Type"
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### DNS-05 Postes qui interrogent un serveur DNS non autorisé

Par les événements du pare-feu : port 53 vers autre chose que les serveurs prévus.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, destinationip, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Firewall'
  AND destinationport = 53
  AND NOT REFERENCESETCONTAINS('Authorized_DNS_Servers', destinationip)
GROUP BY sourceip, destinationip
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DNS-06 Qui a demandé ce domaine

**À modifier :** `<domaine>`, la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, "DNS Query" AS domaine,
       "DNS Query Type" AS type_requete, "DNS Response Code" AS reponse
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DNS Server'
  AND "DNS Query" ILIKE '%<domaine>%'
ORDER BY starttime
LIMIT 500
LAST 7 DAYS
```

### DNS-07 Tentatives de transfert de zone

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT sourceip, destinationip, "DNS Query" AS zone, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DNS Server'
  AND "DNS Query Type" IN ('AXFR', 'IXFR')
GROUP BY sourceip, destinationip, "DNS Query"
ORDER BY nb DESC
LIMIT 50
LAST 7 DAYS
```
