# AQL : anti-DDoS et DNS

## Anti-DDoS

### DDOS-01 Attaques détectées par nom et par action

```sql
SELECT {{cp.ddos_attaque}} AS attaque, {{cp.ddos_action}} AS action, SUM(eventcount) AS nb,
       UNIQUECOUNT(sourceip) AS nb_sources, UNIQUECOUNT(destinationip) AS nb_cibles
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ddos_type}}'
GROUP BY {{cp.ddos_attaque}}, {{cp.ddos_action}}
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### DDOS-02 Cibles les plus visées

```sql
SELECT destinationip, destinationport, {{cp.ddos_attaque}} AS attaque, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ddos_type}}'
GROUP BY destinationip, destinationport, {{cp.ddos_attaque}}
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### DDOS-03 Courbe à la minute pendant un incident

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS minute, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ddos_type}}'
  AND destinationip = '<ip cible>'
GROUP BY DATEFORMAT(starttime,'yyyy-MM-dd HH:mm')
ORDER BY minute
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### DDOS-04 Sources d'une attaque : concentrées ou réparties

Peu de sources très actives : filtrage par adresse possible. Des milliers de sources faibles : attaque répartie.

```sql
SELECT sourceip, NETWORKNAME(sourceip) AS reseau, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ddos_type}}'
  AND {{cp.ddos_attaque}} ILIKE '%<attaque>%'
GROUP BY sourceip
ORDER BY nb DESC
LIMIT 100
LAST 6 HOURS
```

### DDOS-05 L'attaque a-t-elle atteint le WAF ou le serveur ?

Compare le volume vu par chaque couche sur la même fenêtre.

```sql
SELECT LOGSOURCETYPENAME(devicetype) AS couche, DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS minute, SUM(eventcount) AS nb
FROM events
WHERE destinationip = '<ip cible>'
  AND LOGSOURCETYPENAME(devicetype) IN ('{{ls.ddos_type}}', '{{ls.waf_type}}', '{{ls.web_type}}')
GROUP BY devicetype, DATEFORMAT(starttime,'yyyy-MM-dd HH:mm')
ORDER BY minute
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### DDOS-06 Volume de trafic par flux vers une cible

Requête sur les flux, pas sur les événements.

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

```sql
SELECT {{cp.dns_requete}} AS domaine, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_clients
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dns_type}}'
GROUP BY {{cp.dns_requete}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DNS-02 Clients qui génèrent beaucoup de réponses « domaine inexistant »

Signe d'un algorithme de génération de domaines ou d'un poste mal configuré.

```sql
SELECT sourceip, SUM(eventcount) AS nb_echecs, UNIQUECOUNT({{cp.dns_requete}}) AS nb_domaines
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dns_type}}'
  AND {{cp.dns_reponse}} ILIKE '%NXDOMAIN%'
GROUP BY sourceip
HAVING UNIQUECOUNT({{cp.dns_requete}}) > 100
ORDER BY nb_domaines DESC
LIMIT 50
LAST 24 HOURS
```

### DNS-03 Noms anormalement longs (canal caché dans le DNS)

```sql
SELECT sourceip, {{cp.dns_requete}} AS domaine, STRLEN({{cp.dns_requete}}) AS longueur, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dns_type}}'
  AND STRLEN({{cp.dns_requete}}) > 60
GROUP BY sourceip, {{cp.dns_requete}}
ORDER BY longueur DESC
LIMIT 100
LAST 24 HOURS
```

### DNS-04 Types d'enregistrement rares

Beaucoup de requêtes TXT ou NULL depuis un poste : à regarder.

```sql
SELECT sourceip, {{cp.dns_type}} AS type_requete, SUM(eventcount) AS nb, UNIQUECOUNT({{cp.dns_requete}}) AS nb_domaines
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dns_type}}'
  AND {{cp.dns_type}} IN ('TXT', 'NULL', 'ANY', 'AXFR')
GROUP BY sourceip, {{cp.dns_type}}
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### DNS-05 Postes qui interrogent un serveur DNS non autorisé

Par les événements du pare-feu : port 53 vers autre chose que les serveurs prévus.

```sql
SELECT sourceip, destinationip, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.pf_type}}'
  AND destinationport = 53
  AND NOT REFERENCESETCONTAINS('{{rs.serveurs_dns_autorises}}', destinationip)
GROUP BY sourceip, destinationip
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DNS-06 Qui a demandé ce domaine

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, {{cp.dns_requete}} AS domaine,
       {{cp.dns_type}} AS type_requete, {{cp.dns_reponse}} AS reponse
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dns_type}}'
  AND {{cp.dns_requete}} ILIKE '%<domaine>%'
ORDER BY starttime
LIMIT 500
LAST 7 DAYS
```

### DNS-07 Tentatives de transfert de zone

```sql
SELECT sourceip, destinationip, {{cp.dns_requete}} AS zone, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dns_type}}'
  AND {{cp.dns_type}} IN ('AXFR', 'IXFR')
GROUP BY sourceip, destinationip, {{cp.dns_requete}}
ORDER BY nb DESC
LIMIT 50
LAST 7 DAYS
```
