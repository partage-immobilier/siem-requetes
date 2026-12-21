# AQL : pare-feu, proxy et serveur web

## Pare-feu

### PF-01 Refus les plus fréquents

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, destinationip, destinationport, "Firewall Rule" AS regle, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Firewall'
  AND "Firewall Action" = 'deny'
GROUP BY sourceip, destinationip, destinationport, "Firewall Rule"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### PF-02 Balayage de ports : une source, une cible, beaucoup de ports

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, destinationip, UNIQUECOUNT(destinationport) AS nb_ports, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Firewall'
GROUP BY sourceip, destinationip
HAVING UNIQUECOUNT(destinationport) > 100
ORDER BY nb_ports DESC
LIMIT 50
LAST 1 HOURS
```

### PF-03 Balayage de réseau : une source, un port, beaucoup de cibles

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, destinationport, UNIQUECOUNT(destinationip) AS nb_cibles, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Firewall'
GROUP BY sourceip, destinationport
HAVING UNIQUECOUNT(destinationip) > 50
ORDER BY nb_cibles DESC
LIMIT 50
LAST 1 HOURS
```

### PF-04 Connexions acceptées depuis une adresse connue comme malveillante

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, destinationip, destinationport, SUM(eventcount) AS nb, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Firewall'
  AND "Firewall Action" = 'allow'
  AND REFERENCESETCONTAINS('Threat_IPs', sourceip)
GROUP BY sourceip, destinationip, destinationport
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### PF-05 Sorties vers Internet sur des ports inhabituels

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, destinationip, destinationport, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Firewall'
  AND eventdirection = 'L2R'
  AND "Firewall Action" = 'allow'
  AND destinationport NOT IN (80, 443, 53, 123, 25, 587)
GROUP BY sourceip, destinationip, destinationport
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### PF-06 Accès d'administration venant de l'extérieur

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, destinationip, destinationport, "Firewall Action" AS action, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Firewall'
  AND eventdirection = 'R2L'
  AND destinationport IN (22, 23, 3389, 5900, 5985, 5986, 445)
GROUP BY sourceip, destinationip, destinationport, "Firewall Action"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### PF-07 Mouvement latéral : une machine interne qui en contacte beaucoup d'autres en administration

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, destinationport, UNIQUECOUNT(destinationip) AS nb_cibles, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Firewall'
  AND eventdirection = 'L2L'
  AND destinationport IN (445, 135, 3389, 5985, 22)
GROUP BY sourceip, destinationport
HAVING UNIQUECOUNT(destinationip) > 20
ORDER BY nb_cibles DESC
LIMIT 50
LAST 1 HOURS
```

### PF-08 Volumes sortants par machine (flux)

Exfiltration : les plus gros émetteurs vers l'extérieur.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, destinationip, APPLICATIONNAME(applicationid) AS application,
       SUM(sourcebytes) AS octets_envoyes, COUNT(*) AS nb_flux
FROM flows
WHERE flowdirection = 'L2R'
GROUP BY sourceip, destinationip, applicationid
ORDER BY octets_envoyes DESC
LIMIT 50
LAST 24 HOURS
```

### PF-09 Connexions régulières vers une même destination (balise)

Une machine qui contacte la même adresse externe à intervalle fixe : beaucoup de flux, petits, étalés.

**À modifier :** la période (`LAST 24 HOURS`), le seuil

```sql
SELECT sourceip, destinationip, destinationport, COUNT(*) AS nb_flux, AVG(sourcebytes) AS octets_moyens,
       UNIQUECOUNT(DATEFORMAT(firstpackettime,'yyyy-MM-dd HH')) AS nb_heures_actives
FROM flows
WHERE flowdirection = 'L2R'
GROUP BY sourceip, destinationip, destinationport
HAVING COUNT(*) > 100 AND UNIQUECOUNT(DATEFORMAT(firstpackettime,'yyyy-MM-dd HH')) >= 20
ORDER BY nb_heures_actives DESC
LIMIT 50
LAST 24 HOURS
```

## Proxy

### PROXY-01 Catégories de sites bloquées par utilisateur

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT username, sourceip, "URL Category" AS categorie, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Web Proxy'
  AND "HTTP Status" IN ('403', '407')
GROUP BY username, sourceip, "URL Category"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### PROXY-02 Qui est allé sur ce domaine

**À modifier :** `<domaine>`, la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, "HTTP Method" AS methode,
       "HTTP Host" AS hote, "HTTP URI" AS uri, "HTTP Status" AS code
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Web Proxy'
  AND "HTTP Host" ILIKE '%<domaine>%'
ORDER BY starttime
LIMIT 500
LAST 7 DAYS
```

### PROXY-03 Envois volumineux vers l'extérieur

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT username, sourceip, "HTTP Host" AS hote, SUM("Bytes Sent") AS octets_envoyes, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Web Proxy'
  AND "HTTP Method" IN ('POST', 'PUT')
GROUP BY username, sourceip, "HTTP Host"
ORDER BY octets_envoyes DESC
LIMIT 50
LAST 24 HOURS
```

### PROXY-04 Agents utilisateurs rares

Un agent vu sur une seule machine est souvent un outil ou un logiciel malveillant.

**À modifier :** la période (`LAST 24 HOURS`), le seuil

```sql
SELECT "HTTP User Agent" AS agent, UNIQUECOUNT(sourceip) AS nb_machines, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Web Proxy'
GROUP BY "HTTP User Agent"
HAVING UNIQUECOUNT(sourceip) = 1
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

## Serveur web

### WEB-01 Codes de réponse par application

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT "HTTP Host" AS hote, "HTTP Status" AS code, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Apache HTTP Server'
GROUP BY "HTTP Host", "HTTP Status"
ORDER BY nb DESC
LIMIT 200
LAST 24 HOURS
```

### WEB-02 Découverte de contenu : une adresse, beaucoup de 404

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, UNIQUECOUNT("HTTP URI") AS nb_uri, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Apache HTTP Server'
  AND "HTTP Status" = '404'
GROUP BY sourceip
HAVING UNIQUECOUNT("HTTP URI") > 100
ORDER BY nb_uri DESC
LIMIT 50
LAST 1 HOURS
```

### WEB-03 Une attaque a-t-elle abouti : codes de réponse pour une adresse et un chemin

Un code 200 sur un chemin d'attaque demande une vérification ; 403 ou 404 : rafale sans effet.

**À modifier :** `<ip>`, la période (`LAST 24 HOURS`)

```sql
SELECT "HTTP Method" AS methode, "HTTP URI" AS uri, "HTTP Status" AS code, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Apache HTTP Server'
  AND sourceip = '<ip>'
GROUP BY "HTTP Method", "HTTP URI", "HTTP Status"
ORDER BY nb DESC
LIMIT 200
LAST 24 HOURS
```

### WEB-04 Accès directs au serveur sans passer par le WAF

Seules des adresses internes connues (supervision, administration, WAF lui-même) devraient apparaître.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, NETWORKNAME(sourceip) AS reseau, "HTTP Host" AS hote, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Apache HTTP Server'
  AND NOT INCIDR('10.0.0.0/8', sourceip)
  AND NOT INCIDR('172.16.0.0/12', sourceip)
  AND NOT INCIDR('192.168.0.0/16', sourceip)
GROUP BY sourceip, "HTTP Host"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### WEB-05 Envoi de fichier suivi d'un appel au fichier déposé

Dépôt d'une porte dérobée : un envoi (POST) puis un appel (GET) sur un script dans un dossier de dépôt.

**À modifier :** `<ip>`, la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, "HTTP Method" AS methode,
       "HTTP URI" AS uri, "HTTP Status" AS code
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Apache HTTP Server'
  AND ("HTTP URI" ILIKE '%upload%' OR "HTTP URI" ILIKE '%.php%' OR "HTTP URI" ILIKE '%.jsp%' OR "HTTP URI" ILIKE '%.aspx%')
  AND sourceip = '<ip>'
ORDER BY starttime
LIMIT 500
LAST 24 HOURS
```

### WEB-06 Injections visibles dans l'URI

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, "HTTP URI" AS uri, "HTTP Status" AS code, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Apache HTTP Server'
  AND ("HTTP URI" ILIKE '%union%select%' OR "HTTP URI" ILIKE '%../..%' OR "HTTP URI" ILIKE '%<script%'
       OR "HTTP URI" ILIKE '%/etc/passwd%' OR "HTTP URI" ILIKE '%cmd=%' OR "HTTP URI" ILIKE '%jndi:%')
GROUP BY sourceip, "HTTP URI", "HTTP Status"
ORDER BY nb DESC
LIMIT 200
LAST 24 HOURS
```
