# AQL : pare-feu, proxy et serveur web

## Pare-feu

### PF-01 Refus les plus fréquents

```sql
SELECT sourceip, destinationip, destinationport, {{cp.pf_regle}} AS regle, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.pf_type}}'
  AND {{cp.pf_action}} = '{{val.pf_refus}}'
GROUP BY sourceip, destinationip, destinationport, {{cp.pf_regle}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### PF-02 Balayage de ports : une source, une cible, beaucoup de ports

```sql
SELECT sourceip, destinationip, UNIQUECOUNT(destinationport) AS nb_ports, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.pf_type}}'
GROUP BY sourceip, destinationip
HAVING UNIQUECOUNT(destinationport) > 100
ORDER BY nb_ports DESC
LIMIT 50
LAST 1 HOURS
```

### PF-03 Balayage de réseau : une source, un port, beaucoup de cibles

```sql
SELECT sourceip, destinationport, UNIQUECOUNT(destinationip) AS nb_cibles, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.pf_type}}'
GROUP BY sourceip, destinationport
HAVING UNIQUECOUNT(destinationip) > 50
ORDER BY nb_cibles DESC
LIMIT 50
LAST 1 HOURS
```

### PF-04 Connexions acceptées depuis une adresse connue comme malveillante

```sql
SELECT sourceip, destinationip, destinationport, SUM(eventcount) AS nb, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.pf_type}}'
  AND {{cp.pf_action}} = '{{val.pf_accepte}}'
  AND REFERENCESETCONTAINS('{{rs.ip_menace}}', sourceip)
GROUP BY sourceip, destinationip, destinationport
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### PF-05 Sorties vers Internet sur des ports inhabituels

```sql
SELECT sourceip, destinationip, destinationport, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.pf_type}}'
  AND eventdirection = 'L2R'
  AND {{cp.pf_action}} = '{{val.pf_accepte}}'
  AND destinationport NOT IN (80, 443, 53, 123, 25, 587)
GROUP BY sourceip, destinationip, destinationport
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### PF-06 Accès d'administration venant de l'extérieur

```sql
SELECT sourceip, destinationip, destinationport, {{cp.pf_action}} AS action, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.pf_type}}'
  AND eventdirection = 'R2L'
  AND destinationport IN (22, 23, 3389, 5900, 5985, 5986, 445)
GROUP BY sourceip, destinationip, destinationport, {{cp.pf_action}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### PF-07 Mouvement latéral : une machine interne qui en contacte beaucoup d'autres en administration

```sql
SELECT sourceip, destinationport, UNIQUECOUNT(destinationip) AS nb_cibles, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.pf_type}}'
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

```sql
SELECT username, sourceip, {{cp.proxy_categorie}} AS categorie, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.proxy_type}}'
  AND {{cp.http_status}} IN ('403', '407')
GROUP BY username, sourceip, {{cp.proxy_categorie}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### PROXY-02 Qui est allé sur ce domaine

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, {{cp.http_method}} AS methode,
       {{cp.http_host}} AS hote, {{cp.http_uri}} AS uri, {{cp.http_status}} AS code
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.proxy_type}}'
  AND {{cp.http_host}} ILIKE '%<domaine>%'
ORDER BY starttime
LIMIT 500
LAST 7 DAYS
```

### PROXY-03 Envois volumineux vers l'extérieur

```sql
SELECT username, sourceip, {{cp.http_host}} AS hote, SUM({{cp.octets_envoyes}}) AS octets_envoyes, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.proxy_type}}'
  AND {{cp.http_method}} IN ('POST', 'PUT')
GROUP BY username, sourceip, {{cp.http_host}}
ORDER BY octets_envoyes DESC
LIMIT 50
LAST 24 HOURS
```

### PROXY-04 Agents utilisateurs rares

Un agent vu sur une seule machine est souvent un outil ou un logiciel malveillant.

```sql
SELECT {{cp.http_user_agent}} AS agent, UNIQUECOUNT(sourceip) AS nb_machines, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.proxy_type}}'
GROUP BY {{cp.http_user_agent}}
HAVING UNIQUECOUNT(sourceip) = 1
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

## Serveur web

### WEB-01 Codes de réponse par application

```sql
SELECT {{cp.http_host}} AS hote, {{cp.http_status}} AS code, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.web_type}}'
GROUP BY {{cp.http_host}}, {{cp.http_status}}
ORDER BY nb DESC
LIMIT 200
LAST 24 HOURS
```

### WEB-02 Découverte de contenu : une adresse, beaucoup de 404

```sql
SELECT sourceip, UNIQUECOUNT({{cp.http_uri}}) AS nb_uri, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.web_type}}'
  AND {{cp.http_status}} = '404'
GROUP BY sourceip
HAVING UNIQUECOUNT({{cp.http_uri}}) > 100
ORDER BY nb_uri DESC
LIMIT 50
LAST 1 HOURS
```

### WEB-03 Une attaque a-t-elle abouti : codes de réponse pour une adresse et un chemin

Un code 200 sur un chemin d'attaque demande une vérification ; 403 ou 404 : rafale sans effet.

```sql
SELECT {{cp.http_method}} AS methode, {{cp.http_uri}} AS uri, {{cp.http_status}} AS code, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.web_type}}'
  AND sourceip = '<ip>'
GROUP BY {{cp.http_method}}, {{cp.http_uri}}, {{cp.http_status}}
ORDER BY nb DESC
LIMIT 200
LAST 24 HOURS
```

### WEB-04 Accès directs au serveur sans passer par le WAF

Seules des adresses internes connues (supervision, administration, WAF lui-même) devraient apparaître.

```sql
SELECT sourceip, NETWORKNAME(sourceip) AS reseau, {{cp.http_host}} AS hote, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.web_type}}'
  AND NOT INCIDR('10.0.0.0/8', sourceip)
  AND NOT INCIDR('172.16.0.0/12', sourceip)
  AND NOT INCIDR('192.168.0.0/16', sourceip)
GROUP BY sourceip, {{cp.http_host}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### WEB-05 Envoi de fichier suivi d'un appel au fichier déposé

Dépôt d'une porte dérobée : un envoi (POST) puis un appel (GET) sur un script dans un dossier de dépôt.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, {{cp.http_method}} AS methode,
       {{cp.http_uri}} AS uri, {{cp.http_status}} AS code
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.web_type}}'
  AND ({{cp.http_uri}} ILIKE '%upload%' OR {{cp.http_uri}} ILIKE '%.php%' OR {{cp.http_uri}} ILIKE '%.jsp%' OR {{cp.http_uri}} ILIKE '%.aspx%')
  AND sourceip = '<ip>'
ORDER BY starttime
LIMIT 500
LAST 24 HOURS
```

### WEB-06 Injections visibles dans l'URI

```sql
SELECT sourceip, {{cp.http_uri}} AS uri, {{cp.http_status}} AS code, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.web_type}}'
  AND ({{cp.http_uri}} ILIKE '%union%select%' OR {{cp.http_uri}} ILIKE '%../..%' OR {{cp.http_uri}} ILIKE '%<script%'
       OR {{cp.http_uri}} ILIKE '%/etc/passwd%' OR {{cp.http_uri}} ILIKE '%cmd=%' OR {{cp.http_uri}} ILIKE '%jndi:%')
GROUP BY sourceip, {{cp.http_uri}}, {{cp.http_status}}
ORDER BY nb DESC
LIMIT 200
LAST 24 HOURS
```
