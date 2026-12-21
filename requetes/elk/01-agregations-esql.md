# ELK : compter et agréger (ES|QL)

ES|QL se saisit dans Discover (mode ES|QL) ou dans la console. Disponible à partir d'Elasticsearch 8.11 ;
sur une version plus ancienne, utiliser les agrégations du fichier `02-agregations-dsl.md`.
La période se règle dans le sélecteur de dates de Kibana, ou par une clause `WHERE` sur l'horodatage.

### ESQL-01 Adresses les plus actives

**À modifier :** rien, sauf la période dans l'interface

```esql
FROM logs-web.access-*
| STATS nb = COUNT(*), nb_uri = COUNT_DISTINCT(url.path) BY source.ip
| SORT nb DESC
| LIMIT 50
```

### ESQL-02 Répartition des codes de réponse par application

**À modifier :** rien, sauf la période dans l'interface

```esql
FROM logs-web.access-*
| STATS nb = COUNT(*) BY url.domain, http.response.status_code
| SORT nb DESC
| LIMIT 200
```

### ESQL-03 Découverte de contenu : beaucoup de 404 distincts

**À modifier :** le seuil

```esql
FROM logs-web.access-*
| WHERE http.response.status_code == 404
| STATS nb = COUNT(*), nb_uri = COUNT_DISTINCT(url.path) BY source.ip
| WHERE nb_uri > 100
| SORT nb_uri DESC
| LIMIT 50
```

### ESQL-04 Une attaque a-t-elle abouti : codes par chemin pour une adresse

**À modifier :** `<ip>`

```esql
FROM logs-web.access-*
| WHERE source.ip == TO_IP("<ip>")
| STATS nb = COUNT(*) BY http.request.method, url.path, http.response.status_code
| SORT nb DESC
| LIMIT 200
```

### ESQL-05 Courbe à la minute sur une application

**À modifier :** `<hote>`

```esql
FROM logs-web.access-*
| WHERE url.domain == "<hote>"
| EVAL minute = DATE_TRUNC(1 minute, @timestamp)
| STATS nb = COUNT(*), nb_sources = COUNT_DISTINCT(source.ip) BY minute
| SORT minute
```

### ESQL-06 Taux d'erreur par application

**À modifier :** rien, sauf la période dans l'interface

```esql
FROM logs-web.access-*
| EVAL erreur = CASE(http.response.status_code >= 500, 1, 0)
| STATS nb = COUNT(*), nb_erreurs = SUM(erreur) BY url.domain
| EVAL taux = ROUND(100.0 * nb_erreurs / nb, 2)
| SORT taux DESC
| LIMIT 50
```

### ESQL-07 Agents utilisateurs rares

**À modifier :** le seuil

```esql
FROM logs-web.access-*
| STATS nb = COUNT(*), nb_sources = COUNT_DISTINCT(source.ip) BY user_agent.original
| WHERE nb_sources == 1
| SORT nb DESC
| LIMIT 100
```

### ESQL-08 Volume répondu par adresse

**À modifier :** rien, sauf la période dans l'interface

```esql
FROM logs-web.access-*
| STATS octets = SUM(http.response.body.bytes), nb = COUNT(*) BY source.ip
| SORT octets DESC
| LIMIT 50
```

### ESQL-09 Pulvérisation de mots de passe

**À modifier :** le seuil

```esql
FROM logs-auth-*
| WHERE event.outcome == "failure"
| STATS nb_echecs = COUNT(*), nb_comptes = COUNT_DISTINCT(user.name) BY source.ip
| WHERE nb_comptes > 10
| SORT nb_comptes DESC
| LIMIT 50
```

### ESQL-10 Force brute sur un compte

**À modifier :** le seuil

```esql
FROM logs-auth-*
| WHERE event.outcome == "failure"
| STATS nb_echecs = COUNT(*), nb_sources = COUNT_DISTINCT(source.ip) BY user.name
| WHERE nb_echecs > 20
| SORT nb_echecs DESC
| LIMIT 50
```

### ESQL-11 Succès et échecs par adresse

Une adresse avec beaucoup d'échecs et au moins un succès : à traiter en premier.

**À modifier :** le seuil

```esql
FROM logs-auth-*
| EVAL ok = CASE(event.outcome == "success", 1, 0), ko = CASE(event.outcome == "failure", 1, 0)
| STATS nb_succes = SUM(ok), nb_echecs = SUM(ko) BY source.ip
| WHERE nb_echecs > 20 AND nb_succes > 0
| SORT nb_echecs DESC
| LIMIT 50
```

### ESQL-12 Clients DNS avec beaucoup de domaines inexistants

**À modifier :** le seuil

```esql
FROM logs-dns-*
| WHERE dns.response_code == "NXDOMAIN"
| STATS nb = COUNT(*), nb_domaines = COUNT_DISTINCT(dns.question.name) BY source.ip
| WHERE nb_domaines > 100
| SORT nb_domaines DESC
| LIMIT 50
```

### ESQL-13 Noms DNS anormalement longs

**À modifier :** rien, sauf la période dans l'interface

```esql
FROM logs-dns-*
| EVAL longueur = LENGTH(dns.question.name)
| WHERE longueur > 60
| STATS nb = COUNT(*) BY source.ip, dns.question.name, longueur
| SORT longueur DESC
| LIMIT 100
```

### ESQL-14 Balayage de ports

**À modifier :** le seuil

```esql
FROM logs-network-*
| STATS nb_ports = COUNT_DISTINCT(destination.port), nb = COUNT(*) BY source.ip, destination.ip
| WHERE nb_ports > 100
| SORT nb_ports DESC
| LIMIT 50
```

### ESQL-15 Volumes sortants par machine

**À modifier :** rien, sauf la période dans l'interface

```esql
FROM logs-network-*
| WHERE network.direction IN ("outbound", "egress")
| STATS octets = SUM(network.bytes), nb = COUNT(*) BY source.ip, destination.ip
| SORT octets DESC
| LIMIT 50
```

### ESQL-16 Règles du pare-feu applicatif les plus déclenchées

**À modifier :** rien, sauf la période dans l'interface

```esql
FROM logs-waf-*
| STATS nb = COUNT(*), nb_sources = COUNT_DISTINCT(source.ip), nb_uri = COUNT_DISTINCT(url.path) BY rule.name, event.action
| SORT nb DESC
| LIMIT 100
```

### ESQL-17 Candidat faux positif : une règle, beaucoup d'utilisateurs, une URI

**À modifier :** le seuil

```esql
FROM logs-waf-*
| STATS nb = COUNT(*), nb_sources = COUNT_DISTINCT(source.ip) BY rule.name, url.path
| WHERE nb_sources > 30
| SORT nb_sources DESC
| LIMIT 50
```

### ESQL-18 Dernier document reçu par serveur

Santé de la collecte : repère les serveurs muets.

**À modifier :** rien, sauf la période dans l'interface

```esql
FROM logs-web.access-*
| STATS dernier = MAX(@timestamp), nb = COUNT(*) BY host.name
| SORT dernier ASC
| LIMIT 200
```
