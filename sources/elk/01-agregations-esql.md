# ELK : compter et agréger (ES|QL)

ES|QL se saisit dans Discover (mode ES|QL) ou dans la console. Disponible à partir d'Elasticsearch 8.11 ;
sur une version plus ancienne, utiliser les agrégations du fichier `02-agregations-dsl.md`.
La période se règle dans le sélecteur de dates de Kibana, ou par une clause `WHERE` sur l'horodatage.

### ESQL-01 Adresses les plus actives

```esql
FROM {{idx.web_acces}}
| STATS nb = COUNT(*), nb_uri = COUNT_DISTINCT({{f.http_uri}}) BY {{f.source_ip}}
| SORT nb DESC
| LIMIT 50
```

### ESQL-02 Répartition des codes de réponse par application

```esql
FROM {{idx.web_acces}}
| STATS nb = COUNT(*) BY {{f.http_host}}, {{f.http_statut}}
| SORT nb DESC
| LIMIT 200
```

### ESQL-03 Découverte de contenu : beaucoup de 404 distincts

```esql
FROM {{idx.web_acces}}
| WHERE {{f.http_statut}} == 404
| STATS nb = COUNT(*), nb_uri = COUNT_DISTINCT({{f.http_uri}}) BY {{f.source_ip}}
| WHERE nb_uri > 100
| SORT nb_uri DESC
| LIMIT 50
```

### ESQL-04 Une attaque a-t-elle abouti : codes par chemin pour une adresse

```esql
FROM {{idx.web_acces}}
| WHERE {{f.source_ip}} == TO_IP("<ip>")
| STATS nb = COUNT(*) BY {{f.http_methode}}, {{f.http_uri}}, {{f.http_statut}}
| SORT nb DESC
| LIMIT 200
```

### ESQL-05 Courbe à la minute sur une application

```esql
FROM {{idx.web_acces}}
| WHERE {{f.http_host}} == "<hote>"
| EVAL minute = DATE_TRUNC(1 minute, {{f.horodatage}})
| STATS nb = COUNT(*), nb_sources = COUNT_DISTINCT({{f.source_ip}}) BY minute
| SORT minute
```

### ESQL-06 Taux d'erreur par application

```esql
FROM {{idx.web_acces}}
| EVAL erreur = CASE({{f.http_statut}} >= 500, 1, 0)
| STATS nb = COUNT(*), nb_erreurs = SUM(erreur) BY {{f.http_host}}
| EVAL taux = ROUND(100.0 * nb_erreurs / nb, 2)
| SORT taux DESC
| LIMIT 50
```

### ESQL-07 Agents utilisateurs rares

```esql
FROM {{idx.web_acces}}
| STATS nb = COUNT(*), nb_sources = COUNT_DISTINCT({{f.source_ip}}) BY {{f.user_agent}}
| WHERE nb_sources == 1
| SORT nb DESC
| LIMIT 100
```

### ESQL-08 Volume répondu par adresse

```esql
FROM {{idx.web_acces}}
| STATS octets = SUM({{f.http_octets}}), nb = COUNT(*) BY {{f.source_ip}}
| SORT octets DESC
| LIMIT 50
```

### ESQL-09 Pulvérisation de mots de passe

```esql
FROM {{idx.auth}}
| WHERE {{f.resultat}} == "failure"
| STATS nb_echecs = COUNT(*), nb_comptes = COUNT_DISTINCT({{f.utilisateur}}) BY {{f.source_ip}}
| WHERE nb_comptes > 10
| SORT nb_comptes DESC
| LIMIT 50
```

### ESQL-10 Force brute sur un compte

```esql
FROM {{idx.auth}}
| WHERE {{f.resultat}} == "failure"
| STATS nb_echecs = COUNT(*), nb_sources = COUNT_DISTINCT({{f.source_ip}}) BY {{f.utilisateur}}
| WHERE nb_echecs > 20
| SORT nb_echecs DESC
| LIMIT 50
```

### ESQL-11 Succès et échecs par adresse

Une adresse avec beaucoup d'échecs et au moins un succès : à traiter en premier.

```esql
FROM {{idx.auth}}
| EVAL ok = CASE({{f.resultat}} == "success", 1, 0), ko = CASE({{f.resultat}} == "failure", 1, 0)
| STATS nb_succes = SUM(ok), nb_echecs = SUM(ko) BY {{f.source_ip}}
| WHERE nb_echecs > 20 AND nb_succes > 0
| SORT nb_echecs DESC
| LIMIT 50
```

### ESQL-12 Clients DNS avec beaucoup de domaines inexistants

```esql
FROM {{idx.dns}}
| WHERE {{f.dns_code}} == "NXDOMAIN"
| STATS nb = COUNT(*), nb_domaines = COUNT_DISTINCT({{f.dns_question}}) BY {{f.source_ip}}
| WHERE nb_domaines > 100
| SORT nb_domaines DESC
| LIMIT 50
```

### ESQL-13 Noms DNS anormalement longs

```esql
FROM {{idx.dns}}
| EVAL longueur = LENGTH({{f.dns_question}})
| WHERE longueur > 60
| STATS nb = COUNT(*) BY {{f.source_ip}}, {{f.dns_question}}, longueur
| SORT longueur DESC
| LIMIT 100
```

### ESQL-14 Balayage de ports

```esql
FROM {{idx.reseau}}
| STATS nb_ports = COUNT_DISTINCT({{f.dest_port}}), nb = COUNT(*) BY {{f.source_ip}}, {{f.dest_ip}}
| WHERE nb_ports > 100
| SORT nb_ports DESC
| LIMIT 50
```

### ESQL-15 Volumes sortants par machine

```esql
FROM {{idx.reseau}}
| WHERE {{f.reseau_direction}} IN ("outbound", "egress")
| STATS octets = SUM({{f.reseau_octets}}), nb = COUNT(*) BY {{f.source_ip}}, {{f.dest_ip}}
| SORT octets DESC
| LIMIT 50
```

### ESQL-16 Règles du pare-feu applicatif les plus déclenchées

```esql
FROM {{idx.waf}}
| STATS nb = COUNT(*), nb_sources = COUNT_DISTINCT({{f.source_ip}}), nb_uri = COUNT_DISTINCT({{f.http_uri}}) BY {{f.waf_regle}}, {{f.action}}
| SORT nb DESC
| LIMIT 100
```

### ESQL-17 Candidat faux positif : une règle, beaucoup d'utilisateurs, une URI

```esql
FROM {{idx.waf}}
| STATS nb = COUNT(*), nb_sources = COUNT_DISTINCT({{f.source_ip}}) BY {{f.waf_regle}}, {{f.http_uri}}
| WHERE nb_sources > 30
| SORT nb_sources DESC
| LIMIT 50
```

### ESQL-18 Dernier document reçu par serveur

Santé de la collecte : repère les serveurs muets.

```esql
FROM {{idx.web_acces}}
| STATS dernier = MAX({{f.horodatage}}), nb = COUNT(*) BY {{f.hote}}
| SORT dernier ASC
| LIMIT 200
```
