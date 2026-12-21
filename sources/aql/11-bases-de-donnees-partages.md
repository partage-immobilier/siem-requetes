# AQL : bases de données et partages de fichiers

## Bases de données

### BDD-01 Qui s'est connecté à cette base ?

```sql
SELECT username, sourceip, {{cp.bdd_base}} AS base, SUM(eventcount) AS nb, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.bdd_type}}'
  AND {{cp.bdd_base}} ILIKE '<base>'
GROUP BY username, sourceip, {{cp.bdd_base}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### BDD-02 Échecs de connexion aux bases

```sql
SELECT username, sourceip, LOGSOURCENAME(logsourceid) AS serveur, SUM(eventcount) AS nb_echecs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.bdd_type}}'
  AND (QIDNAME(qid) ILIKE '%fail%' OR QIDNAME(qid) ILIKE '%denied%')
GROUP BY username, sourceip, logsourceid
ORDER BY nb_echecs DESC
LIMIT 100
LAST 24 HOURS
```

### BDD-03 Qu'a fait ce compte dans la base ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, {{cp.bdd_base}} AS base, {{cp.bdd_requete}} AS requete
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.bdd_type}}'
  AND username ILIKE '<utilisateur>'
ORDER BY starttime
LIMIT 1000
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### BDD-04 Modifications de droits et de comptes

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, {{cp.bdd_requete}} AS requete
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.bdd_type}}'
  AND ({{cp.bdd_requete}} ILIKE 'GRANT %' OR {{cp.bdd_requete}} ILIKE 'REVOKE %' OR {{cp.bdd_requete}} ILIKE 'CREATE USER%'
       OR {{cp.bdd_requete}} ILIKE 'ALTER USER%' OR {{cp.bdd_requete}} ILIKE 'CREATE LOGIN%' OR {{cp.bdd_requete}} ILIKE 'DROP USER%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### BDD-05 Suppressions et modifications de structure

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, {{cp.bdd_base}} AS base, {{cp.bdd_requete}} AS requete
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.bdd_type}}'
  AND ({{cp.bdd_requete}} ILIKE 'DROP %' OR {{cp.bdd_requete}} ILIKE 'TRUNCATE %' OR {{cp.bdd_requete}} ILIKE 'ALTER TABLE%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### BDD-06 Accès à la base depuis une machine inhabituelle

Un compte applicatif ne se connecte normalement que depuis ses serveurs d'application.

```sql
SELECT username, sourceip, NETWORKNAME(sourceip) AS reseau, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.bdd_type}}'
  AND username ILIKE '<compte applicatif>'
  AND sourceip NOT IN ('<serveur applicatif 1>', '<serveur applicatif 2>')
GROUP BY username, sourceip
ORDER BY nb DESC
LIMIT 50
LAST 7 DAYS
```

## Partages de fichiers

Événements 5140 et 5145 (accès à un partage), 4663 (accès à un objet), 4660 (suppression).

### PART-01 Qui a accédé à ce partage ?

```sql
SELECT username, sourceip, {{cp.partage_nom}} AS partage, SUM(eventcount) AS nb, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('5140', '5145')
  AND {{cp.partage_nom}} ILIKE '%<partage>%'
GROUP BY username, sourceip, {{cp.partage_nom}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### PART-02 Qui a touché à ce fichier ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_event_id}} AS numero, username, sourceip,
       {{cp.partage_fichier}} AS fichier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('4663', '4660', '5145')
  AND {{cp.partage_fichier}} ILIKE '%<nom du fichier>%'
ORDER BY starttime DESC
LIMIT 500
LAST 7 DAYS
```

### PART-03 Un compte lit-il ou modifie-t-il des fichiers en masse ?

Rançongiciel ou copie massive : beaucoup de fichiers distincts en peu de temps.

```sql
SELECT username, sourceip, UNIQUECOUNT({{cp.partage_fichier}}) AS nb_fichiers, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('4663', '5145')
GROUP BY username, sourceip
HAVING UNIQUECOUNT({{cp.partage_fichier}}) > 500
ORDER BY nb_fichiers DESC
LIMIT 50
LAST 1 HOURS
```

### PART-04 Accès aux partages d'administration

```sql
SELECT username, sourceip, {{cp.partage_nom}} AS partage, LOGSOURCENAME(logsourceid) AS machine, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '5140'
  AND ({{cp.partage_nom}} ILIKE '%ADMIN$' OR {{cp.partage_nom}} ILIKE '%C$' OR {{cp.partage_nom}} ILIKE '%IPC$')
GROUP BY username, sourceip, {{cp.partage_nom}}, logsourceid
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### PART-05 Une machine parcourt-elle les partages de tout le réseau ?

```sql
SELECT sourceip, username, UNIQUECOUNT(logsourceid) AS nb_serveurs, UNIQUECOUNT({{cp.partage_nom}}) AS nb_partages
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '5140'
GROUP BY sourceip, username
HAVING UNIQUECOUNT(logsourceid) > 10
ORDER BY nb_serveurs DESC
LIMIT 50
LAST 1 HOURS
```

### PART-06 Suppressions de fichiers par un compte

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, {{cp.partage_fichier}} AS fichier, LOGSOURCENAME(logsourceid) AS serveur
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4660'
  AND username ILIKE '<utilisateur>'
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```
