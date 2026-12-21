# AQL : bases de données et partages de fichiers

## Bases de données

### BDD-01 Qui s'est connecté à cette base ?

**À modifier :** `<base>`, la période (`LAST 24 HOURS`)

```sql
SELECT username, sourceip, "Database Name" AS base, SUM(eventcount) AS nb, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Database Audit'
  AND "Database Name" ILIKE '<base>'
GROUP BY username, sourceip, "Database Name"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### BDD-02 Échecs de connexion aux bases

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT username, sourceip, LOGSOURCENAME(logsourceid) AS serveur, SUM(eventcount) AS nb_echecs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Database Audit'
  AND (QIDNAME(qid) ILIKE '%fail%' OR QIDNAME(qid) ILIKE '%denied%')
GROUP BY username, sourceip, logsourceid
ORDER BY nb_echecs DESC
LIMIT 100
LAST 24 HOURS
```

### BDD-03 Qu'a fait ce compte dans la base ?

**À modifier :** `<utilisateur>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, "Database Name" AS base, "SQL Statement" AS requete
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Database Audit'
  AND username ILIKE '<utilisateur>'
ORDER BY starttime
LIMIT 1000
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### BDD-04 Modifications de droits et de comptes

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, "SQL Statement" AS requete
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Database Audit'
  AND ("SQL Statement" ILIKE 'GRANT %' OR "SQL Statement" ILIKE 'REVOKE %' OR "SQL Statement" ILIKE 'CREATE USER%'
       OR "SQL Statement" ILIKE 'ALTER USER%' OR "SQL Statement" ILIKE 'CREATE LOGIN%' OR "SQL Statement" ILIKE 'DROP USER%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### BDD-05 Suppressions et modifications de structure

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, "Database Name" AS base, "SQL Statement" AS requete
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Database Audit'
  AND ("SQL Statement" ILIKE 'DROP %' OR "SQL Statement" ILIKE 'TRUNCATE %' OR "SQL Statement" ILIKE 'ALTER TABLE%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### BDD-06 Accès à la base depuis une machine inhabituelle

Un compte applicatif ne se connecte normalement que depuis ses serveurs d'application.

**À modifier :** `<compte applicatif>`, `<serveur applicatif 1>`, `<serveur applicatif 2>`, la période (`LAST 7 DAYS`)

```sql
SELECT username, sourceip, NETWORKNAME(sourceip) AS reseau, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Database Audit'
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

**À modifier :** `<partage>`, la période (`LAST 24 HOURS`)

```sql
SELECT username, sourceip, "Share Name" AS partage, SUM(eventcount) AS nb, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" IN ('5140', '5145')
  AND "Share Name" ILIKE '%<partage>%'
GROUP BY username, sourceip, "Share Name"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### PART-02 Qui a touché à ce fichier ?

**À modifier :** `<nom du fichier>`, la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Event ID" AS numero, username, sourceip,
       "Object Name" AS fichier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" IN ('4663', '4660', '5145')
  AND "Object Name" ILIKE '%<nom du fichier>%'
ORDER BY starttime DESC
LIMIT 500
LAST 7 DAYS
```

### PART-03 Un compte lit-il ou modifie-t-il des fichiers en masse ?

Rançongiciel ou copie massive : beaucoup de fichiers distincts en peu de temps.

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT username, sourceip, UNIQUECOUNT("Object Name") AS nb_fichiers, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" IN ('4663', '5145')
GROUP BY username, sourceip
HAVING UNIQUECOUNT("Object Name") > 500
ORDER BY nb_fichiers DESC
LIMIT 50
LAST 1 HOURS
```

### PART-04 Accès aux partages d'administration

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT username, sourceip, "Share Name" AS partage, LOGSOURCENAME(logsourceid) AS machine, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '5140'
  AND ("Share Name" ILIKE '%ADMIN$' OR "Share Name" ILIKE '%C$' OR "Share Name" ILIKE '%IPC$')
GROUP BY username, sourceip, "Share Name", logsourceid
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### PART-05 Une machine parcourt-elle les partages de tout le réseau ?

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, username, UNIQUECOUNT(logsourceid) AS nb_serveurs, UNIQUECOUNT("Share Name") AS nb_partages
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '5140'
GROUP BY sourceip, username
HAVING UNIQUECOUNT(logsourceid) > 10
ORDER BY nb_serveurs DESC
LIMIT 50
LAST 1 HOURS
```

### PART-06 Suppressions de fichiers par un compte

**À modifier :** `<utilisateur>`, la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, "Object Name" AS fichier, LOGSOURCENAME(logsourceid) AS serveur
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4660'
  AND username ILIKE '<utilisateur>'
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```
