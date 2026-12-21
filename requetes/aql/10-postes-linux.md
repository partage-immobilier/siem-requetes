# AQL : postes de travail, protection des postes et Linux

## Protection des postes (antivirus, EDR)

### EDR-01 Qu'est-ce que la protection a détecté sur cette machine ?

**À modifier :** `<ip>`, `<nom de la machine>`, la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Threat Name" AS menace, "File Path" AS fichier,
       "EDR Action" AS action, username
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Endpoint Protection'
  AND (sourceip = '<ip>' OR LOGSOURCENAME(logsourceid) ILIKE '%<nom de la machine>%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### EDR-02 Quelles menaces n'ont pas été neutralisées ?

**À modifier :** `<action de neutralisation>`, la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, username, "Threat Name" AS menace, "File Path" AS fichier, "EDR Action" AS action, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Endpoint Protection'
  AND NOT ("EDR Action" ILIKE '%<action de neutralisation>%')
GROUP BY sourceip, username, "Threat Name", "File Path", "EDR Action"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### EDR-03 Cette menace est-elle présente sur d'autres machines ?

**À modifier :** `<menace>`, `<empreinte>`, la période (`LAST 30 DAYS`)

```sql
SELECT sourceip, username, "EDR Action" AS action, SUM(eventcount) AS nb, DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Endpoint Protection'
  AND ("Threat Name" ILIKE '%<menace>%' OR "File Hash" = '<empreinte>')
GROUP BY sourceip, username, "EDR Action"
ORDER BY premier
LIMIT 200
LAST 30 DAYS
```

### EDR-04 Quelles machines cumulent le plus de détections ?

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT sourceip, UNIQUECOUNT("Threat Name") AS nb_menaces, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Endpoint Protection'
GROUP BY sourceip
ORDER BY nb_menaces DESC
LIMIT 50
LAST 7 DAYS
```

### EDR-05 Quelles machines ne remontent plus rien ?

Agent arrêté ou désinstallé : dernière remontée par machine, les plus anciennes d'abord.

**À modifier :** la période (`LAST 30 DAYS`)

```sql
SELECT sourceip, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS derniere_remontee, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Endpoint Protection'
GROUP BY sourceip
ORDER BY derniere_remontee
LIMIT 200
LAST 30 DAYS
```

## Postes Windows

### POSTE-01 Quels programmes cet utilisateur a-t-il lancés ?

Suppose l'audit de création de processus (4688).

**À modifier :** `<utilisateur>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Parent Process Name" AS parent, "Process Name" AS processus,
       "Command Line" AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4688'
  AND username ILIKE '<utilisateur>'
ORDER BY starttime
LIMIT 1000
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### POSTE-02 Une application de bureautique a-t-elle lancé un interpréteur de commandes ?

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, "Parent Process Name" AS parent,
       "Process Name" AS processus, "Command Line" AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4688'
  AND ("Parent Process Name" ILIKE '%winword%' OR "Parent Process Name" ILIKE '%excel%'
       OR "Parent Process Name" ILIKE '%outlook%' OR "Parent Process Name" ILIKE '%acrord%')
  AND ("Process Name" ILIKE '%cmd.exe' OR "Process Name" ILIKE '%powershell%' OR "Process Name" ILIKE '%wscript%'
       OR "Process Name" ILIKE '%mshta%' OR "Process Name" ILIKE '%rundll32%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### POSTE-03 Lignes de commande PowerShell suspectes

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, "Command Line" AS commande,
       LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4688'
  AND "Process Name" ILIKE '%powershell%'
  AND ("Command Line" ILIKE '%-enc%' OR "Command Line" ILIKE '%downloadstring%'
       OR "Command Line" ILIKE '%invoke-expression%' OR "Command Line" ILIKE '%bypass%'
       OR "Command Line" ILIKE '%hidden%' OR "Command Line" ILIKE '%frombase64string%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### POSTE-04 Services et tâches planifiées créés récemment

Événements 7045 (service installé) et 4698 (tâche planifiée créée) : deux moyens classiques de persistance.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Event ID" AS numero, username,
       "Service Name" AS nom, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" IN ('7045', '4698')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### POSTE-05 Qui a ouvert une session sur cette machine ?

**À modifier :** `<nom de la machine>`, la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, "Logon Type" AS type_session
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND LOGSOURCENAME(logsourceid) ILIKE '%<nom de la machine>%'
  AND "Event ID" = '4624'
  AND "Logon Type" IN ('2', '3', '10')
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

## Linux

### LINUX-01 Qui s'est connecté en SSH à ce serveur ?

**À modifier :** `<nom du serveur>`, la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, QIDNAME(qid) AS evenement
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND LOGSOURCENAME(logsourceid) ILIKE '%<nom du serveur>%'
  AND UTF8(payload) ILIKE '%sshd%'
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### LINUX-02 Force brute SSH : quelles adresses, quels serveurs ?

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, UNIQUECOUNT(username) AS nb_comptes, UNIQUECOUNT(logsourceid) AS nb_serveurs, SUM(eventcount) AS nb_echecs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND UTF8(payload) ILIKE '%sshd%'
  AND (UTF8(payload) ILIKE '%Failed password%' OR UTF8(payload) ILIKE '%Invalid user%')
GROUP BY sourceip
ORDER BY nb_echecs DESC
LIMIT 50
LAST 24 HOURS
```

### LINUX-03 Une connexion SSH a-t-elle réussi après des échecs depuis cette adresse ?

**À modifier :** `<ip>`, la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, QIDNAME(qid) AS evenement
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND sourceip = '<ip>'
  AND UTF8(payload) ILIKE '%sshd%'
ORDER BY starttime
LIMIT 1000
LAST 24 HOURS
```

### LINUX-04 Quelles commandes ont été lancées avec sudo ?

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur,
       "Command" AS commande
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND UTF8(payload) ILIKE '%sudo%COMMAND=%'
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### LINUX-05 Connexions directes en root

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, LOGSOURCENAME(logsourceid) AS serveur, QIDNAME(qid) AS evenement
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND username = 'root'
  AND UTF8(payload) ILIKE '%Accepted%'
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### LINUX-06 Comptes créés ou modifiés

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCENAME(logsourceid) AS serveur, UTF8(payload) AS brut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND (UTF8(payload) ILIKE '%useradd%' OR UTF8(payload) ILIKE '%usermod%' OR UTF8(payload) ILIKE '%passwd%changed%'
       OR UTF8(payload) ILIKE '%groupadd%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### LINUX-07 Commandes d'un utilisateur sur un créneau

**À modifier :** `<utilisateur>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCENAME(logsourceid) AS serveur, "Command" AS commande
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND username = '<utilisateur>'
  AND "Command" IS NOT NULL
ORDER BY starttime
LIMIT 1000
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```
