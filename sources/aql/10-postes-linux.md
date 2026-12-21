# AQL : postes de travail, protection des postes et Linux

## Protection des postes (antivirus, EDR)

### EDR-01 Qu'est-ce que la protection a détecté sur cette machine ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.edr_menace}} AS menace, {{cp.fichier_chemin}} AS fichier,
       {{cp.edr_action}} AS action, username
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.edr_type}}'
  AND (sourceip = '<ip>' OR LOGSOURCENAME(logsourceid) ILIKE '%<nom de la machine>%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### EDR-02 Quelles menaces n'ont pas été neutralisées ?

```sql
SELECT sourceip, username, {{cp.edr_menace}} AS menace, {{cp.fichier_chemin}} AS fichier, {{cp.edr_action}} AS action, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.edr_type}}'
  AND NOT ({{cp.edr_action}} ILIKE '%<action de neutralisation>%')
GROUP BY sourceip, username, {{cp.edr_menace}}, {{cp.fichier_chemin}}, {{cp.edr_action}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### EDR-03 Cette menace est-elle présente sur d'autres machines ?

```sql
SELECT sourceip, username, {{cp.edr_action}} AS action, SUM(eventcount) AS nb, DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.edr_type}}'
  AND ({{cp.edr_menace}} ILIKE '%<menace>%' OR {{cp.fichier_empreinte}} = '<empreinte>')
GROUP BY sourceip, username, {{cp.edr_action}}
ORDER BY premier
LIMIT 200
LAST 30 DAYS
```

### EDR-04 Quelles machines cumulent le plus de détections ?

```sql
SELECT sourceip, UNIQUECOUNT({{cp.edr_menace}}) AS nb_menaces, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.edr_type}}'
GROUP BY sourceip
ORDER BY nb_menaces DESC
LIMIT 50
LAST 7 DAYS
```

### EDR-05 Quelles machines ne remontent plus rien ?

Agent arrêté ou désinstallé : dernière remontée par machine, les plus anciennes d'abord.

```sql
SELECT sourceip, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS derniere_remontee, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.edr_type}}'
GROUP BY sourceip
ORDER BY derniere_remontee
LIMIT 200
LAST 30 DAYS
```

## Postes Windows

### POSTE-01 Quels programmes cet utilisateur a-t-il lancés ?

Suppose l'audit de création de processus (4688).

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_processus_parent}} AS parent, {{cp.win_processus}} AS processus,
       {{cp.win_ligne_commande}} AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4688'
  AND username ILIKE '<utilisateur>'
ORDER BY starttime
LIMIT 1000
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```

### POSTE-02 Une application de bureautique a-t-elle lancé un interpréteur de commandes ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, {{cp.win_processus_parent}} AS parent,
       {{cp.win_processus}} AS processus, {{cp.win_ligne_commande}} AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4688'
  AND ({{cp.win_processus_parent}} ILIKE '%winword%' OR {{cp.win_processus_parent}} ILIKE '%excel%'
       OR {{cp.win_processus_parent}} ILIKE '%outlook%' OR {{cp.win_processus_parent}} ILIKE '%acrord%')
  AND ({{cp.win_processus}} ILIKE '%cmd.exe' OR {{cp.win_processus}} ILIKE '%powershell%' OR {{cp.win_processus}} ILIKE '%wscript%'
       OR {{cp.win_processus}} ILIKE '%mshta%' OR {{cp.win_processus}} ILIKE '%rundll32%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### POSTE-03 Lignes de commande PowerShell suspectes

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, {{cp.win_ligne_commande}} AS commande,
       LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4688'
  AND {{cp.win_processus}} ILIKE '%powershell%'
  AND ({{cp.win_ligne_commande}} ILIKE '%-enc%' OR {{cp.win_ligne_commande}} ILIKE '%downloadstring%'
       OR {{cp.win_ligne_commande}} ILIKE '%invoke-expression%' OR {{cp.win_ligne_commande}} ILIKE '%bypass%'
       OR {{cp.win_ligne_commande}} ILIKE '%hidden%' OR {{cp.win_ligne_commande}} ILIKE '%frombase64string%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### POSTE-04 Services et tâches planifiées créés récemment

Événements 7045 (service installé) et 4698 (tâche planifiée créée) : deux moyens classiques de persistance.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_event_id}} AS numero, username,
       {{cp.win_service}} AS nom, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('7045', '4698')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### POSTE-05 Qui a ouvert une session sur cette machine ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, {{cp.win_logon_type}} AS type_session
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND LOGSOURCENAME(logsourceid) ILIKE '%<nom de la machine>%'
  AND {{cp.win_event_id}} = '4624'
  AND {{cp.win_logon_type}} IN ('2', '3', '10')
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

## Linux

### LINUX-01 Qui s'est connecté en SSH à ce serveur ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, QIDNAME(qid) AS evenement
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND LOGSOURCENAME(logsourceid) ILIKE '%<nom du serveur>%'
  AND UTF8(payload) ILIKE '%sshd%'
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### LINUX-02 Force brute SSH : quelles adresses, quels serveurs ?

```sql
SELECT sourceip, UNIQUECOUNT(username) AS nb_comptes, UNIQUECOUNT(logsourceid) AS nb_serveurs, SUM(eventcount) AS nb_echecs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND UTF8(payload) ILIKE '%sshd%'
  AND (UTF8(payload) ILIKE '%Failed password%' OR UTF8(payload) ILIKE '%Invalid user%')
GROUP BY sourceip
ORDER BY nb_echecs DESC
LIMIT 50
LAST 24 HOURS
```

### LINUX-03 Une connexion SSH a-t-elle réussi après des échecs depuis cette adresse ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, QIDNAME(qid) AS evenement
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND sourceip = '<ip>'
  AND UTF8(payload) ILIKE '%sshd%'
ORDER BY starttime
LIMIT 1000
LAST 24 HOURS
```

### LINUX-04 Quelles commandes ont été lancées avec sudo ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur,
       {{cp.linux_commande}} AS commande
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND UTF8(payload) ILIKE '%sudo%COMMAND=%'
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### LINUX-05 Connexions directes en root

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, LOGSOURCENAME(logsourceid) AS serveur, QIDNAME(qid) AS evenement
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND username = 'root'
  AND UTF8(payload) ILIKE '%Accepted%'
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### LINUX-06 Comptes créés ou modifiés

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCENAME(logsourceid) AS serveur, UTF8(payload) AS brut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND (UTF8(payload) ILIKE '%useradd%' OR UTF8(payload) ILIKE '%usermod%' OR UTF8(payload) ILIKE '%passwd%changed%'
       OR UTF8(payload) ILIKE '%groupadd%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### LINUX-07 Commandes d'un utilisateur sur un créneau

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCENAME(logsourceid) AS serveur, {{cp.linux_commande}} AS commande
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND username = '<utilisateur>'
  AND {{cp.linux_commande}} IS NOT NULL
ORDER BY starttime
LIMIT 1000
START '2026-01-15 08:00' STOP '2026-01-15 10:00'
```
