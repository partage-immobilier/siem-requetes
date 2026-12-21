# AQL : détections, postes, serveurs et web

Même format : technique, sources, faux positifs connus, requête.

## Windows

### DET-WIN-01 Accès à la mémoire du processus d'authentification

**Technique :** T1003.001. **Sources :** audit de création de processus (4688) avec ligne de commande.
**Faux positifs :** outils de diagnostic lancés par le support.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, "Process Name" AS processus,
       "Command Line" AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4688'
  AND ("Command Line" ILIKE '%comsvcs%MiniDump%' OR "Command Line" ILIKE '%procdump%lsass%'
       OR "Command Line" ILIKE '%sekurlsa%' OR "Command Line" ILIKE '%lsass.dmp%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-WIN-02 Copie de la base de l'annuaire

**Technique :** T1003.003. **Sources :** 4688 sur les contrôleurs de domaine. **Faux positifs :** sauvegarde ou promotion d'un contrôleur.

**À modifier :** la période (`LAST 30 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, "Command Line" AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4688'
  AND ("Command Line" ILIKE '%ntdsutil%ifm%' OR "Command Line" ILIKE '%ntds.dit%'
       OR "Command Line" ILIKE '%vssadmin%create%shadow%' OR "Command Line" ILIKE '%diskshadow%')
ORDER BY starttime DESC
LIMIT 100
LAST 30 DAYS
```

### DET-WIN-03 Suppression des copies de sauvegarde locales

**Technique :** T1490. **Sources :** 4688. **Faux positifs :** très rares ; nettoyage de disque par un administrateur.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, "Command Line" AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4688'
  AND ("Command Line" ILIKE '%vssadmin%delete%shadows%' OR "Command Line" ILIKE '%wmic%shadowcopy%delete%'
       OR "Command Line" ILIKE '%bcdedit%recoveryenabled%no%' OR "Command Line" ILIKE '%wbadmin%delete%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-WIN-04 Effacement des journaux

**Technique :** T1070.001. **Sources :** journal de sécurité (1102) et journal système (104). **Faux positifs :** maintenance déclarée.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Event ID" AS numero, username, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" IN ('1102', '104')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-WIN-05 Reconnaissance du domaine en ligne de commande

**Technique :** T1087.002, T1069.002, T1018, T1482. **Sources :** 4688. **Faux positifs :** scripts d'administration ; regarder le compte et l'heure.

**À modifier :** la période (`LAST 24 HOURS`), le seuil

```sql
SELECT username, LOGSOURCENAME(logsourceid) AS machine, UNIQUECOUNT("Command Line") AS nb_commandes,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS debut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4688'
  AND ("Command Line" ILIKE '%net%group%/domain%' OR "Command Line" ILIKE '%net%user%/domain%'
       OR "Command Line" ILIKE '%nltest%' OR "Command Line" ILIKE '%dsquery%'
       OR "Command Line" ILIKE '%whoami%/all%' OR "Command Line" ILIKE '%adfind%')
GROUP BY username, logsourceid
HAVING UNIQUECOUNT("Command Line") >= 3
ORDER BY nb_commandes DESC
LIMIT 50
LAST 24 HOURS
```

### DET-WIN-06 Exécution à distance par service ou par instrumentation de gestion

**Technique :** T1021.002, T1047, T1569.002. **Sources :** 4688 et 7045. **Faux positifs :** outils de télédistribution.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Event ID" AS numero, username,
       "Parent Process Name" AS parent, "Command Line" AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND (("Event ID" = '4688' AND ("Parent Process Name" ILIKE '%wmiprvse%' OR "Parent Process Name" ILIKE '%psexesvc%'
        OR "Command Line" ILIKE '%wmic%/node:%' OR "Command Line" ILIKE '%\\\\127.0.0.1\\ADMIN$%'))
       OR ("Event ID" = '7045' AND "Service Name" ILIKE '%psexe%'))
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### DET-WIN-07 Tâche planifiée créée pour lancer un interpréteur

**Technique :** T1053.005. **Sources :** 4698 ou 4688. **Faux positifs :** tâches d'exploitation ; recenser les légitimes.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, "Command Line" AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4688'
  AND "Command Line" ILIKE '%schtasks%/create%'
  AND ("Command Line" ILIKE '%powershell%' OR "Command Line" ILIKE '%cmd%/c%' OR "Command Line" ILIKE '%\\temp\\%'
       OR "Command Line" ILIKE '%\\appdata\\%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-WIN-08 Nouveau compte local ajouté aux administrateurs

**Technique :** T1136.001, T1098. **Sources :** journal de sécurité des postes et serveurs (4720, 4732). **Faux positifs :** installation de logiciel, support.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Event ID" AS numero, username AS auteur,
       "Target Username" AS compte, "Group Name" AS groupe, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND ("Event ID" = '4720' OR ("Event ID" = '4732' AND "Group Name" ILIKE '%admin%'))
  AND NOT (LOGSOURCEGROUPNAME(devicegrouplist) = 'Domain Controllers')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### DET-WIN-09 Désactivation de la protection ou du pare-feu local

**Technique :** T1562.001, T1562.004. **Sources :** 4688. **Faux positifs :** dépannage par le support.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, "Command Line" AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4688'
  AND ("Command Line" ILIKE '%Set-MpPreference%Disable%' OR "Command Line" ILIKE '%netsh%firewall%off%'
       OR "Command Line" ILIKE '%netsh%advfirewall%state off%' OR "Command Line" ILIKE '%sc%stop%windefend%'
       OR "Command Line" ILIKE '%auditpol%/clear%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-WIN-10 Téléchargement par un outil détourné du système

**Technique :** T1105, T1218. **Sources :** 4688. **Faux positifs :** scripts d'installation.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, "Command Line" AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4688'
  AND ("Command Line" ILIKE '%certutil%urlcache%' OR "Command Line" ILIKE '%bitsadmin%/transfer%'
       OR "Command Line" ILIKE '%mshta%http%' OR "Command Line" ILIKE '%regsvr32%/i:http%'
       OR "Command Line" ILIKE '%rundll32%javascript%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

## Linux

### DET-LIN-01 Serveur web ou applicatif qui lance un interpréteur de commandes

**Technique :** T1505.003, T1059.004. **Sources :** audit des commandes Linux. **Faux positifs :** applications qui appellent des scripts système.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, "Command" AS commande
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND username IN ('www-data', 'apache', 'nginx', 'tomcat', 'httpd')
  AND ("Command" ILIKE '%/bin/sh%' OR "Command" ILIKE '%/bin/bash%' OR "Command" ILIKE '%whoami%'
       OR "Command" ILIKE '%wget %' OR "Command" ILIKE '%curl %' OR "Command" ILIKE '%nc %')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### DET-LIN-02 Ajout d'une clé SSH autorisée

**Technique :** T1098.004. **Sources :** audit des fichiers ou des commandes. **Faux positifs :** outil de gestion de configuration.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, UTF8(payload) AS brut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND UTF8(payload) ILIKE '%authorized_keys%'
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-LIN-03 Modification des droits d'élévation

**Technique :** T1548.003. **Sources :** audit des fichiers ou des commandes. **Faux positifs :** administration normale, à recouper avec un changement prévu.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, UTF8(payload) AS brut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND (UTF8(payload) ILIKE '%/etc/sudoers%' OR UTF8(payload) ILIKE '%NOPASSWD%' OR UTF8(payload) ILIKE '%chmod%+s%'
       OR UTF8(payload) ILIKE '%setcap%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-LIN-04 Tâche planifiée ajoutée ou modifiée

**Technique :** T1053.003. **Sources :** journal système ou audit. **Faux positifs :** déploiements.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, UTF8(payload) AS brut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND (UTF8(payload) ILIKE '%crontab%REPLACE%' OR UTF8(payload) ILIKE '%/etc/cron%' OR UTF8(payload) ILIKE '%crontab -e%'
       OR UTF8(payload) ILIKE '%systemctl%enable%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-LIN-05 Chargement d'un module du noyau

**Technique :** T1547.006. **Sources :** audit des commandes. **Faux positifs :** installation de pilotes.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, "Command" AS commande
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND ("Command" ILIKE '%insmod %' OR "Command" ILIKE '%modprobe %' OR "Command" ILIKE '%rmmod %')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-LIN-06 Arrêt de la journalisation ou de l'audit

**Technique :** T1562.001, T1070.002. **Sources :** journal système. **Faux positifs :** redémarrage de service pendant une maintenance.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, UTF8(payload) AS brut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND (UTF8(payload) ILIKE '%auditd%stop%' OR UTF8(payload) ILIKE '%rsyslog%stop%' OR UTF8(payload) ILIKE '%auditctl -D%'
       OR UTF8(payload) ILIKE '%history -c%' OR UTF8(payload) ILIKE '%/var/log/%rm %')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-LIN-07 Commande de destruction de données

**Technique :** T1485, T1561. **Sources :** audit des commandes. **Faux positifs :** mise au rebut d'un disque.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, "Command" AS commande
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND ("Command" ILIKE '%rm -rf /%' OR "Command" ILIKE '%dd if=/dev/zero%' OR "Command" ILIKE '%shred %'
       OR "Command" ILIKE '%mkfs%' OR "Command" ILIKE '%wipefs%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-LIN-08 Envoi de fichier vers l'extérieur en ligne de commande

**Technique :** T1048, T1567. **Sources :** audit des commandes. **Faux positifs :** scripts de transfert d'exploitation.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, "Command" AS commande
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Linux OS'
  AND ("Command" ILIKE '%curl%-T %' OR "Command" ILIKE '%curl%--upload-file%' OR "Command" ILIKE '%curl%-F %@%'
       OR "Command" ILIKE '%scp %@%' OR "Command" ILIKE '%rsync %@%' OR "Command" ILIKE '%base64%|%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

## Web

### DET-WEB-01 Reconnaissance automatisée : rafale d'erreurs 4xx

**Technique :** T1595.003. **Sources :** serveur web ou proxy inverse. **Faux positifs :** robots d'indexation, liens cassés très consultés.

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, UNIQUECOUNT("HTTP URI") AS nb_uri, SUM(eventcount) AS nb_erreurs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Apache HTTP Server'
  AND "HTTP Status" IN ('400', '401', '403', '404', '405')
GROUP BY sourceip
HAVING UNIQUECOUNT("HTTP URI") > 200
ORDER BY nb_uri DESC
LIMIT 50
LAST 1 HOURS
```

### DET-WEB-02 Agent utilisateur d'un outil d'attaque ou de commande à distance

**Technique :** T1071.001. **Sources :** serveur web, proxy. **Faux positifs :** tests d'intrusion autorisés.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, "HTTP User Agent" AS agent, SUM(eventcount) AS nb, UNIQUECOUNT("HTTP Host") AS nb_sites
FROM events
WHERE LOGSOURCETYPENAME(devicetype) IN ('Apache HTTP Server', 'Web Proxy')
  AND REFERENCESETCONTAINS('Suspicious_User_Agents', "HTTP User Agent")
GROUP BY sourceip, "HTTP User Agent"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-WEB-03 Porte dérobée web : un script appelé par très peu d'adresses

**Technique :** T1505.003. **Sources :** serveur web. **Faux positifs :** pages d'administration peu fréquentées.

**À modifier :** la période (`LAST 7 DAYS`), le seuil

```sql
SELECT "HTTP Host" AS application, "HTTP URI" AS uri, UNIQUECOUNT(sourceip) AS nb_adresses, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Apache HTTP Server'
  AND "HTTP Status" = '200'
  AND "HTTP Method" = 'POST'
  AND ("HTTP URI" ILIKE '%.php' OR "HTTP URI" ILIKE '%.jsp' OR "HTTP URI" ILIKE '%.aspx')
GROUP BY "HTTP Host", "HTTP URI"
HAVING UNIQUECOUNT(sourceip) <= 2 AND SUM(eventcount) > 10
ORDER BY nb DESC
LIMIT 100
LAST 7 DAYS
```

### DET-WEB-04 Tentative d'exploitation suivie d'une réponse positive

**Technique :** T1190. **Sources :** WAF en mode passif et serveur web. **Faux positifs :** signature trop large sur une page légitime.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, "HTTP Host" AS application, "HTTP URI" AS uri, "WAF Signature" AS signature, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'WAF'
  AND "WAF Action" = 'detect'
  AND "HTTP Status" = '200'
GROUP BY sourceip, "HTTP Host", "HTTP URI", "WAF Signature"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-WEB-05 Force brute sur une page d'authentification

**Technique :** T1110. **Sources :** serveur web. **Faux positifs :** application mobile qui réessaie en boucle.

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, "HTTP Host" AS application, "HTTP URI" AS uri, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Apache HTTP Server'
  AND "HTTP Method" = 'POST'
  AND ("HTTP URI" ILIKE '%login%' OR "HTTP URI" ILIKE '%signin%' OR "HTTP URI" ILIKE '%auth%')
GROUP BY sourceip, "HTTP Host", "HTTP URI"
HAVING SUM(eventcount) > 100
ORDER BY nb DESC
LIMIT 50
LAST 1 HOURS
```

### DET-WEB-06 Poste interne qui télécharge un exécutable par le proxy

**Technique :** T1105. **Sources :** proxy. **Faux positifs :** mises à jour de logiciels.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT username, sourceip, "HTTP Host" AS site, "HTTP URI" AS uri, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Web Proxy'
  AND ("HTTP URI" ILIKE '%.exe' OR "HTTP URI" ILIKE '%.dll' OR "HTTP URI" ILIKE '%.ps1' OR "HTTP URI" ILIKE '%.msi'
       OR "HTTP URI" ILIKE '%.hta' OR "HTTP URI" ILIKE '%.scr')
GROUP BY username, sourceip, "HTTP Host", "HTTP URI"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```
