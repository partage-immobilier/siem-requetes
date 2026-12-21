# AQL : détections, postes, serveurs et web

Même format : technique, sources, faux positifs connus, requête.

## Windows

### DET-WIN-01 Accès à la mémoire du processus d'authentification

**Technique :** T1003.001. **Sources :** audit de création de processus (4688) avec ligne de commande.
**Faux positifs :** outils de diagnostic lancés par le support.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, {{cp.win_processus}} AS processus,
       {{cp.win_ligne_commande}} AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4688'
  AND ({{cp.win_ligne_commande}} ILIKE '%comsvcs%MiniDump%' OR {{cp.win_ligne_commande}} ILIKE '%procdump%lsass%'
       OR {{cp.win_ligne_commande}} ILIKE '%sekurlsa%' OR {{cp.win_ligne_commande}} ILIKE '%lsass.dmp%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-WIN-02 Copie de la base de l'annuaire

**Technique :** T1003.003. **Sources :** 4688 sur les contrôleurs de domaine. **Faux positifs :** sauvegarde ou promotion d'un contrôleur.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, {{cp.win_ligne_commande}} AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4688'
  AND ({{cp.win_ligne_commande}} ILIKE '%ntdsutil%ifm%' OR {{cp.win_ligne_commande}} ILIKE '%ntds.dit%'
       OR {{cp.win_ligne_commande}} ILIKE '%vssadmin%create%shadow%' OR {{cp.win_ligne_commande}} ILIKE '%diskshadow%')
ORDER BY starttime DESC
LIMIT 100
LAST 30 DAYS
```

### DET-WIN-03 Suppression des copies de sauvegarde locales

**Technique :** T1490. **Sources :** 4688. **Faux positifs :** très rares ; nettoyage de disque par un administrateur.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, {{cp.win_ligne_commande}} AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4688'
  AND ({{cp.win_ligne_commande}} ILIKE '%vssadmin%delete%shadows%' OR {{cp.win_ligne_commande}} ILIKE '%wmic%shadowcopy%delete%'
       OR {{cp.win_ligne_commande}} ILIKE '%bcdedit%recoveryenabled%no%' OR {{cp.win_ligne_commande}} ILIKE '%wbadmin%delete%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-WIN-04 Effacement des journaux

**Technique :** T1070.001. **Sources :** journal de sécurité (1102) et journal système (104). **Faux positifs :** maintenance déclarée.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_event_id}} AS numero, username, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('1102', '104')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-WIN-05 Reconnaissance du domaine en ligne de commande

**Technique :** T1087.002, T1069.002, T1018, T1482. **Sources :** 4688. **Faux positifs :** scripts d'administration ; regarder le compte et l'heure.

```sql
SELECT username, LOGSOURCENAME(logsourceid) AS machine, UNIQUECOUNT({{cp.win_ligne_commande}}) AS nb_commandes,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS debut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4688'
  AND ({{cp.win_ligne_commande}} ILIKE '%net%group%/domain%' OR {{cp.win_ligne_commande}} ILIKE '%net%user%/domain%'
       OR {{cp.win_ligne_commande}} ILIKE '%nltest%' OR {{cp.win_ligne_commande}} ILIKE '%dsquery%'
       OR {{cp.win_ligne_commande}} ILIKE '%whoami%/all%' OR {{cp.win_ligne_commande}} ILIKE '%adfind%')
GROUP BY username, logsourceid
HAVING UNIQUECOUNT({{cp.win_ligne_commande}}) >= 3
ORDER BY nb_commandes DESC
LIMIT 50
LAST 24 HOURS
```

### DET-WIN-06 Exécution à distance par service ou par instrumentation de gestion

**Technique :** T1021.002, T1047, T1569.002. **Sources :** 4688 et 7045. **Faux positifs :** outils de télédistribution.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_event_id}} AS numero, username,
       {{cp.win_processus_parent}} AS parent, {{cp.win_ligne_commande}} AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND (({{cp.win_event_id}} = '4688' AND ({{cp.win_processus_parent}} ILIKE '%wmiprvse%' OR {{cp.win_processus_parent}} ILIKE '%psexesvc%'
        OR {{cp.win_ligne_commande}} ILIKE '%wmic%/node:%' OR {{cp.win_ligne_commande}} ILIKE '%\\\\127.0.0.1\\ADMIN$%'))
       OR ({{cp.win_event_id}} = '7045' AND {{cp.win_service}} ILIKE '%psexe%'))
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### DET-WIN-07 Tâche planifiée créée pour lancer un interpréteur

**Technique :** T1053.005. **Sources :** 4698 ou 4688. **Faux positifs :** tâches d'exploitation ; recenser les légitimes.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, {{cp.win_ligne_commande}} AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4688'
  AND {{cp.win_ligne_commande}} ILIKE '%schtasks%/create%'
  AND ({{cp.win_ligne_commande}} ILIKE '%powershell%' OR {{cp.win_ligne_commande}} ILIKE '%cmd%/c%' OR {{cp.win_ligne_commande}} ILIKE '%\\temp\\%'
       OR {{cp.win_ligne_commande}} ILIKE '%\\appdata\\%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-WIN-08 Nouveau compte local ajouté aux administrateurs

**Technique :** T1136.001, T1098. **Sources :** journal de sécurité des postes et serveurs (4720, 4732). **Faux positifs :** installation de logiciel, support.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_event_id}} AS numero, username AS auteur,
       {{cp.win_cible}} AS compte, {{cp.win_groupe}} AS groupe, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND ({{cp.win_event_id}} = '4720' OR ({{cp.win_event_id}} = '4732' AND {{cp.win_groupe}} ILIKE '%admin%'))
  AND NOT (LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.ad_groupe}}')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### DET-WIN-09 Désactivation de la protection ou du pare-feu local

**Technique :** T1562.001, T1562.004. **Sources :** 4688. **Faux positifs :** dépannage par le support.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, {{cp.win_ligne_commande}} AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4688'
  AND ({{cp.win_ligne_commande}} ILIKE '%Set-MpPreference%Disable%' OR {{cp.win_ligne_commande}} ILIKE '%netsh%firewall%off%'
       OR {{cp.win_ligne_commande}} ILIKE '%netsh%advfirewall%state off%' OR {{cp.win_ligne_commande}} ILIKE '%sc%stop%windefend%'
       OR {{cp.win_ligne_commande}} ILIKE '%auditpol%/clear%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-WIN-10 Téléchargement par un outil détourné du système

**Technique :** T1105, T1218. **Sources :** 4688. **Faux positifs :** scripts d'installation.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, {{cp.win_ligne_commande}} AS commande, LOGSOURCENAME(logsourceid) AS machine
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4688'
  AND ({{cp.win_ligne_commande}} ILIKE '%certutil%urlcache%' OR {{cp.win_ligne_commande}} ILIKE '%bitsadmin%/transfer%'
       OR {{cp.win_ligne_commande}} ILIKE '%mshta%http%' OR {{cp.win_ligne_commande}} ILIKE '%regsvr32%/i:http%'
       OR {{cp.win_ligne_commande}} ILIKE '%rundll32%javascript%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

## Linux

### DET-LIN-01 Serveur web ou applicatif qui lance un interpréteur de commandes

**Technique :** T1505.003, T1059.004. **Sources :** audit des commandes Linux. **Faux positifs :** applications qui appellent des scripts système.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, {{cp.linux_commande}} AS commande
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND username IN ('www-data', 'apache', 'nginx', 'tomcat', 'httpd')
  AND ({{cp.linux_commande}} ILIKE '%/bin/sh%' OR {{cp.linux_commande}} ILIKE '%/bin/bash%' OR {{cp.linux_commande}} ILIKE '%whoami%'
       OR {{cp.linux_commande}} ILIKE '%wget %' OR {{cp.linux_commande}} ILIKE '%curl %' OR {{cp.linux_commande}} ILIKE '%nc %')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### DET-LIN-02 Ajout d'une clé SSH autorisée

**Technique :** T1098.004. **Sources :** audit des fichiers ou des commandes. **Faux positifs :** outil de gestion de configuration.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, UTF8(payload) AS brut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND UTF8(payload) ILIKE '%authorized_keys%'
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-LIN-03 Modification des droits d'élévation

**Technique :** T1548.003. **Sources :** audit des fichiers ou des commandes. **Faux positifs :** administration normale, à recouper avec un changement prévu.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, UTF8(payload) AS brut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND (UTF8(payload) ILIKE '%/etc/sudoers%' OR UTF8(payload) ILIKE '%NOPASSWD%' OR UTF8(payload) ILIKE '%chmod%+s%'
       OR UTF8(payload) ILIKE '%setcap%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-LIN-04 Tâche planifiée ajoutée ou modifiée

**Technique :** T1053.003. **Sources :** journal système ou audit. **Faux positifs :** déploiements.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, UTF8(payload) AS brut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND (UTF8(payload) ILIKE '%crontab%REPLACE%' OR UTF8(payload) ILIKE '%/etc/cron%' OR UTF8(payload) ILIKE '%crontab -e%'
       OR UTF8(payload) ILIKE '%systemctl%enable%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-LIN-05 Chargement d'un module du noyau

**Technique :** T1547.006. **Sources :** audit des commandes. **Faux positifs :** installation de pilotes.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, {{cp.linux_commande}} AS commande
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND ({{cp.linux_commande}} ILIKE '%insmod %' OR {{cp.linux_commande}} ILIKE '%modprobe %' OR {{cp.linux_commande}} ILIKE '%rmmod %')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-LIN-06 Arrêt de la journalisation ou de l'audit

**Technique :** T1562.001, T1070.002. **Sources :** journal système. **Faux positifs :** redémarrage de service pendant une maintenance.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, UTF8(payload) AS brut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND (UTF8(payload) ILIKE '%auditd%stop%' OR UTF8(payload) ILIKE '%rsyslog%stop%' OR UTF8(payload) ILIKE '%auditctl -D%'
       OR UTF8(payload) ILIKE '%history -c%' OR UTF8(payload) ILIKE '%/var/log/%rm %')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-LIN-07 Commande de destruction de données

**Technique :** T1485, T1561. **Sources :** audit des commandes. **Faux positifs :** mise au rebut d'un disque.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, {{cp.linux_commande}} AS commande
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND ({{cp.linux_commande}} ILIKE '%rm -rf /%' OR {{cp.linux_commande}} ILIKE '%dd if=/dev/zero%' OR {{cp.linux_commande}} ILIKE '%shred %'
       OR {{cp.linux_commande}} ILIKE '%mkfs%' OR {{cp.linux_commande}} ILIKE '%wipefs%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-LIN-08 Envoi de fichier vers l'extérieur en ligne de commande

**Technique :** T1048, T1567. **Sources :** audit des commandes. **Faux positifs :** scripts de transfert d'exploitation.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS serveur, {{cp.linux_commande}} AS commande
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND ({{cp.linux_commande}} ILIKE '%curl%-T %' OR {{cp.linux_commande}} ILIKE '%curl%--upload-file%' OR {{cp.linux_commande}} ILIKE '%curl%-F %@%'
       OR {{cp.linux_commande}} ILIKE '%scp %@%' OR {{cp.linux_commande}} ILIKE '%rsync %@%' OR {{cp.linux_commande}} ILIKE '%base64%|%')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

## Web

### DET-WEB-01 Reconnaissance automatisée : rafale d'erreurs 4xx

**Technique :** T1595.003. **Sources :** serveur web ou proxy inverse. **Faux positifs :** robots d'indexation, liens cassés très consultés.

```sql
SELECT sourceip, UNIQUECOUNT({{cp.http_uri}}) AS nb_uri, SUM(eventcount) AS nb_erreurs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.web_type}}'
  AND {{cp.http_status}} IN ('400', '401', '403', '404', '405')
GROUP BY sourceip
HAVING UNIQUECOUNT({{cp.http_uri}}) > 200
ORDER BY nb_uri DESC
LIMIT 50
LAST 1 HOURS
```

### DET-WEB-02 Agent utilisateur d'un outil d'attaque ou de commande à distance

**Technique :** T1071.001. **Sources :** serveur web, proxy. **Faux positifs :** tests d'intrusion autorisés.

```sql
SELECT sourceip, {{cp.http_user_agent}} AS agent, SUM(eventcount) AS nb, UNIQUECOUNT({{cp.http_host}}) AS nb_sites
FROM events
WHERE LOGSOURCETYPENAME(devicetype) IN ('{{ls.web_type}}', '{{ls.proxy_type}}')
  AND REFERENCESETCONTAINS('{{rs.agents_suspects}}', {{cp.http_user_agent}})
GROUP BY sourceip, {{cp.http_user_agent}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-WEB-03 Porte dérobée web : un script appelé par très peu d'adresses

**Technique :** T1505.003. **Sources :** serveur web. **Faux positifs :** pages d'administration peu fréquentées.

```sql
SELECT {{cp.http_host}} AS application, {{cp.http_uri}} AS uri, UNIQUECOUNT(sourceip) AS nb_adresses, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.web_type}}'
  AND {{cp.http_status}} = '200'
  AND {{cp.http_method}} = 'POST'
  AND ({{cp.http_uri}} ILIKE '%.php' OR {{cp.http_uri}} ILIKE '%.jsp' OR {{cp.http_uri}} ILIKE '%.aspx')
GROUP BY {{cp.http_host}}, {{cp.http_uri}}
HAVING UNIQUECOUNT(sourceip) <= 2 AND SUM(eventcount) > 10
ORDER BY nb DESC
LIMIT 100
LAST 7 DAYS
```

### DET-WEB-04 Tentative d'exploitation suivie d'une réponse positive

**Technique :** T1190. **Sources :** WAF en mode passif et serveur web. **Faux positifs :** signature trop large sur une page légitime.

```sql
SELECT sourceip, {{cp.http_host}} AS application, {{cp.http_uri}} AS uri, {{cp.waf_signature}} AS signature, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.waf_groupe}}'
  AND {{cp.waf_action}} = '{{val.waf_passif}}'
  AND {{cp.http_status}} = '200'
GROUP BY sourceip, {{cp.http_host}}, {{cp.http_uri}}, {{cp.waf_signature}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-WEB-05 Force brute sur une page d'authentification

**Technique :** T1110. **Sources :** serveur web. **Faux positifs :** application mobile qui réessaie en boucle.

```sql
SELECT sourceip, {{cp.http_host}} AS application, {{cp.http_uri}} AS uri, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.web_type}}'
  AND {{cp.http_method}} = 'POST'
  AND ({{cp.http_uri}} ILIKE '%login%' OR {{cp.http_uri}} ILIKE '%signin%' OR {{cp.http_uri}} ILIKE '%auth%')
GROUP BY sourceip, {{cp.http_host}}, {{cp.http_uri}}
HAVING SUM(eventcount) > 100
ORDER BY nb DESC
LIMIT 50
LAST 1 HOURS
```

### DET-WEB-06 Poste interne qui télécharge un exécutable par le proxy

**Technique :** T1105. **Sources :** proxy. **Faux positifs :** mises à jour de logiciels.

```sql
SELECT username, sourceip, {{cp.http_host}} AS site, {{cp.http_uri}} AS uri, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.proxy_type}}'
  AND ({{cp.http_uri}} ILIKE '%.exe' OR {{cp.http_uri}} ILIKE '%.dll' OR {{cp.http_uri}} ILIKE '%.ps1' OR {{cp.http_uri}} ILIKE '%.msi'
       OR {{cp.http_uri}} ILIKE '%.hta' OR {{cp.http_uri}} ILIKE '%.scr')
GROUP BY username, sourceip, {{cp.http_host}}, {{cp.http_uri}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```
