# AQL : authentification et annuaire (Windows, Active Directory, Samba)

Les numéros d'événement cités sont ceux du journal de sécurité Windows, publics et documentés par l'éditeur.
Avec un annuaire Samba, les mêmes requêtes s'appliquent en changeant le type de source et, selon le parsing,
la propriété qui porte le numéro d'événement.

### AUTH-01 Échecs d'ouverture de session par compte et par source

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT username, sourceip, "Status Code" AS code_statut, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4625'
GROUP BY username, sourceip, "Status Code"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### AUTH-02 Pulvérisation de mots de passe : une source, beaucoup de comptes

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, UNIQUECOUNT(username) AS nb_comptes, SUM(eventcount) AS nb_echecs,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" IN ('4625', '4771')
GROUP BY sourceip
HAVING UNIQUECOUNT(username) > 10
ORDER BY nb_comptes DESC
LIMIT 50
LAST 1 HOURS
```

### AUTH-03 Force brute : un compte, beaucoup d'échecs

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT username, UNIQUECOUNT(sourceip) AS nb_sources, SUM(eventcount) AS nb_echecs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" IN ('4625', '4771')
GROUP BY username
HAVING SUM(eventcount) > 20
ORDER BY nb_echecs DESC
LIMIT 50
LAST 1 HOURS
```

### AUTH-04 Succès après une série d'échecs

À lancer sur une adresse repérée par AUTH-02 ou AUTH-03 : la suite chronologique dit si l'attaque a abouti.

**À modifier :** `<ip>`, la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Event ID" AS numero, username,
       "Logon Type" AS type_session, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND sourceip = '<ip>'
  AND "Event ID" IN ('4624', '4625', '4768', '4771', '4776')
ORDER BY starttime
LIMIT 1000
LAST 24 HOURS
```

### AUTH-05 Verrouillages de comptes

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT username, sourceip, LOGSOURCENAME(logsourceid) AS source_journal, SUM(eventcount) AS nb,
       DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4740'
GROUP BY username, sourceip, logsourceid
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### AUTH-06 Tickets de service demandés en chiffrement faible (extraction de tickets)

Un compte qui demande beaucoup de tickets de service en RC4 (type 0x17) sur des services différents.

**À modifier :** la période (`LAST 24 HOURS`), le seuil

```sql
SELECT username, sourceip, UNIQUECOUNT("Service Name") AS nb_services, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4769'
  AND "Ticket Encryption Type" = '0x17'
GROUP BY username, sourceip
HAVING UNIQUECOUNT("Service Name") > 5
ORDER BY nb_services DESC
LIMIT 50
LAST 24 HOURS
```

### AUTH-07 Demandes de ticket sans préauthentification

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT username, sourceip, "Ticket Encryption Type" AS chiffrement, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4768'
  AND UTF8(payload) ILIKE '%Pre-Authentication Type:%0%'
GROUP BY username, sourceip, "Ticket Encryption Type"
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

Limite : le filtre sur la charge utile dépend de la langue et du format du journal. Si le parsing extrait
le type de préauthentification dans une propriété, l'utiliser à la place.

### AUTH-08 Ouvertures de session interactives ou à distance d'un compte privilégié

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip,
       "Logon Type" AS type_session, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4624'
  AND "Logon Type" IN ('2', '10')
  AND REFERENCESETCONTAINS('Privileged_Accounts', username)
ORDER BY starttime DESC
LIMIT 200
LAST 24 HOURS
```

### AUTH-09 Compte de service utilisé de façon interactive

Un compte de service n'ouvre pas de session au clavier ni par bureau à distance.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT username, sourceip, "Logon Type" AS type_session, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4624'
  AND "Logon Type" IN ('2', '10', '11')
  AND REFERENCESETCONTAINS('Service_Accounts', username)
GROUP BY username, sourceip, "Logon Type"
ORDER BY nb DESC
LIMIT 50
LAST 7 DAYS
```

### AUTH-10 Ajouts à un groupe sensible

Événements 4728, 4732, 4756 : ajout d'un membre à un groupe global, local ou universel.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username AS auteur, "Target Username" AS membre_ajoute,
       "Group Name" AS groupe, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" IN ('4728', '4732', '4756')
  AND "Group Name" ILIKE '%admin%'
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### AUTH-11 Créations, activations et réinitialisations de comptes

Événements 4720 (création), 4722 (activation), 4724 (réinitialisation du mot de passe), 4738 (modification).

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Event ID" AS numero, username AS auteur,
       "Target Username" AS compte_vise, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" IN ('4720', '4722', '4724', '4738')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### AUTH-12 Effacement du journal de sécurité

**À modifier :** la période (`LAST 30 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" IN ('1102', '104')
ORDER BY starttime DESC
LIMIT 100
LAST 30 DAYS
```

### AUTH-13 Lignes de commande suspectes sur les contrôleurs de domaine

Suppose l'audit de création de processus (4688) avec la ligne de commande.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, "Process Name" AS processus,
       "Command Line" AS commande, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = 'Domain Controllers'
  AND "Event ID" = '4688'
  AND ("Command Line" ILIKE '%ntdsutil%' OR "Command Line" ILIKE '%vssadmin%shadow%'
       OR "Command Line" ILIKE '%comsvcs%MiniDump%' OR "Command Line" ILIKE '%-enc%'
       OR "Command Line" ILIKE '%lsass%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### AUTH-14 Réplication d'annuaire demandée par un poste qui n'est pas un contrôleur

Événement 4662 avec les droits de réplication : à croiser avec la liste des contrôleurs.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4662'
  AND (UTF8(payload) ILIKE '%1131f6aa-9c07-11d1-f79f-00c04fc2dcd2%' OR UTF8(payload) ILIKE '%1131f6ad-9c07-11d1-f79f-00c04fc2dcd2%')
  AND NOT (username ILIKE '%$')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### AUTH-15 Authentifications en dehors des heures ouvrées

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT username, sourceip, DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS heure, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4624'
  AND "Logon Type" IN ('2', '10')
  AND (DATEFORMAT(starttime,'HH') < '07' OR DATEFORMAT(starttime,'HH') > '20')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```
