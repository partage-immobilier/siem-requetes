# AQL : authentification et annuaire (Windows, Active Directory, Samba)

Les numéros d'événement cités sont ceux du journal de sécurité Windows, publics et documentés par l'éditeur.
Avec un annuaire Samba, les mêmes requêtes s'appliquent en changeant le type de source et, selon le parsing,
la propriété qui porte le numéro d'événement.

### AUTH-01 Échecs d'ouverture de session par compte et par source

```sql
SELECT username, sourceip, {{cp.win_statut}} AS code_statut, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4625'
GROUP BY username, sourceip, {{cp.win_statut}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### AUTH-02 Pulvérisation de mots de passe : une source, beaucoup de comptes

```sql
SELECT sourceip, UNIQUECOUNT(username) AS nb_comptes, SUM(eventcount) AS nb_echecs,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('4625', '4771')
GROUP BY sourceip
HAVING UNIQUECOUNT(username) > 10
ORDER BY nb_comptes DESC
LIMIT 50
LAST 1 HOURS
```

### AUTH-03 Force brute : un compte, beaucoup d'échecs

```sql
SELECT username, UNIQUECOUNT(sourceip) AS nb_sources, SUM(eventcount) AS nb_echecs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('4625', '4771')
GROUP BY username
HAVING SUM(eventcount) > 20
ORDER BY nb_echecs DESC
LIMIT 50
LAST 1 HOURS
```

### AUTH-04 Succès après une série d'échecs

À lancer sur une adresse repérée par AUTH-02 ou AUTH-03 : la suite chronologique dit si l'attaque a abouti.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_event_id}} AS numero, username,
       {{cp.win_logon_type}} AS type_session, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND sourceip = '<ip>'
  AND {{cp.win_event_id}} IN ('4624', '4625', '4768', '4771', '4776')
ORDER BY starttime
LIMIT 1000
LAST 24 HOURS
```

### AUTH-05 Verrouillages de comptes

```sql
SELECT username, sourceip, LOGSOURCENAME(logsourceid) AS source_journal, SUM(eventcount) AS nb,
       DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4740'
GROUP BY username, sourceip, logsourceid
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### AUTH-06 Tickets de service demandés en chiffrement faible (extraction de tickets)

Un compte qui demande beaucoup de tickets de service en RC4 (type 0x17) sur des services différents.

```sql
SELECT username, sourceip, UNIQUECOUNT({{cp.win_service}}) AS nb_services, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4769'
  AND {{cp.win_chiffrement_ticket}} = '0x17'
GROUP BY username, sourceip
HAVING UNIQUECOUNT({{cp.win_service}}) > 5
ORDER BY nb_services DESC
LIMIT 50
LAST 24 HOURS
```

### AUTH-07 Demandes de ticket sans préauthentification

```sql
SELECT username, sourceip, {{cp.win_chiffrement_ticket}} AS chiffrement, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4768'
  AND UTF8(payload) ILIKE '%Pre-Authentication Type:%0%'
GROUP BY username, sourceip, {{cp.win_chiffrement_ticket}}
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

Limite : le filtre sur la charge utile dépend de la langue et du format du journal. Si le parsing extrait
le type de préauthentification dans une propriété, l'utiliser à la place.

### AUTH-08 Ouvertures de session interactives ou à distance d'un compte privilégié

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip,
       {{cp.win_logon_type}} AS type_session, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4624'
  AND {{cp.win_logon_type}} IN ('2', '10')
  AND REFERENCESETCONTAINS('{{rs.comptes_privilegies}}', username)
ORDER BY starttime DESC
LIMIT 200
LAST 24 HOURS
```

### AUTH-09 Compte de service utilisé de façon interactive

Un compte de service n'ouvre pas de session au clavier ni par bureau à distance.

```sql
SELECT username, sourceip, {{cp.win_logon_type}} AS type_session, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4624'
  AND {{cp.win_logon_type}} IN ('2', '10', '11')
  AND REFERENCESETCONTAINS('{{rs.comptes_de_service}}', username)
GROUP BY username, sourceip, {{cp.win_logon_type}}
ORDER BY nb DESC
LIMIT 50
LAST 7 DAYS
```

### AUTH-10 Ajouts à un groupe sensible

Événements 4728, 4732, 4756 : ajout d'un membre à un groupe global, local ou universel.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username AS auteur, {{cp.win_cible}} AS membre_ajoute,
       {{cp.win_groupe}} AS groupe, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('4728', '4732', '4756')
  AND {{cp.win_groupe}} ILIKE '%admin%'
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### AUTH-11 Créations, activations et réinitialisations de comptes

Événements 4720 (création), 4722 (activation), 4724 (réinitialisation du mot de passe), 4738 (modification).

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_event_id}} AS numero, username AS auteur,
       {{cp.win_cible}} AS compte_vise, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('4720', '4722', '4724', '4738')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### AUTH-12 Effacement du journal de sécurité

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('1102', '104')
ORDER BY starttime DESC
LIMIT 100
LAST 30 DAYS
```

### AUTH-13 Lignes de commande suspectes sur les contrôleurs de domaine

Suppose l'audit de création de processus (4688) avec la ligne de commande.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, {{cp.win_processus}} AS processus,
       {{cp.win_ligne_commande}} AS commande, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCEGROUPNAME(devicegrouplist) = '{{ls.ad_groupe}}'
  AND {{cp.win_event_id}} = '4688'
  AND ({{cp.win_ligne_commande}} ILIKE '%ntdsutil%' OR {{cp.win_ligne_commande}} ILIKE '%vssadmin%shadow%'
       OR {{cp.win_ligne_commande}} ILIKE '%comsvcs%MiniDump%' OR {{cp.win_ligne_commande}} ILIKE '%-enc%'
       OR {{cp.win_ligne_commande}} ILIKE '%lsass%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### AUTH-14 Réplication d'annuaire demandée par un poste qui n'est pas un contrôleur

Événement 4662 avec les droits de réplication : à croiser avec la liste des contrôleurs.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4662'
  AND (UTF8(payload) ILIKE '%1131f6aa-9c07-11d1-f79f-00c04fc2dcd2%' OR UTF8(payload) ILIKE '%1131f6ad-9c07-11d1-f79f-00c04fc2dcd2%')
  AND NOT (username ILIKE '%$')
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### AUTH-15 Authentifications en dehors des heures ouvrées

```sql
SELECT username, sourceip, DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS heure, LOGSOURCENAME(logsourceid) AS source_journal
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4624'
  AND {{cp.win_logon_type}} IN ('2', '10')
  AND (DATEFORMAT(starttime,'HH') < '07' OR DATEFORMAT(starttime,'HH') > '20')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```
