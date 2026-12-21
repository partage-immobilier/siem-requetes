# AQL : détections, identité et annuaire

Fiches de détection au format habituel des bibliothèques publiques : une technique d'attaque (référentiel
MITRE ATT&CK), les sources nécessaires, les faux positifs connus, la requête. Chaque requête peut tourner
en recherche planifiée ou servir de base à une règle.

### DET-ID-01 Extraction de tickets de service en RC4 (Kerberoasting)

**Technique :** T1558.003. **Sources :** journal de sécurité des contrôleurs de domaine (4769).
**Faux positifs :** anciennes applications qui ne savent pas faire d'AES ; les recenser et les exclure.

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT username, sourceip, UNIQUECOUNT("Service Name") AS nb_services, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4769'
  AND "Ticket Encryption Type" = '0x17'
  AND NOT ("Service Name" ILIKE '%$')
GROUP BY username, sourceip
HAVING UNIQUECOUNT("Service Name") > 5
ORDER BY nb_services DESC
LIMIT 50
LAST 1 HOURS
```

### DET-ID-02 Tickets initiaux demandés en RC4 ou sans préauthentification (AS-REP)

**Technique :** T1558.004. **Sources :** contrôleurs de domaine (4768).
**Faux positifs :** comptes configurés volontairement sans préauthentification ; ils devraient être rares et connus.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT username, sourceip, "Ticket Encryption Type" AS chiffrement, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4768'
  AND "Ticket Encryption Type" = '0x17'
GROUP BY username, sourceip, "Ticket Encryption Type"
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### DET-ID-03 Énumération de comptes par Kerberos

**Technique :** T1589.002, T1087.002. **Sources :** contrôleurs de domaine (4768, code 0x6 « compte inconnu »).
**Faux positifs :** application mal configurée qui essaie des comptes supprimés.

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, UNIQUECOUNT(username) AS nb_comptes_inconnus, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4768'
  AND "Failure Code" = '0x6'
GROUP BY sourceip
HAVING UNIQUECOUNT(username) > 20
ORDER BY nb_comptes_inconnus DESC
LIMIT 50
LAST 1 HOURS
```

### DET-ID-04 Pulvérisation de mots de passe

**Technique :** T1110.003. **Sources :** contrôleurs de domaine (4625, 4771, 4776).
**Faux positifs :** passerelles qui relaient les authentifications de nombreux utilisateurs (messagerie, VPN, proxy).

**À modifier :** la période (`LAST 30 MINUTES`), le seuil

```sql
SELECT sourceip, UNIQUECOUNT(username) AS nb_comptes, SUM(eventcount) AS nb_echecs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" IN ('4625', '4771', '4776')
GROUP BY sourceip
HAVING UNIQUECOUNT(username) > 15
ORDER BY nb_comptes DESC
LIMIT 50
LAST 30 MINUTES
```

### DET-ID-05 Réplication d'annuaire par une machine qui n'est pas un contrôleur (DCSync)

**Technique :** T1003.006. **Sources :** contrôleurs de domaine (4662, audit d'accès au service d'annuaire).
**Faux positifs :** outils de synchronisation d'identités autorisés ; mettre leurs comptes en exclusion.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, LOGSOURCENAME(logsourceid) AS controleur
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4662'
  AND (UTF8(payload) ILIKE '%1131f6aa-9c07-11d1-f79f-00c04fc2dcd2%' OR UTF8(payload) ILIKE '%1131f6ad-9c07-11d1-f79f-00c04fc2dcd2%'
       OR UTF8(payload) ILIKE '%89e95b76-444d-4c62-991a-0facbeda640c%')
  AND NOT (username ILIKE '%$')
ORDER BY starttime DESC
LIMIT 100
LAST 24 HOURS
```

### DET-ID-06 Trafic de réplication d'annuaire depuis une machine hors liste

**Technique :** T1003.006, T1207. **Sources :** flux réseau. **Faux positifs :** nouveau contrôleur pas encore ajouté à la liste.

**À modifier :** la période (`LAST 24 HOURS`), le seuil

```sql
SELECT sourceip, destinationip, COUNT(*) AS nb_flux, SUM(sourcebytes + destinationbytes) AS octets
FROM flows
WHERE destinationport = 135
  AND REFERENCESETCONTAINS('Domain_Controllers_IP', destinationip)
  AND NOT REFERENCESETCONTAINS('Domain_Controllers_IP', sourceip)
GROUP BY sourceip, destinationip
HAVING SUM(sourcebytes + destinationbytes) > 10000000
ORDER BY octets DESC
LIMIT 50
LAST 24 HOURS
```

### DET-ID-07 Ajout d'un membre à un groupe d'administration

**Technique :** T1098. **Sources :** contrôleurs de domaine (4728, 4732, 4756).
**Faux positifs :** gestion normale des droits ; recouper avec une demande approuvée.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username AS auteur, "Target Username" AS membre_ajoute, "Group Name" AS groupe
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" IN ('4728', '4732', '4756')
  AND ("Group Name" ILIKE '%admin%' OR "Group Name" ILIKE '%operators%' OR "Group Name" ILIKE '%schema%')
ORDER BY starttime DESC
LIMIT 100
LAST 24 HOURS
```

### DET-ID-08 Compte créé puis supprimé rapidement

**Technique :** T1136.002. **Sources :** contrôleurs de domaine (4720, 4726). **Faux positifs :** erreur de saisie corrigée par un administrateur.

**À modifier :** la période (`LAST 24 HOURS`), le seuil

```sql
SELECT "Target Username" AS compte, UNIQUECOUNT("Event ID") AS nb_types, DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS debut,
       DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS fin
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" IN ('4720', '4726')
GROUP BY "Target Username"
HAVING UNIQUECOUNT("Event ID") = 2
ORDER BY debut DESC
LIMIT 50
LAST 24 HOURS
```

### DET-ID-09 Création de comptes d'ordinateur par un utilisateur ordinaire

**Technique :** T1136.002. **Sources :** contrôleurs de domaine (4741).
**Faux positifs :** techniciens qui intègrent des postes au domaine ; les mettre en exclusion.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT username AS auteur, UNIQUECOUNT("Target Username") AS nb_ordinateurs, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4741'
  AND NOT REFERENCESETCONTAINS('Privileged_Accounts', username)
GROUP BY username
ORDER BY nb_ordinateurs DESC
LIMIT 50
LAST 7 DAYS
```

### DET-ID-10 Préauthentification Kerberos désactivée sur un compte

**Technique :** T1558.004. **Sources :** contrôleurs de domaine (4738, modification d'un compte).
**Faux positifs :** très rares ; une désactivation volontaire doit être documentée.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username AS auteur, "Target Username" AS compte_modifie
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4738'
  AND UTF8(payload) ILIKE '%Don''t Require Preauth%Enabled%'
ORDER BY starttime DESC
LIMIT 50
LAST 7 DAYS
```

### DET-ID-11 Ajout d'un nom de service à un compte utilisateur

**Technique :** T1558.003. **Sources :** contrôleurs de domaine (5136 sur l'attribut du nom de service).
**Faux positifs :** installation d'une application qui déclare son service.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username AS auteur, "Object DN" AS objet
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '5136'
  AND "Attribute Name" ILIKE 'servicePrincipalName'
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-ID-12 Modification des attributs de délégation ou d'historique d'identifiant

**Technique :** T1134.005, T1098. **Sources :** contrôleurs de domaine (5136, 4765, 4766).
**Faux positifs :** migration de domaine en cours.

**À modifier :** la période (`LAST 30 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Event ID" AS numero, username AS auteur,
       "Object DN" AS objet, "Attribute Name" AS attribut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND ("Event ID" IN ('4765', '4766')
       OR ("Event ID" = '5136' AND ("Attribute Name" ILIKE 'msDS-AllowedToDelegateTo'
            OR "Attribute Name" ILIKE 'msDS-AllowedToActOnBehalfOfOtherIdentity' OR "Attribute Name" ILIKE 'sIDHistory')))
ORDER BY starttime DESC
LIMIT 100
LAST 30 DAYS
```

### DET-ID-13 Ouverture de session réseau NTLM depuis une machine inhabituelle avec un compte privilégié

**Technique :** T1550.002. **Sources :** journal de sécurité des serveurs (4624, type 3, paquet NTLM).
**Faux positifs :** outils d'administration qui ne savent pas faire de Kerberos.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT username, sourceip, LOGSOURCENAME(logsourceid) AS serveur, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4624'
  AND "Logon Type" = '3'
  AND "Authentication Package" ILIKE '%NTLM%'
  AND REFERENCESETCONTAINS('Privileged_Accounts', username)
GROUP BY username, sourceip, logsourceid
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-ID-14 Compte désactivé ou expiré qui tente de se connecter

**Technique :** T1078. **Sources :** contrôleurs de domaine (4625, 4768). **Faux positifs :** tâches planifiées oubliées après un départ.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT username, sourceip, SUM(eventcount) AS nb, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND (("Event ID" = '4625' AND "Status Code" IN ('0xC0000072', '0xC0000193'))
       OR ("Event ID" = '4768' AND "Failure Code" = '0x12'))
GROUP BY username, sourceip
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-ID-15 Mot de passe d'un compte privilégié réinitialisé par un tiers

**Technique :** T1098. **Sources :** contrôleurs de domaine (4724). **Faux positifs :** support qui traite une demande légitime.

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username AS auteur, "Target Username" AS compte_vise
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Microsoft Windows Security Event Log'
  AND "Event ID" = '4724'
  AND REFERENCESETCONTAINS('Privileged_Accounts', "Target Username")
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-ID-16 Cartographie de l'annuaire par requêtes LDAP larges

**Technique :** T1087.002, T1069.002, T1482. **Sources :** service d'annuaire (1644).
**Faux positifs :** outils d'inventaire et de supervision.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, username, UNIQUECOUNT("LDAP Filter") AS nb_filtres, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Directory Server'
  AND "Event ID" = '1644'
  AND ("LDAP Filter" ILIKE '%objectClass=*%' OR "LDAP Filter" ILIKE '%adminCount=1%'
       OR "LDAP Filter" ILIKE '%servicePrincipalName=*%' OR "LDAP Filter" ILIKE '%userAccountControl%'
       OR "LDAP Filter" ILIKE '%trustedDomain%')
GROUP BY sourceip, username
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```
