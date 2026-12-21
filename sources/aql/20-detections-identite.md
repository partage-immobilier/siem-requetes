# AQL : détections, identité et annuaire

Fiches de détection au format habituel des bibliothèques publiques : une technique d'attaque (référentiel
MITRE ATT&CK), les sources nécessaires, les faux positifs connus, la requête. Chaque requête peut tourner
en recherche planifiée ou servir de base à une règle.

### DET-ID-01 Extraction de tickets de service en RC4 (Kerberoasting)

**Technique :** T1558.003. **Sources :** journal de sécurité des contrôleurs de domaine (4769).
**Faux positifs :** anciennes applications qui ne savent pas faire d'AES ; les recenser et les exclure.

```sql
SELECT username, sourceip, UNIQUECOUNT({{cp.win_service}}) AS nb_services, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4769'
  AND {{cp.win_chiffrement_ticket}} = '0x17'
  AND NOT ({{cp.win_service}} ILIKE '%$')
GROUP BY username, sourceip
HAVING UNIQUECOUNT({{cp.win_service}}) > 5
ORDER BY nb_services DESC
LIMIT 50
LAST 1 HOURS
```

### DET-ID-02 Tickets initiaux demandés en RC4 ou sans préauthentification (AS-REP)

**Technique :** T1558.004. **Sources :** contrôleurs de domaine (4768).
**Faux positifs :** comptes configurés volontairement sans préauthentification ; ils devraient être rares et connus.

```sql
SELECT username, sourceip, {{cp.win_chiffrement_ticket}} AS chiffrement, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4768'
  AND {{cp.win_chiffrement_ticket}} = '0x17'
GROUP BY username, sourceip, {{cp.win_chiffrement_ticket}}
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### DET-ID-03 Énumération de comptes par Kerberos

**Technique :** T1589.002, T1087.002. **Sources :** contrôleurs de domaine (4768, code 0x6 « compte inconnu »).
**Faux positifs :** application mal configurée qui essaie des comptes supprimés.

```sql
SELECT sourceip, UNIQUECOUNT(username) AS nb_comptes_inconnus, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4768'
  AND {{cp.krb_code_echec}} = '0x6'
GROUP BY sourceip
HAVING UNIQUECOUNT(username) > 20
ORDER BY nb_comptes_inconnus DESC
LIMIT 50
LAST 1 HOURS
```

### DET-ID-04 Pulvérisation de mots de passe

**Technique :** T1110.003. **Sources :** contrôleurs de domaine (4625, 4771, 4776).
**Faux positifs :** passerelles qui relaient les authentifications de nombreux utilisateurs (messagerie, VPN, proxy).

```sql
SELECT sourceip, UNIQUECOUNT(username) AS nb_comptes, SUM(eventcount) AS nb_echecs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('4625', '4771', '4776')
GROUP BY sourceip
HAVING UNIQUECOUNT(username) > 15
ORDER BY nb_comptes DESC
LIMIT 50
LAST 30 MINUTES
```

### DET-ID-05 Réplication d'annuaire par une machine qui n'est pas un contrôleur (DCSync)

**Technique :** T1003.006. **Sources :** contrôleurs de domaine (4662, audit d'accès au service d'annuaire).
**Faux positifs :** outils de synchronisation d'identités autorisés ; mettre leurs comptes en exclusion.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, LOGSOURCENAME(logsourceid) AS controleur
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4662'
  AND (UTF8(payload) ILIKE '%1131f6aa-9c07-11d1-f79f-00c04fc2dcd2%' OR UTF8(payload) ILIKE '%1131f6ad-9c07-11d1-f79f-00c04fc2dcd2%'
       OR UTF8(payload) ILIKE '%89e95b76-444d-4c62-991a-0facbeda640c%')
  AND NOT (username ILIKE '%$')
ORDER BY starttime DESC
LIMIT 100
LAST 24 HOURS
```

### DET-ID-06 Trafic de réplication d'annuaire depuis une machine hors liste

**Technique :** T1003.006, T1207. **Sources :** flux réseau. **Faux positifs :** nouveau contrôleur pas encore ajouté à la liste.

```sql
SELECT sourceip, destinationip, COUNT(*) AS nb_flux, SUM(sourcebytes + destinationbytes) AS octets
FROM flows
WHERE destinationport = 135
  AND REFERENCESETCONTAINS('{{rs.controleurs_domaine}}', destinationip)
  AND NOT REFERENCESETCONTAINS('{{rs.controleurs_domaine}}', sourceip)
GROUP BY sourceip, destinationip
HAVING SUM(sourcebytes + destinationbytes) > 10000000
ORDER BY octets DESC
LIMIT 50
LAST 24 HOURS
```

### DET-ID-07 Ajout d'un membre à un groupe d'administration

**Technique :** T1098. **Sources :** contrôleurs de domaine (4728, 4732, 4756).
**Faux positifs :** gestion normale des droits ; recouper avec une demande approuvée.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username AS auteur, {{cp.win_cible}} AS membre_ajoute, {{cp.win_groupe}} AS groupe
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('4728', '4732', '4756')
  AND ({{cp.win_groupe}} ILIKE '%admin%' OR {{cp.win_groupe}} ILIKE '%operators%' OR {{cp.win_groupe}} ILIKE '%schema%')
ORDER BY starttime DESC
LIMIT 100
LAST 24 HOURS
```

### DET-ID-08 Compte créé puis supprimé rapidement

**Technique :** T1136.002. **Sources :** contrôleurs de domaine (4720, 4726). **Faux positifs :** erreur de saisie corrigée par un administrateur.

```sql
SELECT {{cp.win_cible}} AS compte, UNIQUECOUNT({{cp.win_event_id}}) AS nb_types, DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS debut,
       DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS fin
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('4720', '4726')
GROUP BY {{cp.win_cible}}
HAVING UNIQUECOUNT({{cp.win_event_id}}) = 2
ORDER BY debut DESC
LIMIT 50
LAST 24 HOURS
```

### DET-ID-09 Création de comptes d'ordinateur par un utilisateur ordinaire

**Technique :** T1136.002. **Sources :** contrôleurs de domaine (4741).
**Faux positifs :** techniciens qui intègrent des postes au domaine ; les mettre en exclusion.

```sql
SELECT username AS auteur, UNIQUECOUNT({{cp.win_cible}}) AS nb_ordinateurs, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4741'
  AND NOT REFERENCESETCONTAINS('{{rs.comptes_privilegies}}', username)
GROUP BY username
ORDER BY nb_ordinateurs DESC
LIMIT 50
LAST 7 DAYS
```

### DET-ID-10 Préauthentification Kerberos désactivée sur un compte

**Technique :** T1558.004. **Sources :** contrôleurs de domaine (4738, modification d'un compte).
**Faux positifs :** très rares ; une désactivation volontaire doit être documentée.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username AS auteur, {{cp.win_cible}} AS compte_modifie
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4738'
  AND UTF8(payload) ILIKE '%Don''t Require Preauth%Enabled%'
ORDER BY starttime DESC
LIMIT 50
LAST 7 DAYS
```

### DET-ID-11 Ajout d'un nom de service à un compte utilisateur

**Technique :** T1558.003. **Sources :** contrôleurs de domaine (5136 sur l'attribut du nom de service).
**Faux positifs :** installation d'une application qui déclare son service.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username AS auteur, {{cp.ad_objet}} AS objet
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '5136'
  AND {{cp.ad_attribut}} ILIKE 'servicePrincipalName'
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-ID-12 Modification des attributs de délégation ou d'historique d'identifiant

**Technique :** T1134.005, T1098. **Sources :** contrôleurs de domaine (5136, 4765, 4766).
**Faux positifs :** migration de domaine en cours.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_event_id}} AS numero, username AS auteur,
       {{cp.ad_objet}} AS objet, {{cp.ad_attribut}} AS attribut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND ({{cp.win_event_id}} IN ('4765', '4766')
       OR ({{cp.win_event_id}} = '5136' AND ({{cp.ad_attribut}} ILIKE 'msDS-AllowedToDelegateTo'
            OR {{cp.ad_attribut}} ILIKE 'msDS-AllowedToActOnBehalfOfOtherIdentity' OR {{cp.ad_attribut}} ILIKE 'sIDHistory')))
ORDER BY starttime DESC
LIMIT 100
LAST 30 DAYS
```

### DET-ID-13 Ouverture de session réseau NTLM depuis une machine inhabituelle avec un compte privilégié

**Technique :** T1550.002. **Sources :** journal de sécurité des serveurs (4624, type 3, paquet NTLM).
**Faux positifs :** outils d'administration qui ne savent pas faire de Kerberos.

```sql
SELECT username, sourceip, LOGSOURCENAME(logsourceid) AS serveur, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4624'
  AND {{cp.win_logon_type}} = '3'
  AND {{cp.win_paquet_auth}} ILIKE '%NTLM%'
  AND REFERENCESETCONTAINS('{{rs.comptes_privilegies}}', username)
GROUP BY username, sourceip, logsourceid
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-ID-14 Compte désactivé ou expiré qui tente de se connecter

**Technique :** T1078. **Sources :** contrôleurs de domaine (4625, 4768). **Faux positifs :** tâches planifiées oubliées après un départ.

```sql
SELECT username, sourceip, SUM(eventcount) AS nb, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND (({{cp.win_event_id}} = '4625' AND {{cp.win_statut}} IN ('0xC0000072', '0xC0000193'))
       OR ({{cp.win_event_id}} = '4768' AND {{cp.krb_code_echec}} = '0x12'))
GROUP BY username, sourceip
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-ID-15 Mot de passe d'un compte privilégié réinitialisé par un tiers

**Technique :** T1098. **Sources :** contrôleurs de domaine (4724). **Faux positifs :** support qui traite une demande légitime.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username AS auteur, {{cp.win_cible}} AS compte_vise
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4724'
  AND REFERENCESETCONTAINS('{{rs.comptes_privilegies}}', {{cp.win_cible}})
ORDER BY starttime DESC
LIMIT 100
LAST 7 DAYS
```

### DET-ID-16 Cartographie de l'annuaire par requêtes LDAP larges

**Technique :** T1087.002, T1069.002, T1482. **Sources :** service d'annuaire (1644).
**Faux positifs :** outils d'inventaire et de supervision.

```sql
SELECT sourceip, username, UNIQUECOUNT({{cp.ldap_filtre}}) AS nb_filtres, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ldap_type}}'
  AND {{cp.win_event_id}} = '1644'
  AND ({{cp.ldap_filtre}} ILIKE '%objectClass=*%' OR {{cp.ldap_filtre}} ILIKE '%adminCount=1%'
       OR {{cp.ldap_filtre}} ILIKE '%servicePrincipalName=*%' OR {{cp.ldap_filtre}} ILIKE '%userAccountControl%'
       OR {{cp.ldap_filtre}} ILIKE '%trustedDomain%')
GROUP BY sourceip, username
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```
