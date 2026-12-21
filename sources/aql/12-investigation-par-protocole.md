# AQL : investigation par protocole

Une section par protocole rencontré sur un réseau d'entreprise. Pour chacun : voir l'activité, puis isoler une
machine ou un compte. Les numéros d'événement Windows cités sont publics et documentés par l'éditeur.

## Kerberos

### KRB-01 Toute l'activité Kerberos d'un compte

4768 : demande de ticket initial. 4769 : demande de ticket de service. 4771 : échec de préauthentification.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_event_id}} AS numero, sourceip,
       {{cp.win_service}} AS service, {{cp.win_chiffrement_ticket}} AS chiffrement, {{cp.krb_code_echec}} AS code_echec
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND username ILIKE '<utilisateur>'
  AND {{cp.win_event_id}} IN ('4768', '4769', '4770', '4771')
ORDER BY starttime
LIMIT 1000
LAST 24 HOURS
```

### KRB-02 Échecs Kerberos par code

Codes utiles : 0x6 compte inconnu, 0x12 compte désactivé ou verrouillé, 0x17 mot de passe expiré,
0x18 mauvais mot de passe, 0x25 décalage d'horloge.

```sql
SELECT {{cp.krb_code_echec}} AS code_echec, SUM(eventcount) AS nb, UNIQUECOUNT(username) AS nb_comptes, UNIQUECOUNT(sourceip) AS nb_adresses
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('4768', '4771')
  AND {{cp.krb_code_echec}} <> '0x0'
GROUP BY {{cp.krb_code_echec}}
ORDER BY nb DESC
LAST 24 HOURS
```

### KRB-03 Tickets demandés par une machine

```sql
SELECT username, {{cp.win_service}} AS service, {{cp.win_chiffrement_ticket}} AS chiffrement, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4769'
  AND sourceip = '<ip>'
GROUP BY username, {{cp.win_service}}, {{cp.win_chiffrement_ticket}}
ORDER BY nb DESC
LIMIT 200
LAST 24 HOURS
```

### KRB-04 Répartition des types de chiffrement

0x12 et 0x11 : AES. 0x17 : RC4, à faire disparaître. 0x1 et 0x3 : DES, anormal.

```sql
SELECT {{cp.win_chiffrement_ticket}} AS chiffrement, {{cp.win_event_id}} AS numero, SUM(eventcount) AS nb,
       UNIQUECOUNT(username) AS nb_comptes
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('4768', '4769')
GROUP BY {{cp.win_chiffrement_ticket}}, {{cp.win_event_id}}
ORDER BY nb DESC
LAST 24 HOURS
```

## NTLM

### NTLM-01 Authentifications NTLM d'un compte

4776 : validation des identifiants par le contrôleur. Le poste d'origine est dans la propriété du poste appelant.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_poste_appelant}} AS poste, {{cp.win_statut}} AS code_statut,
       LOGSOURCENAME(logsourceid) AS controleur
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4776'
  AND username ILIKE '<utilisateur>'
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### NTLM-02 Qui utilise encore NTLM plutôt que Kerberos ?

```sql
SELECT username, sourceip, {{cp.win_paquet_auth}} AS paquet, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} = '4624'
  AND {{cp.win_paquet_auth}} ILIKE '%NTLM%'
GROUP BY username, sourceip, {{cp.win_paquet_auth}}
ORDER BY nb DESC
LIMIT 200
LAST 24 HOURS
```

## LDAP et annuaire

### LDAP-01 Liaisons LDAP non signées ou en clair

Événement 2889 du service d'annuaire : qui se lie sans signature ni chiffrement.

```sql
SELECT sourceip, username, {{cp.ldap_type_liaison}} AS type_liaison, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ldap_type}}'
  AND {{cp.win_event_id}} = '2889'
GROUP BY sourceip, username, {{cp.ldap_type_liaison}}
ORDER BY nb DESC
LIMIT 200
LAST 7 DAYS
```

### LDAP-02 Recherches LDAP coûteuses ou très larges

Événement 1644 : filtre, nombre d'entrées parcourues. Les outils de cartographie d'annuaire y laissent leur trace.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, username, {{cp.ldap_filtre}} AS filtre
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ldap_type}}'
  AND {{cp.win_event_id}} = '1644'
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### LDAP-03 Échecs de liaison LDAP par adresse

```sql
SELECT sourceip, UNIQUECOUNT(username) AS nb_comptes, SUM(eventcount) AS nb_echecs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ldap_type}}'
  AND (QIDNAME(qid) ILIKE '%fail%' OR QIDNAME(qid) ILIKE '%invalid credentials%')
GROUP BY sourceip
ORDER BY nb_echecs DESC
LIMIT 100
LAST 24 HOURS
```

### LDAP-04 Modifications d'un objet de l'annuaire

5136 : attribut modifié. 5137 : objet créé. 5141 : objet supprimé.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_event_id}} AS numero, username AS auteur,
       {{cp.ad_objet}} AS objet, {{cp.ad_attribut}} AS attribut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('5136', '5137', '5141')
  AND {{cp.ad_objet}} ILIKE '%<nom de l objet>%'
ORDER BY starttime DESC
LIMIT 500
LAST 30 DAYS
```

### LDAP-05 Modifications de stratégies de groupe

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username AS auteur, {{cp.ad_objet}} AS objet, {{cp.ad_attribut}} AS attribut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND {{cp.win_event_id}} IN ('5136', '5137', '5141')
  AND {{cp.ad_objet}} ILIKE '%CN=Policies,CN=System%'
ORDER BY starttime DESC
LIMIT 200
LAST 30 DAYS
```

## Samba et SMB

### SMB-01 Authentifications sur un serveur Samba

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip, QIDNAME(qid) AS evenement
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.samba_type}}'
  AND LOGSOURCENAME(logsourceid) ILIKE '%<nom du serveur>%'
ORDER BY starttime DESC
LIMIT 500
LAST 24 HOURS
```

### SMB-02 Échecs d'authentification Samba par adresse

```sql
SELECT sourceip, UNIQUECOUNT(username) AS nb_comptes, SUM(eventcount) AS nb_echecs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.samba_type}}'
  AND (QIDNAME(qid) ILIKE '%fail%' OR UTF8(payload) ILIKE '%NT_STATUS_LOGON_FAILURE%' OR UTF8(payload) ILIKE '%NT_STATUS_WRONG_PASSWORD%')
GROUP BY sourceip
ORDER BY nb_echecs DESC
LIMIT 100
LAST 24 HOURS
```

### SMB-03 Opérations d'un compte sur les fichiers d'un partage Samba

Suppose le module d'audit des opérations de fichiers activé sur le serveur.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, sourceip, {{cp.partage_nom}} AS partage,
       {{cp.smb_operation}} AS operation, {{cp.partage_fichier}} AS fichier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.samba_type}}'
  AND username ILIKE '<utilisateur>'
ORDER BY starttime
LIMIT 1000
START '2026-01-15 08:00' STOP '2026-01-15 18:00'
```

### SMB-04 Répartition des opérations par compte

Beaucoup de `unlink` ou de `rename` en peu de temps : suppression ou chiffrement en masse.

```sql
SELECT username, {{cp.smb_operation}} AS operation, SUM(eventcount) AS nb, UNIQUECOUNT({{cp.partage_fichier}}) AS nb_fichiers
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.samba_type}}'
GROUP BY username, {{cp.smb_operation}}
ORDER BY nb DESC
LIMIT 100
LAST 1 HOURS
```

### SMB-05 Qui parle en SMB à qui (flux)

```sql
SELECT sourceip, destinationip, COUNT(*) AS nb_flux, SUM(sourcebytes) AS octets_envoyes, SUM(destinationbytes) AS octets_recus
FROM flows
WHERE destinationport IN (445, 139)
GROUP BY sourceip, destinationip
ORDER BY nb_flux DESC
LIMIT 200
LAST 24 HOURS
```

## SSH

### SSH-01 Connexions SSH réussies par compte et par adresse

```sql
SELECT username, sourceip, LOGSOURCENAME(logsourceid) AS serveur, {{cp.ssh_methode}} AS methode, SUM(eventcount) AS nb,
       DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND UTF8(payload) ILIKE '%sshd%Accepted%'
GROUP BY username, sourceip, logsourceid, {{cp.ssh_methode}}
ORDER BY nb DESC
LIMIT 200
LAST 24 HOURS
```

### SSH-02 Connexions par mot de passe là où une clé est attendue

```sql
SELECT username, sourceip, LOGSOURCENAME(logsourceid) AS serveur, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.linux_type}}'
  AND UTF8(payload) ILIKE '%sshd%Accepted password%'
GROUP BY username, sourceip, logsourceid
ORDER BY nb DESC
LIMIT 200
LAST 7 DAYS
```

### SSH-03 Rebonds : une machine interne qui ouvre du SSH vers beaucoup d'autres

```sql
SELECT sourceip, UNIQUECOUNT(destinationip) AS nb_cibles, COUNT(*) AS nb_flux
FROM flows
WHERE destinationport = 22 AND flowdirection = 'L2L'
GROUP BY sourceip
HAVING UNIQUECOUNT(destinationip) > 10
ORDER BY nb_cibles DESC
LIMIT 50
LAST 24 HOURS
```

### SSH-04 Sessions SSH longues ou volumineuses

```sql
SELECT sourceip, destinationip, SUM(sourcebytes) AS octets_envoyes, SUM(destinationbytes) AS octets_recus,
       (MAX(lastpackettime) - MIN(firstpackettime)) / 60000 AS duree_minutes
FROM flows
WHERE destinationport = 22
GROUP BY sourceip, destinationip
ORDER BY octets_envoyes DESC
LIMIT 50
LAST 24 HOURS
```

## Bureau à distance (RDP)

### RDP-01 Sessions de bureau à distance ouvertes sur une machine

4624 de type 10, 4778 : reconnexion, 4779 : déconnexion.

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_event_id}} AS numero, username, sourceip
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.windows_type}}'
  AND LOGSOURCENAME(logsourceid) ILIKE '%<nom de la machine>%'
  AND (({{cp.win_event_id}} = '4624' AND {{cp.win_logon_type}} = '10') OR {{cp.win_event_id}} IN ('4778', '4779'))
ORDER BY starttime DESC
LIMIT 500
LAST 7 DAYS
```

### RDP-02 Qui fait du bureau à distance vers qui (flux)

```sql
SELECT sourceip, destinationip, COUNT(*) AS nb_flux, SUM(sourcebytes + destinationbytes) AS octets
FROM flows
WHERE destinationport = 3389
GROUP BY sourceip, destinationip
ORDER BY nb_flux DESC
LIMIT 200
LAST 24 HOURS
```

## RADIUS et accès au réseau (802.1X)

### RAD-01 Refus d'accès au réseau par motif

Sur un serveur de stratégie réseau Windows : 6272 accès accordé, 6273 accès refusé.

```sql
SELECT {{cp.radius_raison}} AS motif, SUM(eventcount) AS nb, UNIQUECOUNT(username) AS nb_comptes
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.radius_type}}'
  AND {{cp.win_event_id}} = '6273'
GROUP BY {{cp.radius_raison}}
ORDER BY nb DESC
LAST 24 HOURS
```

### RAD-02 Historique d'accès au réseau d'un compte ou d'une carte

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.win_event_id}} AS numero, username, sourcemac,
       {{cp.reseau_port_commutateur}} AS port, {{cp.radius_raison}} AS motif
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.radius_type}}'
  AND (username ILIKE '<utilisateur>' OR sourcemac = '<adresse mac>')
ORDER BY starttime DESC
LIMIT 500
LAST 7 DAYS
```

## Commutateurs et couche 2

### L2-01 Violations de sécurité de port

```sql
SELECT LOGSOURCENAME(logsourceid) AS commutateur, {{cp.reseau_port_commutateur}} AS port, sourcemac, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.commutateur_type}}'
  AND (UTF8(payload) ILIKE '%PSECURE_VIOLATION%' OR UTF8(payload) ILIKE '%port-security%' OR UTF8(payload) ILIKE '%security violation%')
GROUP BY logsourceid, {{cp.reseau_port_commutateur}}, sourcemac
ORDER BY nb DESC
LIMIT 100
LAST 7 DAYS
```

### L2-02 Ports qui montent et tombent sans arrêt

```sql
SELECT LOGSOURCENAME(logsourceid) AS commutateur, {{cp.reseau_port_commutateur}} AS port, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.commutateur_type}}'
  AND (UTF8(payload) ILIKE '%UPDOWN%' OR UTF8(payload) ILIKE '%link down%' OR UTF8(payload) ILIKE '%link up%')
GROUP BY logsourceid, {{cp.reseau_port_commutateur}}
HAVING SUM(eventcount) > 20
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### L2-03 Changements de configuration des équipements réseau

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCENAME(logsourceid) AS equipement, username, sourceip, UTF8(payload) AS brut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.commutateur_type}}'
  AND (UTF8(payload) ILIKE '%CONFIG_I%' OR UTF8(payload) ILIKE '%configured from%' OR UTF8(payload) ILIKE '%commit%')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

## Autres protocoles (flux)

### NET-01 Qui parle à qui sur un port donné

Le gabarit pour tout protocole : changer le port.

```sql
SELECT sourceip, destinationip, PROTOCOLNAME(protocolid) AS protocole, COUNT(*) AS nb_flux,
       SUM(sourcebytes) AS octets_envoyes, SUM(destinationbytes) AS octets_recus
FROM flows
WHERE destinationport = <port>
GROUP BY sourceip, destinationip, protocolid
ORDER BY nb_flux DESC
LIMIT 200
LAST 24 HOURS
```

### NET-02 Protocoles en clair encore utilisés

Telnet 23, FTP 21, HTTP 80, POP3 110, IMAP 143, LDAP 389, SNMP 161, TFTP 69.

```sql
SELECT destinationport, UNIQUECOUNT(sourceip) AS nb_clients, UNIQUECOUNT(destinationip) AS nb_serveurs, COUNT(*) AS nb_flux
FROM flows
WHERE destinationport IN (21, 23, 69, 110, 143, 161, 389)
GROUP BY destinationport
ORDER BY nb_flux DESC
LAST 24 HOURS
```

### NET-03 Envois de courrier hors des serveurs de messagerie

Une machine qui parle SMTP directement vers Internet n'est pas un serveur de messagerie : pourriel ou exfiltration.

```sql
SELECT sourceip, UNIQUECOUNT(destinationip) AS nb_cibles, COUNT(*) AS nb_flux, SUM(sourcebytes) AS octets_envoyes
FROM flows
WHERE destinationport IN (25, 465, 587) AND flowdirection = 'L2R'
GROUP BY sourceip
ORDER BY nb_flux DESC
LIMIT 50
LAST 24 HOURS
```

### NET-04 Synchronisation de l'heure vers l'extérieur

```sql
SELECT sourceip, destinationip, COUNT(*) AS nb_flux
FROM flows
WHERE destinationport = 123 AND flowdirection = 'L2R'
GROUP BY sourceip, destinationip
ORDER BY nb_flux DESC
LIMIT 100
LAST 24 HOURS
```

### NET-05 Trafic ICMP anormalement volumineux

Canal caché ou balayage : beaucoup d'octets ou beaucoup de cibles en ICMP.

```sql
SELECT sourceip, UNIQUECOUNT(destinationip) AS nb_cibles, SUM(sourcebytes) AS octets_envoyes, COUNT(*) AS nb_flux
FROM flows
WHERE PROTOCOLNAME(protocolid) ILIKE '%icmp%'
GROUP BY sourceip
ORDER BY octets_envoyes DESC
LIMIT 50
LAST 24 HOURS
```

### NET-06 Machines les plus bavardes et répartition par application

```sql
SELECT sourceip, APPLICATIONNAME(applicationid) AS application, SUM(sourcebytes + destinationbytes) AS octets, COUNT(*) AS nb_flux
FROM flows
GROUP BY sourceip, applicationid
ORDER BY octets DESC
LIMIT 100
LAST 24 HOURS
```

### NET-07 Noms de serveur demandés en TLS par une machine

Par une sonde réseau : où va une machine quand le contenu est chiffré.

```sql
SELECT {{cp.tls_nom_serveur}} AS nom_serveur, destinationip, SUM(eventcount) AS nb, DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.sonde_type}}'
  AND sourceip = '<ip>'
  AND {{cp.tls_nom_serveur}} IS NOT NULL
GROUP BY {{cp.tls_nom_serveur}}, destinationip
ORDER BY nb DESC
LIMIT 200
LAST 24 HOURS
```

### NET-08 Certificats inhabituels vus sur le réseau

Certificats autosignés ou au sujet rare : un sujet vu vers une seule destination.

```sql
SELECT {{cp.tls_sujet}} AS sujet, UNIQUECOUNT(destinationip) AS nb_serveurs, UNIQUECOUNT(sourceip) AS nb_clients, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.sonde_type}}'
  AND {{cp.tls_sujet}} IS NOT NULL
GROUP BY {{cp.tls_sujet}}
HAVING UNIQUECOUNT(sourceip) <= 2
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```
