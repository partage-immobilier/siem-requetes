# AQL : messagerie et accès distant (VPN)

## Messagerie

### MAIL-01 Cet utilisateur a-t-il reçu ce message ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.mail_expediteur}} AS expediteur, {{cp.mail_destinataire}} AS destinataire,
       {{cp.mail_objet}} AS objet, {{cp.mail_action}} AS action, {{cp.mail_verdict}} AS verdict
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.mail_type}}'
  AND {{cp.mail_destinataire}} ILIKE '%<destinataire>%'
  AND {{cp.mail_objet}} ILIKE '%<objet>%'
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### MAIL-02 Qui d'autre a reçu ce message ?

Après un signalement d'hameçonnage : la liste des destinataires du même expéditeur ou du même objet.

```sql
SELECT {{cp.mail_destinataire}} AS destinataire, {{cp.mail_action}} AS action, SUM(eventcount) AS nb,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.mail_type}}'
  AND ({{cp.mail_expediteur}} ILIKE '%<expediteur>%' OR {{cp.mail_objet}} ILIKE '%<objet>%')
GROUP BY {{cp.mail_destinataire}}, {{cp.mail_action}}
ORDER BY premier
LIMIT 500
LAST 7 DAYS
```

### MAIL-03 Qu'est-ce que la passerelle a bloqué ou mis en quarantaine ?

```sql
SELECT {{cp.mail_verdict}} AS verdict, {{cp.mail_action}} AS action, SUM(eventcount) AS nb,
       UNIQUECOUNT({{cp.mail_expediteur}}) AS nb_expediteurs, UNIQUECOUNT({{cp.mail_destinataire}}) AS nb_destinataires
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.mail_type}}'
GROUP BY {{cp.mail_verdict}}, {{cp.mail_action}}
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### MAIL-04 Quels expéditeurs envoient le plus de messages rejetés ?

```sql
SELECT {{cp.mail_expediteur}} AS expediteur, sourceip, {{cp.mail_verdict}} AS verdict, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.mail_type}}'
  AND {{cp.mail_action}} ILIKE '%<action de rejet>%'
GROUP BY {{cp.mail_expediteur}}, sourceip, {{cp.mail_verdict}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### MAIL-05 Quelles pièces jointes à risque sont arrivées ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.mail_expediteur}} AS expediteur, {{cp.mail_destinataire}} AS destinataire,
       {{cp.mail_piece_jointe}} AS piece_jointe, {{cp.mail_action}} AS action
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.mail_type}}'
  AND ({{cp.mail_piece_jointe}} ILIKE '%.exe' OR {{cp.mail_piece_jointe}} ILIKE '%.js' OR {{cp.mail_piece_jointe}} ILIKE '%.iso'
       OR {{cp.mail_piece_jointe}} ILIKE '%.lnk' OR {{cp.mail_piece_jointe}} ILIKE '%.docm' OR {{cp.mail_piece_jointe}} ILIKE '%.xlsm'
       OR {{cp.mail_piece_jointe}} ILIKE '%.html' OR {{cp.mail_piece_jointe}} ILIKE '%.zip')
ORDER BY starttime DESC
LIMIT 200
LAST 24 HOURS
```

### MAIL-06 Un compte interne envoie-t-il en masse ?

Compte compromis utilisé pour du pourriel : beaucoup de destinataires différents en peu de temps.

```sql
SELECT {{cp.mail_expediteur}} AS expediteur, UNIQUECOUNT({{cp.mail_destinataire}}) AS nb_destinataires, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.mail_type}}'
  AND {{cp.mail_expediteur}} ILIKE '%@<domaine interne>'
GROUP BY {{cp.mail_expediteur}}
HAVING UNIQUECOUNT({{cp.mail_destinataire}}) > 100
ORDER BY nb_destinataires DESC
LIMIT 50
LAST 1 HOURS
```

### MAIL-07 Des messages usurpent-ils notre domaine depuis l'extérieur ?

```sql
SELECT {{cp.mail_expediteur}} AS expediteur, sourceip, {{cp.mail_action}} AS action, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.mail_type}}'
  AND {{cp.mail_expediteur}} ILIKE '%@<domaine interne>'
  AND NOT INCIDR('10.0.0.0/8', sourceip)
GROUP BY {{cp.mail_expediteur}}, sourceip, {{cp.mail_action}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### MAIL-08 Tout le courrier d'un utilisateur sur un créneau

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, {{cp.mail_expediteur}} AS expediteur, {{cp.mail_destinataire}} AS destinataire,
       {{cp.mail_objet}} AS objet, {{cp.mail_piece_jointe}} AS piece_jointe, {{cp.mail_action}} AS action
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.mail_type}}'
  AND ({{cp.mail_expediteur}} ILIKE '%<adresse>%' OR {{cp.mail_destinataire}} ILIKE '%<adresse>%')
ORDER BY starttime
LIMIT 1000
START '2026-01-15 08:00' STOP '2026-01-15 18:00'
```

## Accès distant (VPN)

### VPN-01 Cet utilisateur s'est-il connecté au VPN, d'où et quand ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, QIDNAME(qid) AS evenement, sourceip,
       {{cp.pays_source}} AS pays, {{cp.vpn_ip_attribuee}} AS adresse_attribuee
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.vpn_type}}'
  AND username ILIKE '<utilisateur>'
ORDER BY starttime DESC
LIMIT 500
LAST 7 DAYS
```

### VPN-02 Qui avait cette adresse VPN à cette heure ?

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip AS adresse_publique, QIDNAME(qid) AS evenement
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.vpn_type}}'
  AND {{cp.vpn_ip_attribuee}} = '<ip interne>'
ORDER BY starttime DESC
LIMIT 200
START '2026-01-15 00:00' STOP '2026-01-15 23:59'
```

### VPN-03 Quels comptes échouent à se connecter ?

```sql
SELECT username, UNIQUECOUNT(sourceip) AS nb_adresses, SUM(eventcount) AS nb_echecs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.vpn_type}}'
  AND (QIDNAME(qid) ILIKE '%fail%' OR QIDNAME(qid) ILIKE '%denied%' OR QIDNAME(qid) ILIKE '%reject%')
GROUP BY username
ORDER BY nb_echecs DESC
LIMIT 100
LAST 24 HOURS
```

### VPN-04 Une adresse essaie-t-elle beaucoup de comptes sur le VPN ?

```sql
SELECT sourceip, {{cp.pays_source}} AS pays, UNIQUECOUNT(username) AS nb_comptes, SUM(eventcount) AS nb_echecs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.vpn_type}}'
  AND (QIDNAME(qid) ILIKE '%fail%' OR QIDNAME(qid) ILIKE '%denied%' OR QIDNAME(qid) ILIKE '%reject%')
GROUP BY sourceip, {{cp.pays_source}}
HAVING UNIQUECOUNT(username) > 5
ORDER BY nb_comptes DESC
LIMIT 50
LAST 24 HOURS
```

### VPN-05 Un même compte connecté depuis deux pays le même jour ?

```sql
SELECT username, UNIQUECOUNT({{cp.pays_source}}) AS nb_pays, UNIQUECOUNT(sourceip) AS nb_adresses, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.vpn_type}}'
  AND NOT (QIDNAME(qid) ILIKE '%fail%')
GROUP BY username
HAVING UNIQUECOUNT({{cp.pays_source}}) > 1
ORDER BY nb_pays DESC
LIMIT 50
LAST 24 HOURS
```

### VPN-06 Connexions depuis un pays inattendu

```sql
SELECT username, sourceip, {{cp.pays_source}} AS pays, SUM(eventcount) AS nb, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.vpn_type}}'
  AND {{cp.pays_source}} NOT IN ('<pays attendu 1>', '<pays attendu 2>')
GROUP BY username, sourceip, {{cp.pays_source}}
ORDER BY nb DESC
LIMIT 100
LAST 7 DAYS
```

### VPN-07 Connexions en dehors des heures ouvrées

```sql
SELECT username, sourceip, DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS heure, QIDNAME(qid) AS evenement
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.vpn_type}}'
  AND NOT (QIDNAME(qid) ILIKE '%fail%')
  AND (DATEFORMAT(starttime,'HH') < '06' OR DATEFORMAT(starttime,'HH') > '21')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```
