# AQL : messagerie et accès distant (VPN)

## Messagerie

### MAIL-01 Cet utilisateur a-t-il reçu ce message ?

**À modifier :** `<destinataire>`, `<objet>`, la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Sender" AS expediteur, "Recipient" AS destinataire,
       "Subject" AS objet, "Mail Action" AS action, "Mail Verdict" AS verdict
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Mail Gateway'
  AND "Recipient" ILIKE '%<destinataire>%'
  AND "Subject" ILIKE '%<objet>%'
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```

### MAIL-02 Qui d'autre a reçu ce message ?

Après un signalement d'hameçonnage : la liste des destinataires du même expéditeur ou du même objet.

**À modifier :** `<expediteur>`, `<objet>`, la période (`LAST 7 DAYS`)

```sql
SELECT "Recipient" AS destinataire, "Mail Action" AS action, SUM(eventcount) AS nb,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Mail Gateway'
  AND ("Sender" ILIKE '%<expediteur>%' OR "Subject" ILIKE '%<objet>%')
GROUP BY "Recipient", "Mail Action"
ORDER BY premier
LIMIT 500
LAST 7 DAYS
```

### MAIL-03 Qu'est-ce que la passerelle a bloqué ou mis en quarantaine ?

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT "Mail Verdict" AS verdict, "Mail Action" AS action, SUM(eventcount) AS nb,
       UNIQUECOUNT("Sender") AS nb_expediteurs, UNIQUECOUNT("Recipient") AS nb_destinataires
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Mail Gateway'
GROUP BY "Mail Verdict", "Mail Action"
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### MAIL-04 Quels expéditeurs envoient le plus de messages rejetés ?

**À modifier :** `<action de rejet>`, la période (`LAST 24 HOURS`)

```sql
SELECT "Sender" AS expediteur, sourceip, "Mail Verdict" AS verdict, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Mail Gateway'
  AND "Mail Action" ILIKE '%<action de rejet>%'
GROUP BY "Sender", sourceip, "Mail Verdict"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### MAIL-05 Quelles pièces jointes à risque sont arrivées ?

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Sender" AS expediteur, "Recipient" AS destinataire,
       "Attachment Name" AS piece_jointe, "Mail Action" AS action
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Mail Gateway'
  AND ("Attachment Name" ILIKE '%.exe' OR "Attachment Name" ILIKE '%.js' OR "Attachment Name" ILIKE '%.iso'
       OR "Attachment Name" ILIKE '%.lnk' OR "Attachment Name" ILIKE '%.docm' OR "Attachment Name" ILIKE '%.xlsm'
       OR "Attachment Name" ILIKE '%.html' OR "Attachment Name" ILIKE '%.zip')
ORDER BY starttime DESC
LIMIT 200
LAST 24 HOURS
```

### MAIL-06 Un compte interne envoie-t-il en masse ?

Compte compromis utilisé pour du pourriel : beaucoup de destinataires différents en peu de temps.

**À modifier :** `<domaine interne>`, la période (`LAST 1 HOURS`), le seuil

```sql
SELECT "Sender" AS expediteur, UNIQUECOUNT("Recipient") AS nb_destinataires, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Mail Gateway'
  AND "Sender" ILIKE '%@<domaine interne>'
GROUP BY "Sender"
HAVING UNIQUECOUNT("Recipient") > 100
ORDER BY nb_destinataires DESC
LIMIT 50
LAST 1 HOURS
```

### MAIL-07 Des messages usurpent-ils notre domaine depuis l'extérieur ?

**À modifier :** `<domaine interne>`, la période (`LAST 24 HOURS`)

```sql
SELECT "Sender" AS expediteur, sourceip, "Mail Action" AS action, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Mail Gateway'
  AND "Sender" ILIKE '%@<domaine interne>'
  AND NOT INCIDR('10.0.0.0/8', sourceip)
GROUP BY "Sender", sourceip, "Mail Action"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### MAIL-08 Tout le courrier d'un utilisateur sur un créneau

**À modifier :** `<adresse>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, "Sender" AS expediteur, "Recipient" AS destinataire,
       "Subject" AS objet, "Attachment Name" AS piece_jointe, "Mail Action" AS action
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Mail Gateway'
  AND ("Sender" ILIKE '%<adresse>%' OR "Recipient" ILIKE '%<adresse>%')
ORDER BY starttime
LIMIT 1000
START '2026-01-15 08:00' STOP '2026-01-15 18:00'
```

## Accès distant (VPN)

### VPN-01 Cet utilisateur s'est-il connecté au VPN, d'où et quand ?

**À modifier :** `<utilisateur>`, la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, QIDNAME(qid) AS evenement, sourceip,
       "Source Country" AS pays, "Assigned IP" AS adresse_attribuee
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'VPN Gateway'
  AND username ILIKE '<utilisateur>'
ORDER BY starttime DESC
LIMIT 500
LAST 7 DAYS
```

### VPN-02 Qui avait cette adresse VPN à cette heure ?

**À modifier :** `<ip interne>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, username, sourceip AS adresse_publique, QIDNAME(qid) AS evenement
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'VPN Gateway'
  AND "Assigned IP" = '<ip interne>'
ORDER BY starttime DESC
LIMIT 200
START '2026-01-15 00:00' STOP '2026-01-15 23:59'
```

### VPN-03 Quels comptes échouent à se connecter ?

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT username, UNIQUECOUNT(sourceip) AS nb_adresses, SUM(eventcount) AS nb_echecs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'VPN Gateway'
  AND (QIDNAME(qid) ILIKE '%fail%' OR QIDNAME(qid) ILIKE '%denied%' OR QIDNAME(qid) ILIKE '%reject%')
GROUP BY username
ORDER BY nb_echecs DESC
LIMIT 100
LAST 24 HOURS
```

### VPN-04 Une adresse essaie-t-elle beaucoup de comptes sur le VPN ?

**À modifier :** la période (`LAST 24 HOURS`), le seuil

```sql
SELECT sourceip, "Source Country" AS pays, UNIQUECOUNT(username) AS nb_comptes, SUM(eventcount) AS nb_echecs
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'VPN Gateway'
  AND (QIDNAME(qid) ILIKE '%fail%' OR QIDNAME(qid) ILIKE '%denied%' OR QIDNAME(qid) ILIKE '%reject%')
GROUP BY sourceip, "Source Country"
HAVING UNIQUECOUNT(username) > 5
ORDER BY nb_comptes DESC
LIMIT 50
LAST 24 HOURS
```

### VPN-05 Un même compte connecté depuis deux pays le même jour ?

**À modifier :** la période (`LAST 24 HOURS`), le seuil

```sql
SELECT username, UNIQUECOUNT("Source Country") AS nb_pays, UNIQUECOUNT(sourceip) AS nb_adresses, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'VPN Gateway'
  AND NOT (QIDNAME(qid) ILIKE '%fail%')
GROUP BY username
HAVING UNIQUECOUNT("Source Country") > 1
ORDER BY nb_pays DESC
LIMIT 50
LAST 24 HOURS
```

### VPN-06 Connexions depuis un pays inattendu

**À modifier :** `<pays attendu 1>`, `<pays attendu 2>`, la période (`LAST 7 DAYS`)

```sql
SELECT username, sourceip, "Source Country" AS pays, SUM(eventcount) AS nb, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'VPN Gateway'
  AND "Source Country" NOT IN ('<pays attendu 1>', '<pays attendu 2>')
GROUP BY username, sourceip, "Source Country"
ORDER BY nb DESC
LIMIT 100
LAST 7 DAYS
```

### VPN-07 Connexions en dehors des heures ouvrées

**À modifier :** la période (`LAST 7 DAYS`)

```sql
SELECT username, sourceip, DATEFORMAT(starttime,'yyyy-MM-dd HH:mm') AS heure, QIDNAME(qid) AS evenement
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'VPN Gateway'
  AND NOT (QIDNAME(qid) ILIKE '%fail%')
  AND (DATEFORMAT(starttime,'HH') < '06' OR DATEFORMAT(starttime,'HH') > '21')
ORDER BY starttime DESC
LIMIT 200
LAST 7 DAYS
```
