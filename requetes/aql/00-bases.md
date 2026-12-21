# AQL : bases et gabarits

Gabarits à connaître par cœur. Toutes les autres requêtes du dépôt en dérivent.

### BASE-01 Voir les derniers événements d'un type de source

Premier regard sur une source : quels événements, quels champs remplis.

**À modifier :** `<type de source>`, la période (`LAST 1 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCENAME(logsourceid) AS source_journal,
       QIDNAME(qid) AS evenement, CATEGORYNAME(category) AS categorie, sourceip, destinationip, username
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '<type de source>'
ORDER BY starttime DESC
LIMIT 100
LAST 1 HOURS
```

### BASE-02 Lire la charge utile brute d'un événement

Indispensable pour vérifier ce que le parsing a extrait ou raté.

**À modifier :** `<nom de la source>`, la période (`LAST 15 MINUTES`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, QIDNAME(qid) AS evenement, UTF8(payload) AS brut
FROM events
WHERE LOGSOURCENAME(logsourceid) ILIKE '%<nom de la source>%'
ORDER BY starttime DESC
LIMIT 20
LAST 15 MINUTES
```

### BASE-03 Chercher une chaîne dans la charge utile

Lent : toujours borner par un type de source et une fenêtre courte.

**À modifier :** `<type de source>`, `<chaine>`, la période (`LAST 2 HOURS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, LOGSOURCENAME(logsourceid) AS source_journal,
       sourceip, UTF8(payload) AS brut
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '<type de source>'
  AND UTF8(payload) ILIKE '%<chaine>%'
LIMIT 200
LAST 2 HOURS
```

### BASE-04 Répartition par nom d'événement

Quels événements une source produit, et en quelle quantité.

**À modifier :** `<type de source>`, la période (`LAST 24 HOURS`)

```sql
SELECT QIDNAME(qid) AS evenement, CATEGORYNAME(category) AS categorie, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '<type de source>'
GROUP BY qid, category
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### BASE-05 Courbe horaire d'un événement

Repérer un pic, un début ou une fin d'activité.

**À modifier :** `<type de source>`, `<evenement>`, la période (`LAST 7 DAYS`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH') AS heure, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '<type de source>'
  AND QIDNAME(qid) ILIKE '%<evenement>%'
GROUP BY DATEFORMAT(starttime,'yyyy-MM-dd HH')
ORDER BY heure
LAST 7 DAYS
```

### BASE-06 Fenêtre de temps exacte

Remplace `LAST n HOURS` quand on travaille sur la fenêtre d'un incident.

**À modifier :** `<ip>`, le créneau (`START '…' STOP '…'`)

```sql
SELECT DATEFORMAT(starttime,'yyyy-MM-dd HH:mm:ss') AS heure, QIDNAME(qid) AS evenement, sourceip, destinationip
FROM events
WHERE sourceip = '<ip>'
ORDER BY starttime
LIMIT 1000
START '2026-01-15 08:00' STOP '2026-01-15 09:30'
```

### BASE-07 Tout ce qu'une adresse a fait, toutes sources confondues

Vue d'ensemble d'une adresse avant d'entrer dans le détail.

**À modifier :** `<ip>`, la période (`LAST 24 HOURS`)

```sql
SELECT LOGSOURCETYPENAME(devicetype) AS type_source, QIDNAME(qid) AS evenement, SUM(eventcount) AS nb,
       DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier, DATEFORMAT(MAX(starttime),'yyyy-MM-dd HH:mm') AS dernier
FROM events
WHERE sourceip = '<ip>' OR destinationip = '<ip>'
GROUP BY devicetype, qid
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### BASE-08 Tout ce qu'un compte a fait

**À modifier :** `<utilisateur>`, la période (`LAST 24 HOURS`)

```sql
SELECT LOGSOURCETYPENAME(devicetype) AS type_source, QIDNAME(qid) AS evenement, sourceip, SUM(eventcount) AS nb
FROM events
WHERE username ILIKE '<utilisateur>'
GROUP BY devicetype, qid, sourceip
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### BASE-09 Appartenance à un jeu de référence ou à un réseau

Les deux filtres qui évitent les listes d'adresses écrites en dur.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, NETWORKNAME(sourceip) AS reseau, SUM(eventcount) AS nb
FROM events
WHERE REFERENCESETCONTAINS('Threat_IPs', sourceip)
  AND NOT INCIDR('10.0.0.0/8', sourceip)
GROUP BY sourceip
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### BASE-10 Compter des valeurs distinctes et filtrer sur un agrégat

`UNIQUECOUNT` et `HAVING` : la base de toute détection de balayage.

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, UNIQUECOUNT(destinationip) AS nb_cibles, UNIQUECOUNT(destinationport) AS nb_ports, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Firewall'
GROUP BY sourceip
HAVING UNIQUECOUNT(destinationip) > 50
ORDER BY nb_cibles DESC
LIMIT 50
LAST 1 HOURS
```
