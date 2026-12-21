# AQL : détections, réseau

Même format : technique, sources, faux positifs connus, requête.

### DET-NET-01 Balayage horizontal : une machine interne, un port, beaucoup de cibles

**Technique :** T1046. **Sources :** pare-feu ou flux. **Faux positifs :** scanners de vulnérabilités autorisés, supervision.

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, destinationport, UNIQUECOUNT(destinationip) AS nb_cibles
FROM flows
WHERE flowdirection = 'L2L'
  AND NOT REFERENCESETCONTAINS('Authorized_Scanners', sourceip)
GROUP BY sourceip, destinationport
HAVING UNIQUECOUNT(destinationip) > 250
ORDER BY nb_cibles DESC
LIMIT 50
LAST 1 HOURS
```

### DET-NET-02 Balayage vertical : une machine interne, une cible, beaucoup de ports

**Technique :** T1046. **Sources :** pare-feu ou flux. **Faux positifs :** scanners autorisés.

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, destinationip, UNIQUECOUNT(destinationport) AS nb_ports
FROM flows
WHERE flowdirection = 'L2L'
  AND NOT REFERENCESETCONTAINS('Authorized_Scanners', sourceip)
GROUP BY sourceip, destinationip
HAVING UNIQUECOUNT(destinationport) > 500
ORDER BY nb_ports DESC
LIMIT 50
LAST 1 HOURS
```

### DET-NET-03 SMB sortant vers Internet

**Technique :** T1187, T1048. **Sources :** pare-feu ou flux. **Faux positifs :** presque aucun ; un partage externe légitime doit être connu.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, destinationip, COUNT(*) AS nb_flux, SUM(sourcebytes) AS octets_envoyes
FROM flows
WHERE destinationport IN (445, 139) AND flowdirection = 'L2R'
GROUP BY sourceip, destinationip
ORDER BY nb_flux DESC
LIMIT 100
LAST 24 HOURS
```

### DET-NET-04 LDAP sortant vers Internet

**Technique :** T1190, T1071. **Sources :** pare-feu ou flux. **Faux positifs :** annuaire hébergé à l'extérieur et déclaré.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, destinationip, destinationport, COUNT(*) AS nb_flux
FROM flows
WHERE destinationport IN (389, 636, 1389) AND flowdirection = 'L2R'
GROUP BY sourceip, destinationip, destinationport
ORDER BY nb_flux DESC
LIMIT 100
LAST 24 HOURS
```

### DET-NET-05 Authentification en clair sur le réseau

**Technique :** T1040. **Sources :** flux. **Faux positifs :** anciens équipements ; l'objectif est de les recenser pour les faire disparaître.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, destinationip, destinationport, COUNT(*) AS nb_flux
FROM flows
WHERE destinationport IN (21, 23, 110, 143, 389, 512, 513, 514)
GROUP BY sourceip, destinationip, destinationport
ORDER BY nb_flux DESC
LIMIT 200
LAST 24 HOURS
```

### DET-NET-06 Protocole qui ne correspond pas à son port

**Technique :** T1571. **Sources :** flux avec reconnaissance d'application. **Faux positifs :** services déplacés volontairement sur un autre port.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, destinationip, destinationport, APPLICATIONNAME(applicationid) AS application, COUNT(*) AS nb_flux
FROM flows
WHERE (destinationport = 443 AND NOT (APPLICATIONNAME(applicationid) ILIKE '%ssl%' OR APPLICATIONNAME(applicationid) ILIKE '%https%' OR APPLICATIONNAME(applicationid) ILIKE '%tls%'))
   OR (destinationport = 53 AND NOT (APPLICATIONNAME(applicationid) ILIKE '%dns%'))
   OR (APPLICATIONNAME(applicationid) ILIKE '%ssh%' AND destinationport <> 22)
GROUP BY sourceip, destinationip, destinationport, applicationid
ORDER BY nb_flux DESC
LIMIT 100
LAST 24 HOURS
```

### DET-NET-07 Trafic vers le réseau Tor

**Technique :** T1090.003. **Sources :** pare-feu ou flux, liste de nœuds tenue à jour. **Faux positifs :** liste périmée.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, destinationip, destinationport, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Firewall'
  AND REFERENCESETCONTAINS('Tor_Exit_Nodes', destinationip)
GROUP BY sourceip, destinationip, destinationport
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-NET-08 Outil de prise en main à distance vu par le DNS

**Technique :** T1219. **Sources :** DNS. **Faux positifs :** outil utilisé officiellement par le support ; ne garder dans la liste que les autres.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, "DNS Query" AS domaine, SUM(eventcount) AS nb, DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DNS Server'
  AND REFERENCESETCONTAINS('Remote_Access_Tool_Domains', "DNS Query")
GROUP BY sourceip, "DNS Query"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-NET-09 Machines qui interrogent des fournisseurs de DNS dynamique

**Technique :** T1568. **Sources :** DNS. **Faux positifs :** usages personnels (caméras, serveurs domestiques).

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, "DNS Query" AS domaine, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DNS Server'
  AND REFERENCESETCONTAINS('Dynamic_DNS_Domains', "DNS Query")
GROUP BY sourceip, "DNS Query"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-NET-10 Rafale de requêtes DNS de type ANY

**Technique :** T1498.002. **Sources :** DNS. **Faux positifs :** outils de diagnostic.

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, SUM(eventcount) AS nb, UNIQUECOUNT("DNS Query") AS nb_domaines
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DNS Server'
  AND "DNS Query Type" = 'ANY'
GROUP BY sourceip
HAVING SUM(eventcount) > 100
ORDER BY nb DESC
LIMIT 50
LAST 1 HOURS
```

### DET-NET-11 Échecs DNS en excès

**Technique :** T1568.002, T1071.004. **Sources :** DNS. **Faux positifs :** poste nomade qui cherche des ressources internes hors du réseau.

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, SUM(eventcount) AS nb_echecs, UNIQUECOUNT("DNS Query") AS nb_domaines
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DNS Server'
  AND ("DNS Response Code" ILIKE '%NXDOMAIN%' OR "DNS Response Code" ILIKE '%SERVFAIL%')
GROUP BY sourceip
HAVING SUM(eventcount) > 500
ORDER BY nb_echecs DESC
LIMIT 50
LAST 1 HOURS
```

### DET-NET-12 Longueur moyenne des noms DNS anormale pour une machine

**Technique :** T1071.004, T1048.003. **Sources :** DNS. **Faux positifs :** réseaux de diffusion de contenu et antivirus qui encodent des données dans les noms.

**À modifier :** la période (`LAST 24 HOURS`), le seuil

```sql
SELECT sourceip, AVG(STRLEN("DNS Query")) AS longueur_moyenne, MAX(STRLEN("DNS Query")) AS longueur_max, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DNS Server'
GROUP BY sourceip
HAVING AVG(STRLEN("DNS Query")) > 40 AND SUM(eventcount) > 200
ORDER BY longueur_moyenne DESC
LIMIT 50
LAST 24 HOURS
```

### DET-NET-13 Serveur DHCP non autorisé

**Technique :** T1557.003. **Sources :** flux ou pare-feu. **Faux positifs :** nouveau serveur non déclaré, box personnelle branchée sur le réseau.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, COUNT(*) AS nb_flux, UNIQUECOUNT(destinationip) AS nb_clients
FROM flows
WHERE sourceport = 67
  AND NOT REFERENCESETCONTAINS('Authorized_DHCP_Servers', sourceip)
GROUP BY sourceip
ORDER BY nb_flux DESC
LIMIT 50
LAST 24 HOURS
```

### DET-NET-14 Carte réseau inconnue sur le réseau

**Technique :** T1200. **Sources :** DHCP, liste des cartes autorisées. **Faux positifs :** matériel neuf pas encore inventorié.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT "MAC Address" AS mac, "Client Hostname" AS nom_hote, sourceip, DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premiere_vue
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'DHCP Server'
  AND NOT REFERENCESETCONTAINS('Authorized_MAC_Addresses', "MAC Address")
GROUP BY "MAC Address", "Client Hostname", sourceip
ORDER BY premiere_vue DESC
LIMIT 100
LAST 24 HOURS
```

### DET-NET-15 Empoisonnement de la table d'adresses (ARP)

**Technique :** T1557.002. **Sources :** commutateurs avec inspection ARP. **Faux positifs :** bascule d'une adresse virtuelle entre deux équipements.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT LOGSOURCENAME(logsourceid) AS commutateur, "Switch Port" AS port, sourcemac, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Network Switch'
  AND (UTF8(payload) ILIKE '%DAI%' OR UTF8(payload) ILIKE '%ARP%inspection%' OR UTF8(payload) ILIKE '%duplicate address%')
GROUP BY logsourceid, "Switch Port", sourcemac
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### DET-NET-16 Force brute sur le bureau à distance vue par le réseau

**Technique :** T1110.001, T1021.001. **Sources :** flux. **Faux positifs :** passerelle de bureau à distance très utilisée.

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, destinationip, COUNT(*) AS nb_flux
FROM flows
WHERE destinationport = 3389
GROUP BY sourceip, destinationip
HAVING COUNT(*) > 100
ORDER BY nb_flux DESC
LIMIT 50
LAST 1 HOURS
```

### DET-NET-17 Pic de trafic SMB depuis une machine

**Technique :** T1021.002, T1486. **Sources :** flux. **Faux positifs :** sauvegardes, déploiements de logiciels.

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT sourceip, UNIQUECOUNT(destinationip) AS nb_cibles, COUNT(*) AS nb_flux, SUM(sourcebytes + destinationbytes) AS octets
FROM flows
WHERE destinationport = 445 AND flowdirection = 'L2L'
GROUP BY sourceip
HAVING UNIQUECOUNT(destinationip) > 30
ORDER BY nb_cibles DESC
LIMIT 50
LAST 1 HOURS
```

### DET-NET-18 Trafic interdit pourtant accepté par le pare-feu

**Technique :** T1048. **Sources :** pare-feu. **Faux positifs :** règle temporaire oubliée ; c'est justement ce qu'on cherche.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, destinationip, destinationport, "Firewall Rule" AS regle, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Firewall'
  AND "Firewall Action" = 'allow'
  AND eventdirection = 'L2R'
  AND destinationport IN (21, 23, 69, 135, 139, 445, 1433, 3306, 3389, 5900)
GROUP BY sourceip, destinationip, destinationport, "Firewall Rule"
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-NET-19 SSH vers un port non standard

**Technique :** T1571, T1021.004. **Sources :** flux avec reconnaissance d'application. **Faux positifs :** serveurs dont le port a été déplacé.

**À modifier :** la période (`LAST 24 HOURS`)

```sql
SELECT sourceip, destinationip, destinationport, COUNT(*) AS nb_flux
FROM flows
WHERE APPLICATIONNAME(applicationid) ILIKE '%ssh%' AND destinationport <> 22
GROUP BY sourceip, destinationip, destinationport
ORDER BY nb_flux DESC
LIMIT 100
LAST 24 HOURS
```

### DET-NET-20 Exfiltration : gros volume sortant vers une destination nouvelle

**Technique :** T1041, T1048. **Sources :** flux. **Faux positifs :** sauvegarde externalisée, mise à jour, visioconférence.

**À modifier :** la période (`LAST 24 HOURS`), le seuil

```sql
SELECT sourceip, destinationip, destinationport, SUM(sourcebytes) AS octets_envoyes, COUNT(*) AS nb_flux
FROM flows
WHERE flowdirection = 'L2R'
GROUP BY sourceip, destinationip, destinationport
HAVING SUM(sourcebytes) > 1000000000
ORDER BY octets_envoyes DESC
LIMIT 50
LAST 24 HOURS
```

### DET-NET-21 Volume élevé d'alertes d'intrusion pour une même machine

**Technique :** T1190, T1210. **Sources :** sonde de détection d'intrusion. **Faux positifs :** signature bruyante à régler.

**À modifier :** la période (`LAST 1 HOURS`), le seuil

```sql
SELECT destinationip, UNIQUECOUNT("IDS Signature") AS nb_signatures, UNIQUECOUNT(sourceip) AS nb_sources, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Intrusion Detection System'
GROUP BY destinationip
HAVING UNIQUECOUNT("IDS Signature") > 5
ORDER BY nb DESC
LIMIT 50
LAST 1 HOURS
```

### DET-NET-22 Signature d'intrusion rare

**Technique :** T1190. **Sources :** sonde de détection d'intrusion. **Faux positifs :** signature nouvelle après une mise à jour des règles.

**À modifier :** la période (`LAST 7 DAYS`), le seuil

```sql
SELECT "IDS Signature" AS signature, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources, UNIQUECOUNT(destinationip) AS nb_cibles
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = 'Intrusion Detection System'
GROUP BY "IDS Signature"
HAVING SUM(eventcount) <= 3
ORDER BY nb
LIMIT 100
LAST 7 DAYS
```
