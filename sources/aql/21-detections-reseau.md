# AQL : détections, réseau

Même format : technique, sources, faux positifs connus, requête.

### DET-NET-01 Balayage horizontal : une machine interne, un port, beaucoup de cibles

**Technique :** T1046. **Sources :** pare-feu ou flux. **Faux positifs :** scanners de vulnérabilités autorisés, supervision.

```sql
SELECT sourceip, destinationport, UNIQUECOUNT(destinationip) AS nb_cibles
FROM flows
WHERE flowdirection = 'L2L'
  AND NOT REFERENCESETCONTAINS('{{rs.ip_scanners_autorises}}', sourceip)
GROUP BY sourceip, destinationport
HAVING UNIQUECOUNT(destinationip) > 250
ORDER BY nb_cibles DESC
LIMIT 50
LAST 1 HOURS
```

### DET-NET-02 Balayage vertical : une machine interne, une cible, beaucoup de ports

**Technique :** T1046. **Sources :** pare-feu ou flux. **Faux positifs :** scanners autorisés.

```sql
SELECT sourceip, destinationip, UNIQUECOUNT(destinationport) AS nb_ports
FROM flows
WHERE flowdirection = 'L2L'
  AND NOT REFERENCESETCONTAINS('{{rs.ip_scanners_autorises}}', sourceip)
GROUP BY sourceip, destinationip
HAVING UNIQUECOUNT(destinationport) > 500
ORDER BY nb_ports DESC
LIMIT 50
LAST 1 HOURS
```

### DET-NET-03 SMB sortant vers Internet

**Technique :** T1187, T1048. **Sources :** pare-feu ou flux. **Faux positifs :** presque aucun ; un partage externe légitime doit être connu.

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

```sql
SELECT sourceip, destinationip, destinationport, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.pf_type}}'
  AND REFERENCESETCONTAINS('{{rs.noeuds_tor}}', destinationip)
GROUP BY sourceip, destinationip, destinationport
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-NET-08 Outil de prise en main à distance vu par le DNS

**Technique :** T1219. **Sources :** DNS. **Faux positifs :** outil utilisé officiellement par le support ; ne garder dans la liste que les autres.

```sql
SELECT sourceip, {{cp.dns_requete}} AS domaine, SUM(eventcount) AS nb, DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premier
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dns_type}}'
  AND REFERENCESETCONTAINS('{{rs.domaines_acces_distant}}', {{cp.dns_requete}})
GROUP BY sourceip, {{cp.dns_requete}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-NET-09 Machines qui interrogent des fournisseurs de DNS dynamique

**Technique :** T1568. **Sources :** DNS. **Faux positifs :** usages personnels (caméras, serveurs domestiques).

```sql
SELECT sourceip, {{cp.dns_requete}} AS domaine, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dns_type}}'
  AND REFERENCESETCONTAINS('{{rs.domaines_dns_dynamiques}}', {{cp.dns_requete}})
GROUP BY sourceip, {{cp.dns_requete}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-NET-10 Rafale de requêtes DNS de type ANY

**Technique :** T1498.002. **Sources :** DNS. **Faux positifs :** outils de diagnostic.

```sql
SELECT sourceip, SUM(eventcount) AS nb, UNIQUECOUNT({{cp.dns_requete}}) AS nb_domaines
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dns_type}}'
  AND {{cp.dns_type}} = 'ANY'
GROUP BY sourceip
HAVING SUM(eventcount) > 100
ORDER BY nb DESC
LIMIT 50
LAST 1 HOURS
```

### DET-NET-11 Échecs DNS en excès

**Technique :** T1568.002, T1071.004. **Sources :** DNS. **Faux positifs :** poste nomade qui cherche des ressources internes hors du réseau.

```sql
SELECT sourceip, SUM(eventcount) AS nb_echecs, UNIQUECOUNT({{cp.dns_requete}}) AS nb_domaines
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dns_type}}'
  AND ({{cp.dns_reponse}} ILIKE '%NXDOMAIN%' OR {{cp.dns_reponse}} ILIKE '%SERVFAIL%')
GROUP BY sourceip
HAVING SUM(eventcount) > 500
ORDER BY nb_echecs DESC
LIMIT 50
LAST 1 HOURS
```

### DET-NET-12 Longueur moyenne des noms DNS anormale pour une machine

**Technique :** T1071.004, T1048.003. **Sources :** DNS. **Faux positifs :** réseaux de diffusion de contenu et antivirus qui encodent des données dans les noms.

```sql
SELECT sourceip, AVG(STRLEN({{cp.dns_requete}})) AS longueur_moyenne, MAX(STRLEN({{cp.dns_requete}})) AS longueur_max, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dns_type}}'
GROUP BY sourceip
HAVING AVG(STRLEN({{cp.dns_requete}})) > 40 AND SUM(eventcount) > 200
ORDER BY longueur_moyenne DESC
LIMIT 50
LAST 24 HOURS
```

### DET-NET-13 Serveur DHCP non autorisé

**Technique :** T1557.003. **Sources :** flux ou pare-feu. **Faux positifs :** nouveau serveur non déclaré, box personnelle branchée sur le réseau.

```sql
SELECT sourceip, COUNT(*) AS nb_flux, UNIQUECOUNT(destinationip) AS nb_clients
FROM flows
WHERE sourceport = 67
  AND NOT REFERENCESETCONTAINS('{{rs.serveurs_dhcp_autorises}}', sourceip)
GROUP BY sourceip
ORDER BY nb_flux DESC
LIMIT 50
LAST 24 HOURS
```

### DET-NET-14 Carte réseau inconnue sur le réseau

**Technique :** T1200. **Sources :** DHCP, liste des cartes autorisées. **Faux positifs :** matériel neuf pas encore inventorié.

```sql
SELECT {{cp.dhcp_mac}} AS mac, {{cp.dhcp_nom_hote}} AS nom_hote, sourceip, DATEFORMAT(MIN(starttime),'yyyy-MM-dd HH:mm') AS premiere_vue
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.dhcp_type}}'
  AND NOT REFERENCESETCONTAINS('{{rs.cartes_reseau_autorisees}}', {{cp.dhcp_mac}})
GROUP BY {{cp.dhcp_mac}}, {{cp.dhcp_nom_hote}}, sourceip
ORDER BY premiere_vue DESC
LIMIT 100
LAST 24 HOURS
```

### DET-NET-15 Empoisonnement de la table d'adresses (ARP)

**Technique :** T1557.002. **Sources :** commutateurs avec inspection ARP. **Faux positifs :** bascule d'une adresse virtuelle entre deux équipements.

```sql
SELECT LOGSOURCENAME(logsourceid) AS commutateur, {{cp.reseau_port_commutateur}} AS port, sourcemac, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.commutateur_type}}'
  AND (UTF8(payload) ILIKE '%DAI%' OR UTF8(payload) ILIKE '%ARP%inspection%' OR UTF8(payload) ILIKE '%duplicate address%')
GROUP BY logsourceid, {{cp.reseau_port_commutateur}}, sourcemac
ORDER BY nb DESC
LIMIT 50
LAST 24 HOURS
```

### DET-NET-16 Force brute sur le bureau à distance vue par le réseau

**Technique :** T1110.001, T1021.001. **Sources :** flux. **Faux positifs :** passerelle de bureau à distance très utilisée.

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

```sql
SELECT sourceip, destinationip, destinationport, {{cp.pf_regle}} AS regle, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.pf_type}}'
  AND {{cp.pf_action}} = '{{val.pf_accepte}}'
  AND eventdirection = 'L2R'
  AND destinationport IN (21, 23, 69, 135, 139, 445, 1433, 3306, 3389, 5900)
GROUP BY sourceip, destinationip, destinationport, {{cp.pf_regle}}
ORDER BY nb DESC
LIMIT 100
LAST 24 HOURS
```

### DET-NET-19 SSH vers un port non standard

**Technique :** T1571, T1021.004. **Sources :** flux avec reconnaissance d'application. **Faux positifs :** serveurs dont le port a été déplacé.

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

```sql
SELECT destinationip, UNIQUECOUNT({{cp.ids_signature}}) AS nb_signatures, UNIQUECOUNT(sourceip) AS nb_sources, SUM(eventcount) AS nb
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ids_type}}'
GROUP BY destinationip
HAVING UNIQUECOUNT({{cp.ids_signature}}) > 5
ORDER BY nb DESC
LIMIT 50
LAST 1 HOURS
```

### DET-NET-22 Signature d'intrusion rare

**Technique :** T1190. **Sources :** sonde de détection d'intrusion. **Faux positifs :** signature nouvelle après une mise à jour des règles.

```sql
SELECT {{cp.ids_signature}} AS signature, SUM(eventcount) AS nb, UNIQUECOUNT(sourceip) AS nb_sources, UNIQUECOUNT(destinationip) AS nb_cibles
FROM events
WHERE LOGSOURCETYPENAME(devicetype) = '{{ls.ids_type}}'
GROUP BY {{cp.ids_signature}}
HAVING SUM(eventcount) <= 3
ORDER BY nb
LIMIT 100
LAST 7 DAYS
```
