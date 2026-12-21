# ELK : bases et filtres Kibana (KQL)

Les filtres KQL se collent dans la barre de recherche de Discover, après avoir choisi la vue de données
(motif d'index) et la période. KQL filtre mais n'agrège pas : pour compter, utiliser Lens ou ES|QL
(fichier `02-agregations-esql.md`).

### KQL-01 Une adresse, comme source ou comme client

Vue de données : `{{idx.web_acces}}`

```kql
{{f.source_ip}} : "<ip>" or {{f.client_ip}} : "<ip>"
```

### KQL-02 Une plage d'adresses

```kql
{{f.source_ip}} : "10.20.0.0/16"
```

### KQL-03 Erreurs du serveur sur une application

Vue de données : `{{idx.web_acces}}`

```kql
{{f.http_host}} : "<hote>" and {{f.http_statut}} >= 500
```

### KQL-04 Requêtes réussies sur un chemin sensible

```kql
{{f.http_uri}} : (*admin* or *login* or *upload*) and {{f.http_statut}} : 200 and not {{f.source_ip}} : "10.0.0.0/8"
```

### KQL-05 Traces d'injection dans le chemin ou les paramètres

```kql
{{f.http_uri}} : (*..%2f* or *etc/passwd* or *\<script*) or {{f.http_requete}} : (*union*select* or *sleep\(* or *jndi\:* or *cmd=*)
```

### KQL-06 Méthodes inhabituelles

```kql
not {{f.http_methode}} : (GET or POST or HEAD or OPTIONS)
```

### KQL-07 Agents utilisateurs d'outils

```kql
{{f.user_agent}} : (*sqlmap* or *nikto* or *nuclei* or *masscan* or *zgrab* or *python-requests* or *curl* or *Go-http-client*)
```

### KQL-08 Agent utilisateur absent

```kql
not {{f.user_agent}} : *
```

### KQL-09 Envoi de fichier puis appel d'un script

Vue de données : `{{idx.web_acces}}`. Trier par date croissante pour lire la séquence.

```kql
{{f.source_ip}} : "<ip>" and ( ({{f.http_methode}} : POST and {{f.http_uri}} : *upload*) or {{f.http_uri}} : (*.php or *.jsp or *.aspx) )
```

### KQL-10 Réponses volumineuses

Exfiltration par le web : réponses de plus de 10 Mo.

```kql
{{f.http_octets}} > 10000000 and {{f.http_statut}} : 200
```

### KQL-11 Requêtes lentes

La durée est en nanosecondes dans le schéma commun : ici plus de cinq secondes.

```kql
{{f.http_duree}} > 5000000000
```

### KQL-12 Erreurs applicatives autour d'un instant

Vue de données : `{{idx.web_erreur}}`. Régler la période sur la fenêtre de l'incident.

```kql
{{f.hote}} : "<serveur>" and {{f.erreur_niveau}} : (error or crit or alert or emerg)
```

### KQL-13 Échecs d'authentification d'un compte

Vue de données : `{{idx.auth}}`

```kql
{{f.utilisateur}} : "<utilisateur>" and {{f.resultat}} : failure
```

### KQL-14 Succès d'authentification depuis l'extérieur

```kql
{{f.resultat}} : success and {{f.action}} : *logon* and not {{f.source_ip}} : ("10.0.0.0/8" or "172.16.0.0/12" or "192.168.0.0/16")
```

### KQL-15 Événements Windows sensibles

Effacement de journal, création de compte, ajout à un groupe.

```kql
{{f.code}} : (1102 or 4720 or 4728 or 4732 or 4756)
```

### KQL-16 Requêtes DNS vers un domaine

Vue de données : `{{idx.dns}}`

```kql
{{f.dns_question}} : *<domaine>
```

### KQL-17 Réponses « domaine inexistant » d'un poste

```kql
{{f.source_ip}} : "<ip>" and {{f.dns_code}} : NXDOMAIN
```

### KQL-18 Types d'enregistrement rares

```kql
{{f.dns_type}} : (TXT or NULL or ANY or AXFR)
```

### KQL-19 Sorties vers Internet hors ports usuels

Vue de données : `{{idx.reseau}}`

```kql
{{f.reseau_direction}} : (outbound or egress) and not {{f.dest_port}} : (80 or 443 or 53 or 123)
```

### KQL-20 Événements du pare-feu applicatif pour une règle

Vue de données : `{{idx.waf}}`

```kql
{{f.waf_regle}} : "<regle>" and {{f.http_host}} : "<hote>"
```

### KQL-21 Recherche plein texte d'un indicateur

Dernier recours : fenêtre courte.

```kql
{{f.message}} : "<indicateur>"
```

### KQL-22 Origine géographique inattendue

```kql
{{f.http_statut}} : 200 and {{f.http_uri}} : *login* and not {{f.pays}} : (FR or BE or CH or LU)
```

### KQL-23 Requêtes venant d'un site référent externe

Utile pour les formulaires sensibles : d'où arrivent les envois.

```kql
{{f.http_methode}} : POST and {{f.http_referer}} : * and not {{f.http_referer}} : *<domaine de l application>*
```
