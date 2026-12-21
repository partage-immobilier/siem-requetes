# ELK : bases et filtres Kibana (KQL)

Les filtres KQL se collent dans la barre de recherche de Discover, après avoir choisi la vue de données
(motif d'index) et la période. KQL filtre mais n'agrège pas : pour compter, utiliser Lens ou ES|QL
(fichier `02-agregations-esql.md`).

### KQL-01 Une adresse, comme source ou comme client

Vue de données : `logs-web.access-*`

**À modifier :** `<ip>`

```kql
source.ip : "<ip>" or client.ip : "<ip>"
```

### KQL-02 Une plage d'adresses

**À modifier :** rien, sauf la période dans l'interface

```kql
source.ip : "10.20.0.0/16"
```

### KQL-03 Erreurs du serveur sur une application

Vue de données : `logs-web.access-*`

**À modifier :** `<hote>`

```kql
url.domain : "<hote>" and http.response.status_code >= 500
```

### KQL-04 Requêtes réussies sur un chemin sensible

**À modifier :** rien, sauf la période dans l'interface

```kql
url.path : (*admin* or *login* or *upload*) and http.response.status_code : 200 and not source.ip : "10.0.0.0/8"
```

### KQL-05 Traces d'injection dans le chemin ou les paramètres

**À modifier :** rien, sauf la période dans l'interface

```kql
url.path : (*..%2f* or *etc/passwd* or *\<script*) or url.query : (*union*select* or *sleep\(* or *jndi\:* or *cmd=*)
```

### KQL-06 Méthodes inhabituelles

**À modifier :** rien, sauf la période dans l'interface

```kql
not http.request.method : (GET or POST or HEAD or OPTIONS)
```

### KQL-07 Agents utilisateurs d'outils

**À modifier :** rien, sauf la période dans l'interface

```kql
user_agent.original : (*sqlmap* or *nikto* or *nuclei* or *masscan* or *zgrab* or *python-requests* or *curl* or *Go-http-client*)
```

### KQL-08 Agent utilisateur absent

**À modifier :** rien, sauf la période dans l'interface

```kql
not user_agent.original : *
```

### KQL-09 Envoi de fichier puis appel d'un script

Vue de données : `logs-web.access-*`. Trier par date croissante pour lire la séquence.

**À modifier :** `<ip>`

```kql
source.ip : "<ip>" and ( (http.request.method : POST and url.path : *upload*) or url.path : (*.php or *.jsp or *.aspx) )
```

### KQL-10 Réponses volumineuses

Exfiltration par le web : réponses de plus de 10 Mo.

**À modifier :** rien, sauf la période dans l'interface

```kql
http.response.body.bytes > 10000000 and http.response.status_code : 200
```

### KQL-11 Requêtes lentes

La durée est en nanosecondes dans le schéma commun : ici plus de cinq secondes.

**À modifier :** rien, sauf la période dans l'interface

```kql
event.duration > 5000000000
```

### KQL-12 Erreurs applicatives autour d'un instant

Vue de données : `logs-web.error-*`. Régler la période sur la fenêtre de l'incident.

**À modifier :** `<serveur>`

```kql
host.name : "<serveur>" and log.level : (error or crit or alert or emerg)
```

### KQL-13 Échecs d'authentification d'un compte

Vue de données : `logs-auth-*`

**À modifier :** `<utilisateur>`

```kql
user.name : "<utilisateur>" and event.outcome : failure
```

### KQL-14 Succès d'authentification depuis l'extérieur

**À modifier :** rien, sauf la période dans l'interface

```kql
event.outcome : success and event.action : *logon* and not source.ip : ("10.0.0.0/8" or "172.16.0.0/12" or "192.168.0.0/16")
```

### KQL-15 Événements Windows sensibles

Effacement de journal, création de compte, ajout à un groupe.

**À modifier :** rien, sauf la période dans l'interface

```kql
event.code : (1102 or 4720 or 4728 or 4732 or 4756)
```

### KQL-16 Requêtes DNS vers un domaine

Vue de données : `logs-dns-*`

**À modifier :** `<domaine>`

```kql
dns.question.name : *<domaine>
```

### KQL-17 Réponses « domaine inexistant » d'un poste

**À modifier :** `<ip>`

```kql
source.ip : "<ip>" and dns.response_code : NXDOMAIN
```

### KQL-18 Types d'enregistrement rares

**À modifier :** rien, sauf la période dans l'interface

```kql
dns.question.type : (TXT or NULL or ANY or AXFR)
```

### KQL-19 Sorties vers Internet hors ports usuels

Vue de données : `logs-network-*`

**À modifier :** rien, sauf la période dans l'interface

```kql
network.direction : (outbound or egress) and not destination.port : (80 or 443 or 53 or 123)
```

### KQL-20 Événements du pare-feu applicatif pour une règle

Vue de données : `logs-waf-*`

**À modifier :** `<regle>`, `<hote>`

```kql
rule.name : "<regle>" and url.domain : "<hote>"
```

### KQL-21 Recherche plein texte d'un indicateur

Dernier recours : fenêtre courte.

**À modifier :** `<indicateur>`

```kql
message : "<indicateur>"
```

### KQL-22 Origine géographique inattendue

**À modifier :** rien, sauf la période dans l'interface

```kql
http.response.status_code : 200 and url.path : *login* and not source.geo.country_iso_code : (FR or BE or CH or LU)
```

### KQL-23 Requêtes venant d'un site référent externe

Utile pour les formulaires sensibles : d'où arrivent les envois.

**À modifier :** `<domaine de l application>`

```kql
http.request.method : POST and http.request.referrer : * and not http.request.referrer : *<domaine de l application>*
```
