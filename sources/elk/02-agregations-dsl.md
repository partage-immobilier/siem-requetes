# ELK : agrégations en DSL (console Dev Tools)

Pour les versions sans ES|QL, ou pour automatiser par l'interface de programmation.
Chaque corps s'envoie par `POST <motif d'index>/_search`. `size: 0` : on ne veut que les agrégats.

### DSL-01 Adresses les plus actives sur une heure

`POST {{idx.web_acces}}/_search`

```json
{
  "size": 0,
  "query": { "range": { "{{f.horodatage}}": { "gte": "now-1h" } } },
  "aggs": {
    "par_adresse": {
      "terms": { "field": "{{f.source_ip}}", "size": 50 },
      "aggs": { "nb_uri": { "cardinality": { "field": "{{f.http_uri}}" } } }
    }
  }
}
```

### DSL-02 Codes de réponse par application

`POST {{idx.web_acces}}/_search`

```json
{
  "size": 0,
  "query": { "range": { "{{f.horodatage}}": { "gte": "now-24h" } } },
  "aggs": {
    "par_application": {
      "terms": { "field": "{{f.http_host}}", "size": 50 },
      "aggs": { "par_code": { "terms": { "field": "{{f.http_statut}}", "size": 10 } } }
    }
  }
}
```

### DSL-03 Courbe à la minute pour une adresse

`POST {{idx.web_acces}}/_search`

```json
{
  "size": 0,
  "query": {
    "bool": {
      "filter": [
        { "term": { "{{f.source_ip}}": "<ip>" } },
        { "range": { "{{f.horodatage}}": { "gte": "now-6h" } } }
      ]
    }
  },
  "aggs": { "par_minute": { "date_histogram": { "field": "{{f.horodatage}}", "fixed_interval": "1m" } } }
}
```

### DSL-04 Pulvérisation de mots de passe

`POST {{idx.auth}}/_search`

```json
{
  "size": 0,
  "query": {
    "bool": {
      "filter": [
        { "term": { "{{f.resultat}}": "failure" } },
        { "range": { "{{f.horodatage}}": { "gte": "now-1h" } } }
      ]
    }
  },
  "aggs": {
    "par_adresse": {
      "terms": { "field": "{{f.source_ip}}", "size": 50 },
      "aggs": {
        "nb_comptes": { "cardinality": { "field": "{{f.utilisateur}}" } },
        "seuil": { "bucket_selector": { "buckets_path": { "n": "nb_comptes" }, "script": "params.n > 10" } }
      }
    }
  }
}
```

### DSL-05 Valeurs rares d'un champ

Agents utilisateurs, méthodes ou chemins vus très peu de fois.

`POST {{idx.web_acces}}/_search`

```json
{
  "size": 0,
  "query": { "range": { "{{f.horodatage}}": { "gte": "now-24h" } } },
  "aggs": { "rares": { "rare_terms": { "field": "{{f.user_agent}}", "max_doc_count": 2 } } }
}
```

### DSL-06 Première et dernière apparition d'une adresse

`POST {{idx.web_acces}}/_search`

```json
{
  "size": 0,
  "query": { "term": { "{{f.source_ip}}": "<ip>" } },
  "aggs": {
    "premiere": { "min": { "field": "{{f.horodatage}}" } },
    "derniere": { "max": { "field": "{{f.horodatage}}" } },
    "par_application": { "terms": { "field": "{{f.http_host}}", "size": 20 } }
  }
}
```

### DSL-07 Champs réellement présents dans un index

À lancer avant d'écrire une requête : la liste des champs et leur type, donc ce que le parsing produit.

`GET {{idx.web_acces}}/_field_caps?fields=*`

```json
{}
```
