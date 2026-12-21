# ELK : agrégations en DSL (console Dev Tools)

Pour les versions sans ES|QL, ou pour automatiser par l'interface de programmation.
Chaque corps s'envoie par `POST <motif d'index>/_search`. `size: 0` : on ne veut que les agrégats.

### DSL-01 Adresses les plus actives sur une heure

`POST logs-web.access-*/_search`

**À modifier :** la période (`now-…`)

```json
{
  "size": 0,
  "query": { "range": { "@timestamp": { "gte": "now-1h" } } },
  "aggs": {
    "par_adresse": {
      "terms": { "field": "source.ip", "size": 50 },
      "aggs": { "nb_uri": { "cardinality": { "field": "url.path" } } }
    }
  }
}
```

### DSL-02 Codes de réponse par application

`POST logs-web.access-*/_search`

**À modifier :** la période (`now-…`)

```json
{
  "size": 0,
  "query": { "range": { "@timestamp": { "gte": "now-24h" } } },
  "aggs": {
    "par_application": {
      "terms": { "field": "url.domain", "size": 50 },
      "aggs": { "par_code": { "terms": { "field": "http.response.status_code", "size": 10 } } }
    }
  }
}
```

### DSL-03 Courbe à la minute pour une adresse

`POST logs-web.access-*/_search`

**À modifier :** `<ip>`, la période (`now-…`)

```json
{
  "size": 0,
  "query": {
    "bool": {
      "filter": [
        { "term": { "source.ip": "<ip>" } },
        { "range": { "@timestamp": { "gte": "now-6h" } } }
      ]
    }
  },
  "aggs": { "par_minute": { "date_histogram": { "field": "@timestamp", "fixed_interval": "1m" } } }
}
```

### DSL-04 Pulvérisation de mots de passe

`POST logs-auth-*/_search`

**À modifier :** la période (`now-…`), le seuil

```json
{
  "size": 0,
  "query": {
    "bool": {
      "filter": [
        { "term": { "event.outcome": "failure" } },
        { "range": { "@timestamp": { "gte": "now-1h" } } }
      ]
    }
  },
  "aggs": {
    "par_adresse": {
      "terms": { "field": "source.ip", "size": 50 },
      "aggs": {
        "nb_comptes": { "cardinality": { "field": "user.name" } },
        "seuil": { "bucket_selector": { "buckets_path": { "n": "nb_comptes" }, "script": "params.n > 10" } }
      }
    }
  }
}
```

### DSL-05 Valeurs rares d'un champ

Agents utilisateurs, méthodes ou chemins vus très peu de fois.

`POST logs-web.access-*/_search`

**À modifier :** la période (`now-…`)

```json
{
  "size": 0,
  "query": { "range": { "@timestamp": { "gte": "now-24h" } } },
  "aggs": { "rares": { "rare_terms": { "field": "user_agent.original", "max_doc_count": 2 } } }
}
```

### DSL-06 Première et dernière apparition d'une adresse

`POST logs-web.access-*/_search`

**À modifier :** `<ip>`

```json
{
  "size": 0,
  "query": { "term": { "source.ip": "<ip>" } },
  "aggs": {
    "premiere": { "min": { "field": "@timestamp" } },
    "derniere": { "max": { "field": "@timestamp" } },
    "par_application": { "terms": { "field": "url.domain", "size": 20 } }
  }
}
```

### DSL-07 Champs réellement présents dans un index

À lancer avant d'écrire une requête : la liste des champs et leur type, donc ce que le parsing produit.

`GET logs-web.access-*/_field_caps?fields=*`

**À modifier :** rien, sauf la période dans l'interface

```json
{}
```
