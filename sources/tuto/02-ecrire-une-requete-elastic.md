# Tutoriel : écrire soi-même une requête Elastic (KQL, ES|QL, DSL)

Trois langages pour trois usages : **KQL** pour filtrer dans Discover, **ES|QL** pour compter et trier,
**DSL** pour la console et l'automatisation. Les noms de champs sont des exemples ; les tiens sont dans
[CHAMPS.md](../CHAMPS.md).

## 1. Avant d'écrire : savoir où chercher

1. Choisir la **vue de données** (le motif d'index, par exemple `{{idx.web_acces}}`) : c'est l'équivalent du `FROM`.
2. Régler la **période** dans le sélecteur de dates : c'est l'équivalent de `LAST 24 HOURS`.
3. Ouvrir un document et lire la liste de ses champs : ce sont les noms exacts à utiliser.

## 2. KQL : filtrer

Un filtre KQL est une suite de conditions `champ : valeur`.

| Besoin | Écriture |
|---|---|
| Égalité | `{{f.http_statut}} : 404` |
| Texte exact | `{{f.http_host}} : "www.exemple.fr"` |
| Contient, commence par | `{{f.http_uri}} : *login*`, `{{f.http_uri}} : /admin*` |
| Plusieurs valeurs | `{{f.http_methode}} : (POST or PUT)` |
| Comparaison | `{{f.http_statut}} >= 500`, `{{f.http_octets}} > 1000000` |
| Le champ existe | `{{f.utilisateur}} : *` |
| Le champ est absent | `not {{f.utilisateur}} : *` |
| Plage d'adresses | `{{f.source_ip}} : "10.0.0.0/8"` |
| Combinaison | `and`, `or`, `not`, avec des parenthèses |

Exemple construit pas à pas. Question : « quelles requêtes réussies ont atteint une page d'administration
depuis l'extérieur ? »

```kql
{{f.http_uri}} : *admin*
```

```kql
{{f.http_uri}} : *admin* and {{f.http_statut}} : 200
```

```kql
{{f.http_uri}} : *admin* and {{f.http_statut}} : 200 and not {{f.source_ip}} : "10.0.0.0/8"
```

KQL ne compte pas. Pour « combien par adresse », soit on clique sur le champ dans la colonne de gauche
(répartition des cinq premières valeurs), soit on passe à ES|QL.

## 3. ES|QL : compter et trier

Une requête ES|QL est une chaîne d'étapes séparées par `|`, chaque étape travaillant sur le résultat de la précédente.

```esql
FROM {{idx.web_acces}}
| WHERE {{f.http_statut}} == 404
| STATS nb = COUNT(*), nb_uri = COUNT_DISTINCT({{f.http_uri}}) BY {{f.source_ip}}
| WHERE nb_uri > 100
| SORT nb_uri DESC
| LIMIT 20
```

| Étape | Rôle | Équivalent AQL |
|---|---|---|
| `FROM index` | où chercher | `FROM events` et le filtre sur la source |
| `WHERE` (avant `STATS`) | filtrer les documents | `WHERE` |
| `EVAL nom = ...` | calculer une colonne | une expression dans le `SELECT` |
| `STATS ... BY ...` | compter et regrouper | agrégats et `GROUP BY` |
| `WHERE` (après `STATS`) | filtrer les groupes | `HAVING` |
| `KEEP a, b` | ne garder que certaines colonnes | la liste du `SELECT` |
| `SORT x DESC` | trier | `ORDER BY` |
| `LIMIT n` | limiter | `LIMIT` |

Attention aux différences avec KQL : en ES|QL l'égalité s'écrit `==`, le texte est entre guillemets doubles,
et « contient » s'écrit `LIKE "*login*"`.

Agrégats courants : `COUNT(*)`, `COUNT_DISTINCT(x)`, `SUM(x)`, `AVG(x)`, `MIN(x)`, `MAX(x)`.

Une courbe dans le temps :

```esql
FROM {{idx.web_acces}}
| EVAL minute = DATE_TRUNC(1 minute, {{f.horodatage}})
| STATS nb = COUNT(*) BY minute
| SORT minute
```

## 4. DSL : la console

Le DSL est du JSON envoyé à l'interface de programmation. Deux blocs à connaître : `query` filtre, `aggs` compte.

```json
{
  "size": 0,
  "query": {
    "bool": {
      "filter": [
        { "term":  { "{{f.http_statut}}": 404 } },
        { "range": { "{{f.horodatage}}": { "gte": "now-1h" } } }
      ]
    }
  },
  "aggs": {
    "par_adresse": { "terms": { "field": "{{f.source_ip}}", "size": 20 } }
  }
}
```

| Élément | Rôle |
|---|---|
| `"size": 0` | ne pas renvoyer les documents, seulement les comptages |
| `term` | égalité exacte |
| `terms` (dans `query`) | une valeur parmi plusieurs |
| `wildcard` | contient, avec `*` |
| `range` | comparaison et période (`now-1h`, `now-7d`) |
| `bool` avec `filter`, `must_not`, `should` | et, non, ou |
| `aggs` avec `terms` | les valeurs les plus fréquentes |
| `aggs` avec `cardinality` | le nombre de valeurs différentes |
| `aggs` avec `date_histogram` | une courbe dans le temps |

## 5. La même question dans les trois langages

« Quelles adresses ont le plus d'échecs d'authentification sur la dernière heure ? »

KQL (filtre seulement, la période se règle dans l'interface) :

```kql
{{f.resultat}} : failure
```

ES|QL :

```esql
FROM {{idx.auth}}
| WHERE {{f.resultat}} == "failure"
| STATS nb = COUNT(*), nb_comptes = COUNT_DISTINCT({{f.utilisateur}}) BY {{f.source_ip}}
| SORT nb DESC
| LIMIT 20
```

DSL :

```json
{
  "size": 0,
  "query": { "bool": { "filter": [
    { "term": { "{{f.resultat}}": "failure" } },
    { "range": { "{{f.horodatage}}": { "gte": "now-1h" } } }
  ] } },
  "aggs": { "par_adresse": {
    "terms": { "field": "{{f.source_ip}}", "size": 20 },
    "aggs": { "nb_comptes": { "cardinality": { "field": "{{f.utilisateur}}" } } }
  } }
}
```

## 6. Quand ça ne marche pas

| Symptôme | Cause probable |
|---|---|
| Aucun résultat | mauvaise vue de données, période trop courte, nom de champ faux |
| Le filtre `champ : valeur` ne trouve rien alors que la valeur est visible | champ de type texte analysé : essayer `champ.keyword`, ou `*valeur*` |
| Une agrégation échoue sur un champ texte | utiliser la variante `.keyword` du champ |
| ES\|QL refuse la requête | `=` au lieu de `==`, guillemets simples au lieu de doubles, version trop ancienne |
| Les heures semblent décalées | Elasticsearch stocke en temps universel, Kibana affiche dans le fuseau du navigateur |

Pour connaître les champs d'un index et leur type : la requête `DSL-07` de l'index.
