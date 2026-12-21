# Index des requêtes

Chercher sa question dans la page (Ctrl+F), cliquer, copier la requête, changer ce qu'indique la ligne « À modifier ».

## Parcours d'investigation : quoi lancer, dans quel ordre

- [Contournement du WAF (accès direct par l'adresse IP ou par un nom non protégé)](parcours/parcours-d-investigation.md#contournement-du-waf-accès-direct-par-ladresse-ip-ou-par-un-nom-non-protégé)
- [Une adresse externe signalée](parcours/parcours-d-investigation.md#une-adresse-externe-signalée)
- [Compte verrouillé ou soupçonné d'être compromis](parcours/parcours-d-investigation.md#compte-verrouillé-ou-soupçonné-dêtre-compromis)
- [Hameçonnage signalé par un utilisateur](parcours/parcours-d-investigation.md#hameçonnage-signalé-par-un-utilisateur)
- [Poste suspect](parcours/parcours-d-investigation.md#poste-suspect)
- [Exfiltration soupçonnée](parcours/parcours-d-investigation.md#exfiltration-soupçonnée)
- [Déni de service](parcours/parcours-d-investigation.md#déni-de-service)
- [Règle bruyante à réduire](parcours/parcours-d-investigation.md#règle-bruyante-à-réduire)

## Tutoriels : écrire soi-même une requête

- [Tutoriel : écrire soi-même une requête AQL (QRadar)](tuto/01-ecrire-une-requete-aql.md)
- [Tutoriel : écrire soi-même une requête Elastic (KQL, ES|QL, DSL)](tuto/02-ecrire-une-requete-elastic.md)

## AQL : questions fréquentes, réponses directes

- [Qu'est-ce que le WAF a bloqué pour cette adresse sur ce créneau ?](requetes/aql/08-questions-frequentes.md#qf-01-quest-ce-que-le-waf-a-bloqué-pour-cette-adresse-sur-ce-créneau-) `QF-01`
- [Tout ce que le WAF a vu de cette adresse sur ce créneau, bloqué ou non ?](requetes/aql/08-questions-frequentes.md#qf-02-tout-ce-que-le-waf-a-vu-de-cette-adresse-sur-ce-créneau-bloqué-ou-non-) `QF-02`
- [Résumé en une ligne par signature : cette adresse est-elle un attaquant ?](requetes/aql/08-questions-frequentes.md#qf-03-résumé-en-une-ligne-par-signature--cette-adresse-est-elle-un-attaquant-) `QF-03`
- [Le WAF a-t-il bloqué des utilisateurs légitimes sur cette application ?](requetes/aql/08-questions-frequentes.md#qf-04-le-waf-a-t-il-bloqué-des-utilisateurs-légitimes-sur-cette-application-) `QF-04`
- [Le proxy a-t-il bloqué cet utilisateur ?](requetes/aql/08-questions-frequentes.md#qf-05-le-proxy-a-t-il-bloqué-cet-utilisateur-) `QF-05`
- [Sur quels sites cet utilisateur est-il allé ?](requetes/aql/08-questions-frequentes.md#qf-06-sur-quels-sites-cet-utilisateur-est-il-allé-) `QF-06`
- [Qui a essayé d'aller sur ce site, et le proxy l'a-t-il laissé passer ?](requetes/aql/08-questions-frequentes.md#qf-07-qui-a-essayé-daller-sur-ce-site-et-le-proxy-la-t-il-laissé-passer-) `QF-07`
- [Le pare-feu a-t-il bloqué cette adresse ?](requetes/aql/08-questions-frequentes.md#qf-08-le-pare-feu-a-t-il-bloqué-cette-adresse-) `QF-08`
- [Ces deux machines se sont-elles parlé ?](requetes/aql/08-questions-frequentes.md#qf-09-ces-deux-machines-se-sont-elles-parlé-) `QF-09`
- [Ce compte s'est-il connecté, d'où et quand ?](requetes/aql/08-questions-frequentes.md#qf-10-ce-compte-sest-il-connecté-doù-et-quand-) `QF-10`
- [Pourquoi ce compte est-il verrouillé ?](requetes/aql/08-questions-frequentes.md#qf-11-pourquoi-ce-compte-est-il-verrouillé-) `QF-11`
- [Qui utilisait cette adresse à cette heure ?](requetes/aql/08-questions-frequentes.md#qf-12-qui-utilisait-cette-adresse-à-cette-heure-) `QF-12`
- [Que s'est-il passé sur ce serveur entre telle et telle heure ?](requetes/aql/08-questions-frequentes.md#qf-13-que-sest-il-passé-sur-ce-serveur-entre-telle-et-telle-heure-) `QF-13`
- [Cette adresse est-elle déjà venue, et depuis quand ?](requetes/aql/08-questions-frequentes.md#qf-14-cette-adresse-est-elle-déjà-venue-et-depuis-quand-) `QF-14`
- [Y a-t-il une offense ouverte sur cette adresse ?](requetes/aql/08-questions-frequentes.md#qf-15-y-a-t-il-une-offense-ouverte-sur-cette-adresse-) `QF-15`
- [Cette attaque a-t-elle touché d'autres applications ?](requetes/aql/08-questions-frequentes.md#qf-16-cette-attaque-a-t-elle-touché-dautres-applications-) `QF-16`
- [Quel volume cette adresse a-t-elle échangé, et avec qui ?](requetes/aql/08-questions-frequentes.md#qf-17-quel-volume-cette-adresse-a-t-elle-échangé-et-avec-qui-) `QF-17`
- [Ce nom de fichier ou cette empreinte apparaît-il quelque part ?](requetes/aql/08-questions-frequentes.md#qf-18-ce-nom-de-fichier-ou-cette-empreinte-apparaît-il-quelque-part-) `QF-18`

## AQL : bases et gabarits

- [Voir les derniers événements d'un type de source](requetes/aql/00-bases.md#base-01-voir-les-derniers-événements-dun-type-de-source) `BASE-01`
- [Lire la charge utile brute d'un événement](requetes/aql/00-bases.md#base-02-lire-la-charge-utile-brute-dun-événement) `BASE-02`
- [Chercher une chaîne dans la charge utile](requetes/aql/00-bases.md#base-03-chercher-une-chaîne-dans-la-charge-utile) `BASE-03`
- [Répartition par nom d'événement](requetes/aql/00-bases.md#base-04-répartition-par-nom-dévénement) `BASE-04`
- [Courbe horaire d'un événement](requetes/aql/00-bases.md#base-05-courbe-horaire-dun-événement) `BASE-05`
- [Fenêtre de temps exacte](requetes/aql/00-bases.md#base-06-fenêtre-de-temps-exacte) `BASE-06`
- [Tout ce qu'une adresse a fait, toutes sources confondues](requetes/aql/00-bases.md#base-07-tout-ce-quune-adresse-a-fait-toutes-sources-confondues) `BASE-07`
- [Tout ce qu'un compte a fait](requetes/aql/00-bases.md#base-08-tout-ce-quun-compte-a-fait) `BASE-08`
- [Appartenance à un jeu de référence ou à un réseau](requetes/aql/00-bases.md#base-09-appartenance-à-un-jeu-de-référence-ou-à-un-réseau) `BASE-09`
- [Compter des valeurs distinctes et filtrer sur un agrégat](requetes/aql/00-bases.md#base-10-compter-des-valeurs-distinctes-et-filtrer-sur-un-agrégat) `BASE-10`

## AQL : santé de la collecte

- [Dernier événement reçu par source d'un type](requetes/aql/01-sante-collecte.md#col-01-dernier-événement-reçu-par-source-dun-type) `COL-01`
- [Volume par type de source](requetes/aql/01-sante-collecte.md#col-02-volume-par-type-de-source) `COL-02`
- [Volume par groupe de sources](requetes/aql/01-sante-collecte.md#col-03-volume-par-groupe-de-sources) `COL-03`
- [Courbe horaire d'une source](requetes/aql/01-sante-collecte.md#col-04-courbe-horaire-dune-source) `COL-04`
- [Événements stockés sans être reconnus](requetes/aql/01-sante-collecte.md#col-05-événements-stockés-sans-être-reconnus) `COL-05`
- [Taux de remplissage d'une propriété personnalisée](requetes/aql/01-sante-collecte.md#col-06-taux-de-remplissage-dune-propriété-personnalisée) `COL-06`
- [Décalage entre l'heure de l'équipement et l'heure de réception](requetes/aql/01-sante-collecte.md#col-07-décalage-entre-lheure-de-léquipement-et-lheure-de-réception) `COL-07`
- [Sources qui se présentent sous une adresse inattendue](requetes/aql/01-sante-collecte.md#col-08-sources-qui-se-présentent-sous-une-adresse-inattendue) `COL-08`

## AQL : pare-feu applicatif (WAF)

- [Vue d'ensemble par politique et par action](requetes/aql/02-waf.md#waf-01-vue-densemble-par-politique-et-par-action) `WAF-01`
- [Ce que le mode passif aurait bloqué](requetes/aql/02-waf.md#waf-02-ce-que-le-mode-passif-aurait-bloqué) `WAF-02`
- [Adresses les plus actives sur une politique](requetes/aql/02-waf.md#waf-03-adresses-les-plus-actives-sur-une-politique) `WAF-03`
- [URI les plus visées et par quelles signatures](requetes/aql/02-waf.md#waf-04-uri-les-plus-visées-et-par-quelles-signatures) `WAF-04`
- [Candidat faux positif : une signature, beaucoup d'utilisateurs différents](requetes/aql/02-waf.md#waf-05-candidat-faux-positif--une-signature-beaucoup-dutilisateurs-différents) `WAF-05`
- [Candidat scanner : une adresse, beaucoup de signatures](requetes/aql/02-waf.md#waf-06-candidat-scanner--une-adresse-beaucoup-de-signatures) `WAF-06`
- [Requêtes adressées à l'adresse IP et non au nom de l'application](requetes/aql/02-waf.md#waf-07-requêtes-adressées-à-ladresse-ip-et-non-au-nom-de-lapplication) `WAF-07`
- [Contrôle de la liste des noms protégés](requetes/aql/02-waf.md#waf-08-contrôle-de-la-liste-des-noms-protégés) `WAF-08`
- [Adresse réelle du client derrière un relais](requetes/aql/02-waf.md#waf-09-adresse-réelle-du-client-derrière-un-relais) `WAF-09`
- [Le WAF a-t-il vu cette requête ? (levée de doute)](requetes/aql/02-waf.md#waf-10-le-waf-a-t-il-vu-cette-requête--levée-de-doute) `WAF-10`
- [Recoupement avec le serveur web derrière le WAF](requetes/aql/02-waf.md#waf-11-recoupement-avec-le-serveur-web-derrière-le-waf) `WAF-11`
- [Évolution d'une signature dans le temps](requetes/aql/02-waf.md#waf-12-évolution-dune-signature-dans-le-temps) `WAF-12`
- [Agents utilisateurs d'outils connus](requetes/aql/02-waf.md#waf-13-agents-utilisateurs-doutils-connus) `WAF-13`
- [Politiques encore en mode passif](requetes/aql/02-waf.md#waf-14-politiques-encore-en-mode-passif) `WAF-14`
- [Provenance des requêtes par site référent](requetes/aql/02-waf.md#waf-15-provenance-des-requêtes-par-site-référent) `WAF-15`

## AQL : anti-DDoS et DNS

- [Attaques détectées par nom et par action](requetes/aql/03-anti-ddos-dns.md#ddos-01-attaques-détectées-par-nom-et-par-action) `DDOS-01`
- [Cibles les plus visées](requetes/aql/03-anti-ddos-dns.md#ddos-02-cibles-les-plus-visées) `DDOS-02`
- [Courbe à la minute pendant un incident](requetes/aql/03-anti-ddos-dns.md#ddos-03-courbe-à-la-minute-pendant-un-incident) `DDOS-03`
- [Sources d'une attaque : concentrées ou réparties](requetes/aql/03-anti-ddos-dns.md#ddos-04-sources-dune-attaque--concentrées-ou-réparties) `DDOS-04`
- [L'attaque a-t-elle atteint le WAF ou le serveur ?](requetes/aql/03-anti-ddos-dns.md#ddos-05-lattaque-a-t-elle-atteint-le-waf-ou-le-serveur-) `DDOS-05`
- [Volume de trafic par flux vers une cible](requetes/aql/03-anti-ddos-dns.md#ddos-06-volume-de-trafic-par-flux-vers-une-cible) `DDOS-06`
- [Domaines les plus demandés](requetes/aql/03-anti-ddos-dns.md#dns-01-domaines-les-plus-demandés) `DNS-01`
- [Clients qui génèrent beaucoup de réponses « domaine inexistant »](requetes/aql/03-anti-ddos-dns.md#dns-02-clients-qui-génèrent-beaucoup-de-réponses--domaine-inexistant-) `DNS-02`
- [Noms anormalement longs (canal caché dans le DNS)](requetes/aql/03-anti-ddos-dns.md#dns-03-noms-anormalement-longs-canal-caché-dans-le-dns) `DNS-03`
- [Types d'enregistrement rares](requetes/aql/03-anti-ddos-dns.md#dns-04-types-denregistrement-rares) `DNS-04`
- [Postes qui interrogent un serveur DNS non autorisé](requetes/aql/03-anti-ddos-dns.md#dns-05-postes-qui-interrogent-un-serveur-dns-non-autorisé) `DNS-05`
- [Qui a demandé ce domaine](requetes/aql/03-anti-ddos-dns.md#dns-06-qui-a-demandé-ce-domaine) `DNS-06`
- [Tentatives de transfert de zone](requetes/aql/03-anti-ddos-dns.md#dns-07-tentatives-de-transfert-de-zone) `DNS-07`

## AQL : authentification et annuaire (Windows, Active Directory, Samba)

- [Échecs d'ouverture de session par compte et par source](requetes/aql/04-authentification-annuaire.md#auth-01-échecs-douverture-de-session-par-compte-et-par-source) `AUTH-01`
- [Pulvérisation de mots de passe : une source, beaucoup de comptes](requetes/aql/04-authentification-annuaire.md#auth-02-pulvérisation-de-mots-de-passe--une-source-beaucoup-de-comptes) `AUTH-02`
- [Force brute : un compte, beaucoup d'échecs](requetes/aql/04-authentification-annuaire.md#auth-03-force-brute--un-compte-beaucoup-déchecs) `AUTH-03`
- [Succès après une série d'échecs](requetes/aql/04-authentification-annuaire.md#auth-04-succès-après-une-série-déchecs) `AUTH-04`
- [Verrouillages de comptes](requetes/aql/04-authentification-annuaire.md#auth-05-verrouillages-de-comptes) `AUTH-05`
- [Tickets de service demandés en chiffrement faible (extraction de tickets)](requetes/aql/04-authentification-annuaire.md#auth-06-tickets-de-service-demandés-en-chiffrement-faible-extraction-de-tickets) `AUTH-06`
- [Demandes de ticket sans préauthentification](requetes/aql/04-authentification-annuaire.md#auth-07-demandes-de-ticket-sans-préauthentification) `AUTH-07`
- [Ouvertures de session interactives ou à distance d'un compte privilégié](requetes/aql/04-authentification-annuaire.md#auth-08-ouvertures-de-session-interactives-ou-à-distance-dun-compte-privilégié) `AUTH-08`
- [Compte de service utilisé de façon interactive](requetes/aql/04-authentification-annuaire.md#auth-09-compte-de-service-utilisé-de-façon-interactive) `AUTH-09`
- [Ajouts à un groupe sensible](requetes/aql/04-authentification-annuaire.md#auth-10-ajouts-à-un-groupe-sensible) `AUTH-10`
- [Créations, activations et réinitialisations de comptes](requetes/aql/04-authentification-annuaire.md#auth-11-créations-activations-et-réinitialisations-de-comptes) `AUTH-11`
- [Effacement du journal de sécurité](requetes/aql/04-authentification-annuaire.md#auth-12-effacement-du-journal-de-sécurité) `AUTH-12`
- [Lignes de commande suspectes sur les contrôleurs de domaine](requetes/aql/04-authentification-annuaire.md#auth-13-lignes-de-commande-suspectes-sur-les-contrôleurs-de-domaine) `AUTH-13`
- [Réplication d'annuaire demandée par un poste qui n'est pas un contrôleur](requetes/aql/04-authentification-annuaire.md#auth-14-réplication-dannuaire-demandée-par-un-poste-qui-nest-pas-un-contrôleur) `AUTH-14`
- [Authentifications en dehors des heures ouvrées](requetes/aql/04-authentification-annuaire.md#auth-15-authentifications-en-dehors-des-heures-ouvrées) `AUTH-15`

## AQL : DHCP et détection d'intrusion (IDS, IPS)

- [Historique des adresses d'une carte réseau](requetes/aql/05-dhcp-ids.md#dhcp-01-historique-des-adresses-dune-carte-réseau) `DHCP-01`
- [Quelle machine avait cette adresse](requetes/aql/05-dhcp-ids.md#dhcp-02-quelle-machine-avait-cette-adresse) `DHCP-02`
- [Cartes réseau jamais vues auparavant](requetes/aql/05-dhcp-ids.md#dhcp-03-cartes-réseau-jamais-vues-auparavant) `DHCP-03`
- [Une carte réseau, plusieurs noms de machine](requetes/aql/05-dhcp-ids.md#dhcp-04-une-carte-réseau-plusieurs-noms-de-machine) `DHCP-04`
- [Épuisement de plage : rafale de demandes](requetes/aql/05-dhcp-ids.md#dhcp-05-épuisement-de-plage--rafale-de-demandes) `DHCP-05`
- [Serveur DHCP non autorisé](requetes/aql/05-dhcp-ids.md#dhcp-06-serveur-dhcp-non-autorisé) `DHCP-06`
- [Signatures les plus déclenchées](requetes/aql/05-dhcp-ids.md#ids-01-signatures-les-plus-déclenchées) `IDS-01`
- [Signatures de priorité haute seulement](requetes/aql/05-dhcp-ids.md#ids-02-signatures-de-priorité-haute-seulement) `IDS-02`
- [Sens de l'alerte : de l'intérieur vers l'extérieur](requetes/aql/05-dhcp-ids.md#ids-03-sens-de-lalerte--de-lintérieur-vers-lextérieur) `IDS-03`
- [Scanner de masse ou attaque ciblée](requetes/aql/05-dhcp-ids.md#ids-04-scanner-de-masse-ou-attaque-ciblée) `IDS-04`
- [Nouvelles signatures apparues aujourd'hui](requetes/aql/05-dhcp-ids.md#ids-05-nouvelles-signatures-apparues-aujourdhui) `IDS-05`
- [Signature bruyante : candidat au réglage](requetes/aql/05-dhcp-ids.md#ids-06-signature-bruyante--candidat-au-réglage) `IDS-06`
- [Second avis : l'IDS a-t-il vu ce que le WAF a signalé](requetes/aql/05-dhcp-ids.md#ids-07-second-avis--lids-a-t-il-vu-ce-que-le-waf-a-signalé) `IDS-07`

## AQL : pare-feu, proxy et serveur web

- [Refus les plus fréquents](requetes/aql/06-pare-feu-proxy-web.md#pf-01-refus-les-plus-fréquents) `PF-01`
- [Balayage de ports : une source, une cible, beaucoup de ports](requetes/aql/06-pare-feu-proxy-web.md#pf-02-balayage-de-ports--une-source-une-cible-beaucoup-de-ports) `PF-02`
- [Balayage de réseau : une source, un port, beaucoup de cibles](requetes/aql/06-pare-feu-proxy-web.md#pf-03-balayage-de-réseau--une-source-un-port-beaucoup-de-cibles) `PF-03`
- [Connexions acceptées depuis une adresse connue comme malveillante](requetes/aql/06-pare-feu-proxy-web.md#pf-04-connexions-acceptées-depuis-une-adresse-connue-comme-malveillante) `PF-04`
- [Sorties vers Internet sur des ports inhabituels](requetes/aql/06-pare-feu-proxy-web.md#pf-05-sorties-vers-internet-sur-des-ports-inhabituels) `PF-05`
- [Accès d'administration venant de l'extérieur](requetes/aql/06-pare-feu-proxy-web.md#pf-06-accès-dadministration-venant-de-lextérieur) `PF-06`
- [Mouvement latéral : une machine interne qui en contacte beaucoup d'autres en administration](requetes/aql/06-pare-feu-proxy-web.md#pf-07-mouvement-latéral--une-machine-interne-qui-en-contacte-beaucoup-dautres-en-administration) `PF-07`
- [Volumes sortants par machine (flux)](requetes/aql/06-pare-feu-proxy-web.md#pf-08-volumes-sortants-par-machine-flux) `PF-08`
- [Connexions régulières vers une même destination (balise)](requetes/aql/06-pare-feu-proxy-web.md#pf-09-connexions-régulières-vers-une-même-destination-balise) `PF-09`
- [Catégories de sites bloquées par utilisateur](requetes/aql/06-pare-feu-proxy-web.md#proxy-01-catégories-de-sites-bloquées-par-utilisateur) `PROXY-01`
- [Qui est allé sur ce domaine](requetes/aql/06-pare-feu-proxy-web.md#proxy-02-qui-est-allé-sur-ce-domaine) `PROXY-02`
- [Envois volumineux vers l'extérieur](requetes/aql/06-pare-feu-proxy-web.md#proxy-03-envois-volumineux-vers-lextérieur) `PROXY-03`
- [Agents utilisateurs rares](requetes/aql/06-pare-feu-proxy-web.md#proxy-04-agents-utilisateurs-rares) `PROXY-04`
- [Codes de réponse par application](requetes/aql/06-pare-feu-proxy-web.md#web-01-codes-de-réponse-par-application) `WEB-01`
- [Découverte de contenu : une adresse, beaucoup de 404](requetes/aql/06-pare-feu-proxy-web.md#web-02-découverte-de-contenu--une-adresse-beaucoup-de-404) `WEB-02`
- [Une attaque a-t-elle abouti : codes de réponse pour une adresse et un chemin](requetes/aql/06-pare-feu-proxy-web.md#web-03-une-attaque-a-t-elle-abouti--codes-de-réponse-pour-une-adresse-et-un-chemin) `WEB-03`
- [Accès directs au serveur sans passer par le WAF](requetes/aql/06-pare-feu-proxy-web.md#web-04-accès-directs-au-serveur-sans-passer-par-le-waf) `WEB-04`
- [Envoi de fichier suivi d'un appel au fichier déposé](requetes/aql/06-pare-feu-proxy-web.md#web-05-envoi-de-fichier-suivi-dun-appel-au-fichier-déposé) `WEB-05`
- [Injections visibles dans l'URI](requetes/aql/06-pare-feu-proxy-web.md#web-06-injections-visibles-dans-luri) `WEB-06`

## AQL : offenses, règles et chasse

- [Événements rattachés à une offense](requetes/aql/07-offenses-regles-chasse.md#off-01-événements-rattachés-à-une-offense) `OFF-01`
- [Résumé d'une offense avant de l'ouvrir](requetes/aql/07-offenses-regles-chasse.md#off-02-résumé-dune-offense-avant-de-louvrir) `OFF-02`
- [Déclenchements par règle](requetes/aql/07-offenses-regles-chasse.md#off-03-déclenchements-par-règle) `OFF-03`
- [Événements qui ont satisfait une règle donnée](requetes/aql/07-offenses-regles-chasse.md#off-04-événements-qui-ont-satisfait-une-règle-donnée) `OFF-04`
- [Courbe d'une règle : avant et après un réglage](requetes/aql/07-offenses-regles-chasse.md#off-05-courbe-dune-règle--avant-et-après-un-réglage) `OFF-05`
- [Qui alimente une règle bruyante](requetes/aql/07-offenses-regles-chasse.md#off-06-qui-alimente-une-règle-bruyante) `OFF-06`
- [Événements de forte magnitude sans offense](requetes/aql/07-offenses-regles-chasse.md#off-07-événements-de-forte-magnitude-sans-offense) `OFF-07`
- [Essai à blanc d'une condition de règle](requetes/aql/07-offenses-regles-chasse.md#off-08-essai-à-blanc-dune-condition-de-règle) `OFF-08`
- [Une adresse vue par plusieurs couches de défense](requetes/aql/07-offenses-regles-chasse.md#cha-01-une-adresse-vue-par-plusieurs-couches-de-défense) `CHA-01`
- [Premier et dernier passage d'une adresse sur trente jours](requetes/aql/07-offenses-regles-chasse.md#cha-02-premier-et-dernier-passage-dune-adresse-sur-trente-jours) `CHA-02`
- [Chronologie complète autour d'un instant](requetes/aql/07-offenses-regles-chasse.md#cha-03-chronologie-complète-autour-dun-instant) `CHA-03`
- [Un compte utilisé depuis plusieurs adresses en peu de temps](requetes/aql/07-offenses-regles-chasse.md#cha-04-un-compte-utilisé-depuis-plusieurs-adresses-en-peu-de-temps) `CHA-04`
- [Machines internes qui parlent à une adresse connue comme malveillante](requetes/aql/07-offenses-regles-chasse.md#cha-05-machines-internes-qui-parlent-à-une-adresse-connue-comme-malveillante) `CHA-05`
- [Recherche d'un indicateur dans toutes les sources](requetes/aql/07-offenses-regles-chasse.md#cha-06-recherche-dun-indicateur-dans-toutes-les-sources) `CHA-06`

## AQL : messagerie et accès distant (VPN)

- [Cet utilisateur a-t-il reçu ce message ?](requetes/aql/09-messagerie-vpn.md#mail-01-cet-utilisateur-a-t-il-reçu-ce-message-) `MAIL-01`
- [Qui d'autre a reçu ce message ?](requetes/aql/09-messagerie-vpn.md#mail-02-qui-dautre-a-reçu-ce-message-) `MAIL-02`
- [Qu'est-ce que la passerelle a bloqué ou mis en quarantaine ?](requetes/aql/09-messagerie-vpn.md#mail-03-quest-ce-que-la-passerelle-a-bloqué-ou-mis-en-quarantaine-) `MAIL-03`
- [Quels expéditeurs envoient le plus de messages rejetés ?](requetes/aql/09-messagerie-vpn.md#mail-04-quels-expéditeurs-envoient-le-plus-de-messages-rejetés-) `MAIL-04`
- [Quelles pièces jointes à risque sont arrivées ?](requetes/aql/09-messagerie-vpn.md#mail-05-quelles-pièces-jointes-à-risque-sont-arrivées-) `MAIL-05`
- [Un compte interne envoie-t-il en masse ?](requetes/aql/09-messagerie-vpn.md#mail-06-un-compte-interne-envoie-t-il-en-masse-) `MAIL-06`
- [Des messages usurpent-ils notre domaine depuis l'extérieur ?](requetes/aql/09-messagerie-vpn.md#mail-07-des-messages-usurpent-ils-notre-domaine-depuis-lextérieur-) `MAIL-07`
- [Tout le courrier d'un utilisateur sur un créneau](requetes/aql/09-messagerie-vpn.md#mail-08-tout-le-courrier-dun-utilisateur-sur-un-créneau) `MAIL-08`
- [Cet utilisateur s'est-il connecté au VPN, d'où et quand ?](requetes/aql/09-messagerie-vpn.md#vpn-01-cet-utilisateur-sest-il-connecté-au-vpn-doù-et-quand-) `VPN-01`
- [Qui avait cette adresse VPN à cette heure ?](requetes/aql/09-messagerie-vpn.md#vpn-02-qui-avait-cette-adresse-vpn-à-cette-heure-) `VPN-02`
- [Quels comptes échouent à se connecter ?](requetes/aql/09-messagerie-vpn.md#vpn-03-quels-comptes-échouent-à-se-connecter-) `VPN-03`
- [Une adresse essaie-t-elle beaucoup de comptes sur le VPN ?](requetes/aql/09-messagerie-vpn.md#vpn-04-une-adresse-essaie-t-elle-beaucoup-de-comptes-sur-le-vpn-) `VPN-04`
- [Un même compte connecté depuis deux pays le même jour ?](requetes/aql/09-messagerie-vpn.md#vpn-05-un-même-compte-connecté-depuis-deux-pays-le-même-jour-) `VPN-05`
- [Connexions depuis un pays inattendu](requetes/aql/09-messagerie-vpn.md#vpn-06-connexions-depuis-un-pays-inattendu) `VPN-06`
- [Connexions en dehors des heures ouvrées](requetes/aql/09-messagerie-vpn.md#vpn-07-connexions-en-dehors-des-heures-ouvrées) `VPN-07`

## AQL : postes de travail, protection des postes et Linux

- [Qu'est-ce que la protection a détecté sur cette machine ?](requetes/aql/10-postes-linux.md#edr-01-quest-ce-que-la-protection-a-détecté-sur-cette-machine-) `EDR-01`
- [Quelles menaces n'ont pas été neutralisées ?](requetes/aql/10-postes-linux.md#edr-02-quelles-menaces-nont-pas-été-neutralisées-) `EDR-02`
- [Cette menace est-elle présente sur d'autres machines ?](requetes/aql/10-postes-linux.md#edr-03-cette-menace-est-elle-présente-sur-dautres-machines-) `EDR-03`
- [Quelles machines cumulent le plus de détections ?](requetes/aql/10-postes-linux.md#edr-04-quelles-machines-cumulent-le-plus-de-détections-) `EDR-04`
- [Quelles machines ne remontent plus rien ?](requetes/aql/10-postes-linux.md#edr-05-quelles-machines-ne-remontent-plus-rien-) `EDR-05`
- [Quels programmes cet utilisateur a-t-il lancés ?](requetes/aql/10-postes-linux.md#poste-01-quels-programmes-cet-utilisateur-a-t-il-lancés-) `POSTE-01`
- [Une application de bureautique a-t-elle lancé un interpréteur de commandes ?](requetes/aql/10-postes-linux.md#poste-02-une-application-de-bureautique-a-t-elle-lancé-un-interpréteur-de-commandes-) `POSTE-02`
- [Lignes de commande PowerShell suspectes](requetes/aql/10-postes-linux.md#poste-03-lignes-de-commande-powershell-suspectes) `POSTE-03`
- [Services et tâches planifiées créés récemment](requetes/aql/10-postes-linux.md#poste-04-services-et-tâches-planifiées-créés-récemment) `POSTE-04`
- [Qui a ouvert une session sur cette machine ?](requetes/aql/10-postes-linux.md#poste-05-qui-a-ouvert-une-session-sur-cette-machine-) `POSTE-05`
- [Qui s'est connecté en SSH à ce serveur ?](requetes/aql/10-postes-linux.md#linux-01-qui-sest-connecté-en-ssh-à-ce-serveur-) `LINUX-01`
- [Force brute SSH : quelles adresses, quels serveurs ?](requetes/aql/10-postes-linux.md#linux-02-force-brute-ssh--quelles-adresses-quels-serveurs-) `LINUX-02`
- [Une connexion SSH a-t-elle réussi après des échecs depuis cette adresse ?](requetes/aql/10-postes-linux.md#linux-03-une-connexion-ssh-a-t-elle-réussi-après-des-échecs-depuis-cette-adresse-) `LINUX-03`
- [Quelles commandes ont été lancées avec sudo ?](requetes/aql/10-postes-linux.md#linux-04-quelles-commandes-ont-été-lancées-avec-sudo-) `LINUX-04`
- [Connexions directes en root](requetes/aql/10-postes-linux.md#linux-05-connexions-directes-en-root) `LINUX-05`
- [Comptes créés ou modifiés](requetes/aql/10-postes-linux.md#linux-06-comptes-créés-ou-modifiés) `LINUX-06`
- [Commandes d'un utilisateur sur un créneau](requetes/aql/10-postes-linux.md#linux-07-commandes-dun-utilisateur-sur-un-créneau) `LINUX-07`

## AQL : bases de données et partages de fichiers

- [Qui s'est connecté à cette base ?](requetes/aql/11-bases-de-donnees-partages.md#bdd-01-qui-sest-connecté-à-cette-base-) `BDD-01`
- [Échecs de connexion aux bases](requetes/aql/11-bases-de-donnees-partages.md#bdd-02-échecs-de-connexion-aux-bases) `BDD-02`
- [Qu'a fait ce compte dans la base ?](requetes/aql/11-bases-de-donnees-partages.md#bdd-03-qua-fait-ce-compte-dans-la-base-) `BDD-03`
- [Modifications de droits et de comptes](requetes/aql/11-bases-de-donnees-partages.md#bdd-04-modifications-de-droits-et-de-comptes) `BDD-04`
- [Suppressions et modifications de structure](requetes/aql/11-bases-de-donnees-partages.md#bdd-05-suppressions-et-modifications-de-structure) `BDD-05`
- [Accès à la base depuis une machine inhabituelle](requetes/aql/11-bases-de-donnees-partages.md#bdd-06-accès-à-la-base-depuis-une-machine-inhabituelle) `BDD-06`
- [Qui a accédé à ce partage ?](requetes/aql/11-bases-de-donnees-partages.md#part-01-qui-a-accédé-à-ce-partage-) `PART-01`
- [Qui a touché à ce fichier ?](requetes/aql/11-bases-de-donnees-partages.md#part-02-qui-a-touché-à-ce-fichier-) `PART-02`
- [Un compte lit-il ou modifie-t-il des fichiers en masse ?](requetes/aql/11-bases-de-donnees-partages.md#part-03-un-compte-lit-il-ou-modifie-t-il-des-fichiers-en-masse-) `PART-03`
- [Accès aux partages d'administration](requetes/aql/11-bases-de-donnees-partages.md#part-04-accès-aux-partages-dadministration) `PART-04`
- [Une machine parcourt-elle les partages de tout le réseau ?](requetes/aql/11-bases-de-donnees-partages.md#part-05-une-machine-parcourt-elle-les-partages-de-tout-le-réseau-) `PART-05`
- [Suppressions de fichiers par un compte](requetes/aql/11-bases-de-donnees-partages.md#part-06-suppressions-de-fichiers-par-un-compte) `PART-06`

## AQL : investigation par protocole

- [Toute l'activité Kerberos d'un compte](requetes/aql/12-investigation-par-protocole.md#krb-01-toute-lactivité-kerberos-dun-compte) `KRB-01`
- [Échecs Kerberos par code](requetes/aql/12-investigation-par-protocole.md#krb-02-échecs-kerberos-par-code) `KRB-02`
- [Tickets demandés par une machine](requetes/aql/12-investigation-par-protocole.md#krb-03-tickets-demandés-par-une-machine) `KRB-03`
- [Répartition des types de chiffrement](requetes/aql/12-investigation-par-protocole.md#krb-04-répartition-des-types-de-chiffrement) `KRB-04`
- [Authentifications NTLM d'un compte](requetes/aql/12-investigation-par-protocole.md#ntlm-01-authentifications-ntlm-dun-compte) `NTLM-01`
- [Qui utilise encore NTLM plutôt que Kerberos ?](requetes/aql/12-investigation-par-protocole.md#ntlm-02-qui-utilise-encore-ntlm-plutôt-que-kerberos-) `NTLM-02`
- [Liaisons LDAP non signées ou en clair](requetes/aql/12-investigation-par-protocole.md#ldap-01-liaisons-ldap-non-signées-ou-en-clair) `LDAP-01`
- [Recherches LDAP coûteuses ou très larges](requetes/aql/12-investigation-par-protocole.md#ldap-02-recherches-ldap-coûteuses-ou-très-larges) `LDAP-02`
- [Échecs de liaison LDAP par adresse](requetes/aql/12-investigation-par-protocole.md#ldap-03-échecs-de-liaison-ldap-par-adresse) `LDAP-03`
- [Modifications d'un objet de l'annuaire](requetes/aql/12-investigation-par-protocole.md#ldap-04-modifications-dun-objet-de-lannuaire) `LDAP-04`
- [Modifications de stratégies de groupe](requetes/aql/12-investigation-par-protocole.md#ldap-05-modifications-de-stratégies-de-groupe) `LDAP-05`
- [Authentifications sur un serveur Samba](requetes/aql/12-investigation-par-protocole.md#smb-01-authentifications-sur-un-serveur-samba) `SMB-01`
- [Échecs d'authentification Samba par adresse](requetes/aql/12-investigation-par-protocole.md#smb-02-échecs-dauthentification-samba-par-adresse) `SMB-02`
- [Opérations d'un compte sur les fichiers d'un partage Samba](requetes/aql/12-investigation-par-protocole.md#smb-03-opérations-dun-compte-sur-les-fichiers-dun-partage-samba) `SMB-03`
- [Répartition des opérations par compte](requetes/aql/12-investigation-par-protocole.md#smb-04-répartition-des-opérations-par-compte) `SMB-04`
- [Qui parle en SMB à qui (flux)](requetes/aql/12-investigation-par-protocole.md#smb-05-qui-parle-en-smb-à-qui-flux) `SMB-05`
- [Connexions SSH réussies par compte et par adresse](requetes/aql/12-investigation-par-protocole.md#ssh-01-connexions-ssh-réussies-par-compte-et-par-adresse) `SSH-01`
- [Connexions par mot de passe là où une clé est attendue](requetes/aql/12-investigation-par-protocole.md#ssh-02-connexions-par-mot-de-passe-là-où-une-clé-est-attendue) `SSH-02`
- [Rebonds : une machine interne qui ouvre du SSH vers beaucoup d'autres](requetes/aql/12-investigation-par-protocole.md#ssh-03-rebonds--une-machine-interne-qui-ouvre-du-ssh-vers-beaucoup-dautres) `SSH-03`
- [Sessions SSH longues ou volumineuses](requetes/aql/12-investigation-par-protocole.md#ssh-04-sessions-ssh-longues-ou-volumineuses) `SSH-04`
- [Sessions de bureau à distance ouvertes sur une machine](requetes/aql/12-investigation-par-protocole.md#rdp-01-sessions-de-bureau-à-distance-ouvertes-sur-une-machine) `RDP-01`
- [Qui fait du bureau à distance vers qui (flux)](requetes/aql/12-investigation-par-protocole.md#rdp-02-qui-fait-du-bureau-à-distance-vers-qui-flux) `RDP-02`
- [Refus d'accès au réseau par motif](requetes/aql/12-investigation-par-protocole.md#rad-01-refus-daccès-au-réseau-par-motif) `RAD-01`
- [Historique d'accès au réseau d'un compte ou d'une carte](requetes/aql/12-investigation-par-protocole.md#rad-02-historique-daccès-au-réseau-dun-compte-ou-dune-carte) `RAD-02`
- [Violations de sécurité de port](requetes/aql/12-investigation-par-protocole.md#l2-01-violations-de-sécurité-de-port) `L2-01`
- [Ports qui montent et tombent sans arrêt](requetes/aql/12-investigation-par-protocole.md#l2-02-ports-qui-montent-et-tombent-sans-arrêt) `L2-02`
- [Changements de configuration des équipements réseau](requetes/aql/12-investigation-par-protocole.md#l2-03-changements-de-configuration-des-équipements-réseau) `L2-03`
- [Qui parle à qui sur un port donné](requetes/aql/12-investigation-par-protocole.md#net-01-qui-parle-à-qui-sur-un-port-donné) `NET-01`
- [Protocoles en clair encore utilisés](requetes/aql/12-investigation-par-protocole.md#net-02-protocoles-en-clair-encore-utilisés) `NET-02`
- [Envois de courrier hors des serveurs de messagerie](requetes/aql/12-investigation-par-protocole.md#net-03-envois-de-courrier-hors-des-serveurs-de-messagerie) `NET-03`
- [Synchronisation de l'heure vers l'extérieur](requetes/aql/12-investigation-par-protocole.md#net-04-synchronisation-de-lheure-vers-lextérieur) `NET-04`
- [Trafic ICMP anormalement volumineux](requetes/aql/12-investigation-par-protocole.md#net-05-trafic-icmp-anormalement-volumineux) `NET-05`
- [Machines les plus bavardes et répartition par application](requetes/aql/12-investigation-par-protocole.md#net-06-machines-les-plus-bavardes-et-répartition-par-application) `NET-06`
- [Noms de serveur demandés en TLS par une machine](requetes/aql/12-investigation-par-protocole.md#net-07-noms-de-serveur-demandés-en-tls-par-une-machine) `NET-07`
- [Certificats inhabituels vus sur le réseau](requetes/aql/12-investigation-par-protocole.md#net-08-certificats-inhabituels-vus-sur-le-réseau) `NET-08`

## AQL : détections, identité et annuaire

- [Extraction de tickets de service en RC4 (Kerberoasting)](requetes/aql/20-detections-identite.md#det-id-01-extraction-de-tickets-de-service-en-rc4-kerberoasting) `DET-ID-01`
- [Tickets initiaux demandés en RC4 ou sans préauthentification (AS-REP)](requetes/aql/20-detections-identite.md#det-id-02-tickets-initiaux-demandés-en-rc4-ou-sans-préauthentification-as-rep) `DET-ID-02`
- [Énumération de comptes par Kerberos](requetes/aql/20-detections-identite.md#det-id-03-énumération-de-comptes-par-kerberos) `DET-ID-03`
- [Pulvérisation de mots de passe](requetes/aql/20-detections-identite.md#det-id-04-pulvérisation-de-mots-de-passe) `DET-ID-04`
- [Réplication d'annuaire par une machine qui n'est pas un contrôleur (DCSync)](requetes/aql/20-detections-identite.md#det-id-05-réplication-dannuaire-par-une-machine-qui-nest-pas-un-contrôleur-dcsync) `DET-ID-05`
- [Trafic de réplication d'annuaire depuis une machine hors liste](requetes/aql/20-detections-identite.md#det-id-06-trafic-de-réplication-dannuaire-depuis-une-machine-hors-liste) `DET-ID-06`
- [Ajout d'un membre à un groupe d'administration](requetes/aql/20-detections-identite.md#det-id-07-ajout-dun-membre-à-un-groupe-dadministration) `DET-ID-07`
- [Compte créé puis supprimé rapidement](requetes/aql/20-detections-identite.md#det-id-08-compte-créé-puis-supprimé-rapidement) `DET-ID-08`
- [Création de comptes d'ordinateur par un utilisateur ordinaire](requetes/aql/20-detections-identite.md#det-id-09-création-de-comptes-dordinateur-par-un-utilisateur-ordinaire) `DET-ID-09`
- [Préauthentification Kerberos désactivée sur un compte](requetes/aql/20-detections-identite.md#det-id-10-préauthentification-kerberos-désactivée-sur-un-compte) `DET-ID-10`
- [Ajout d'un nom de service à un compte utilisateur](requetes/aql/20-detections-identite.md#det-id-11-ajout-dun-nom-de-service-à-un-compte-utilisateur) `DET-ID-11`
- [Modification des attributs de délégation ou d'historique d'identifiant](requetes/aql/20-detections-identite.md#det-id-12-modification-des-attributs-de-délégation-ou-dhistorique-didentifiant) `DET-ID-12`
- [Ouverture de session réseau NTLM depuis une machine inhabituelle avec un compte privilégié](requetes/aql/20-detections-identite.md#det-id-13-ouverture-de-session-réseau-ntlm-depuis-une-machine-inhabituelle-avec-un-compte-privilégié) `DET-ID-13`
- [Compte désactivé ou expiré qui tente de se connecter](requetes/aql/20-detections-identite.md#det-id-14-compte-désactivé-ou-expiré-qui-tente-de-se-connecter) `DET-ID-14`
- [Mot de passe d'un compte privilégié réinitialisé par un tiers](requetes/aql/20-detections-identite.md#det-id-15-mot-de-passe-dun-compte-privilégié-réinitialisé-par-un-tiers) `DET-ID-15`
- [Cartographie de l'annuaire par requêtes LDAP larges](requetes/aql/20-detections-identite.md#det-id-16-cartographie-de-lannuaire-par-requêtes-ldap-larges) `DET-ID-16`

## AQL : détections, réseau

- [Balayage horizontal : une machine interne, un port, beaucoup de cibles](requetes/aql/21-detections-reseau.md#det-net-01-balayage-horizontal--une-machine-interne-un-port-beaucoup-de-cibles) `DET-NET-01`
- [Balayage vertical : une machine interne, une cible, beaucoup de ports](requetes/aql/21-detections-reseau.md#det-net-02-balayage-vertical--une-machine-interne-une-cible-beaucoup-de-ports) `DET-NET-02`
- [SMB sortant vers Internet](requetes/aql/21-detections-reseau.md#det-net-03-smb-sortant-vers-internet) `DET-NET-03`
- [LDAP sortant vers Internet](requetes/aql/21-detections-reseau.md#det-net-04-ldap-sortant-vers-internet) `DET-NET-04`
- [Authentification en clair sur le réseau](requetes/aql/21-detections-reseau.md#det-net-05-authentification-en-clair-sur-le-réseau) `DET-NET-05`
- [Protocole qui ne correspond pas à son port](requetes/aql/21-detections-reseau.md#det-net-06-protocole-qui-ne-correspond-pas-à-son-port) `DET-NET-06`
- [Trafic vers le réseau Tor](requetes/aql/21-detections-reseau.md#det-net-07-trafic-vers-le-réseau-tor) `DET-NET-07`
- [Outil de prise en main à distance vu par le DNS](requetes/aql/21-detections-reseau.md#det-net-08-outil-de-prise-en-main-à-distance-vu-par-le-dns) `DET-NET-08`
- [Machines qui interrogent des fournisseurs de DNS dynamique](requetes/aql/21-detections-reseau.md#det-net-09-machines-qui-interrogent-des-fournisseurs-de-dns-dynamique) `DET-NET-09`
- [Rafale de requêtes DNS de type ANY](requetes/aql/21-detections-reseau.md#det-net-10-rafale-de-requêtes-dns-de-type-any) `DET-NET-10`
- [Échecs DNS en excès](requetes/aql/21-detections-reseau.md#det-net-11-échecs-dns-en-excès) `DET-NET-11`
- [Longueur moyenne des noms DNS anormale pour une machine](requetes/aql/21-detections-reseau.md#det-net-12-longueur-moyenne-des-noms-dns-anormale-pour-une-machine) `DET-NET-12`
- [Serveur DHCP non autorisé](requetes/aql/21-detections-reseau.md#det-net-13-serveur-dhcp-non-autorisé) `DET-NET-13`
- [Carte réseau inconnue sur le réseau](requetes/aql/21-detections-reseau.md#det-net-14-carte-réseau-inconnue-sur-le-réseau) `DET-NET-14`
- [Empoisonnement de la table d'adresses (ARP)](requetes/aql/21-detections-reseau.md#det-net-15-empoisonnement-de-la-table-dadresses-arp) `DET-NET-15`
- [Force brute sur le bureau à distance vue par le réseau](requetes/aql/21-detections-reseau.md#det-net-16-force-brute-sur-le-bureau-à-distance-vue-par-le-réseau) `DET-NET-16`
- [Pic de trafic SMB depuis une machine](requetes/aql/21-detections-reseau.md#det-net-17-pic-de-trafic-smb-depuis-une-machine) `DET-NET-17`
- [Trafic interdit pourtant accepté par le pare-feu](requetes/aql/21-detections-reseau.md#det-net-18-trafic-interdit-pourtant-accepté-par-le-pare-feu) `DET-NET-18`
- [SSH vers un port non standard](requetes/aql/21-detections-reseau.md#det-net-19-ssh-vers-un-port-non-standard) `DET-NET-19`
- [Exfiltration : gros volume sortant vers une destination nouvelle](requetes/aql/21-detections-reseau.md#det-net-20-exfiltration--gros-volume-sortant-vers-une-destination-nouvelle) `DET-NET-20`
- [Volume élevé d'alertes d'intrusion pour une même machine](requetes/aql/21-detections-reseau.md#det-net-21-volume-élevé-dalertes-dintrusion-pour-une-même-machine) `DET-NET-21`
- [Signature d'intrusion rare](requetes/aql/21-detections-reseau.md#det-net-22-signature-dintrusion-rare) `DET-NET-22`

## AQL : détections, postes, serveurs et web

- [Accès à la mémoire du processus d'authentification](requetes/aql/22-detections-systemes-web.md#det-win-01-accès-à-la-mémoire-du-processus-dauthentification) `DET-WIN-01`
- [Copie de la base de l'annuaire](requetes/aql/22-detections-systemes-web.md#det-win-02-copie-de-la-base-de-lannuaire) `DET-WIN-02`
- [Suppression des copies de sauvegarde locales](requetes/aql/22-detections-systemes-web.md#det-win-03-suppression-des-copies-de-sauvegarde-locales) `DET-WIN-03`
- [Effacement des journaux](requetes/aql/22-detections-systemes-web.md#det-win-04-effacement-des-journaux) `DET-WIN-04`
- [Reconnaissance du domaine en ligne de commande](requetes/aql/22-detections-systemes-web.md#det-win-05-reconnaissance-du-domaine-en-ligne-de-commande) `DET-WIN-05`
- [Exécution à distance par service ou par instrumentation de gestion](requetes/aql/22-detections-systemes-web.md#det-win-06-exécution-à-distance-par-service-ou-par-instrumentation-de-gestion) `DET-WIN-06`
- [Tâche planifiée créée pour lancer un interpréteur](requetes/aql/22-detections-systemes-web.md#det-win-07-tâche-planifiée-créée-pour-lancer-un-interpréteur) `DET-WIN-07`
- [Nouveau compte local ajouté aux administrateurs](requetes/aql/22-detections-systemes-web.md#det-win-08-nouveau-compte-local-ajouté-aux-administrateurs) `DET-WIN-08`
- [Désactivation de la protection ou du pare-feu local](requetes/aql/22-detections-systemes-web.md#det-win-09-désactivation-de-la-protection-ou-du-pare-feu-local) `DET-WIN-09`
- [Téléchargement par un outil détourné du système](requetes/aql/22-detections-systemes-web.md#det-win-10-téléchargement-par-un-outil-détourné-du-système) `DET-WIN-10`
- [Serveur web ou applicatif qui lance un interpréteur de commandes](requetes/aql/22-detections-systemes-web.md#det-lin-01-serveur-web-ou-applicatif-qui-lance-un-interpréteur-de-commandes) `DET-LIN-01`
- [Ajout d'une clé SSH autorisée](requetes/aql/22-detections-systemes-web.md#det-lin-02-ajout-dune-clé-ssh-autorisée) `DET-LIN-02`
- [Modification des droits d'élévation](requetes/aql/22-detections-systemes-web.md#det-lin-03-modification-des-droits-délévation) `DET-LIN-03`
- [Tâche planifiée ajoutée ou modifiée](requetes/aql/22-detections-systemes-web.md#det-lin-04-tâche-planifiée-ajoutée-ou-modifiée) `DET-LIN-04`
- [Chargement d'un module du noyau](requetes/aql/22-detections-systemes-web.md#det-lin-05-chargement-dun-module-du-noyau) `DET-LIN-05`
- [Arrêt de la journalisation ou de l'audit](requetes/aql/22-detections-systemes-web.md#det-lin-06-arrêt-de-la-journalisation-ou-de-laudit) `DET-LIN-06`
- [Commande de destruction de données](requetes/aql/22-detections-systemes-web.md#det-lin-07-commande-de-destruction-de-données) `DET-LIN-07`
- [Envoi de fichier vers l'extérieur en ligne de commande](requetes/aql/22-detections-systemes-web.md#det-lin-08-envoi-de-fichier-vers-lextérieur-en-ligne-de-commande) `DET-LIN-08`
- [Reconnaissance automatisée : rafale d'erreurs 4xx](requetes/aql/22-detections-systemes-web.md#det-web-01-reconnaissance-automatisée--rafale-derreurs-4xx) `DET-WEB-01`
- [Agent utilisateur d'un outil d'attaque ou de commande à distance](requetes/aql/22-detections-systemes-web.md#det-web-02-agent-utilisateur-dun-outil-dattaque-ou-de-commande-à-distance) `DET-WEB-02`
- [Porte dérobée web : un script appelé par très peu d'adresses](requetes/aql/22-detections-systemes-web.md#det-web-03-porte-dérobée-web--un-script-appelé-par-très-peu-dadresses) `DET-WEB-03`
- [Tentative d'exploitation suivie d'une réponse positive](requetes/aql/22-detections-systemes-web.md#det-web-04-tentative-dexploitation-suivie-dune-réponse-positive) `DET-WEB-04`
- [Force brute sur une page d'authentification](requetes/aql/22-detections-systemes-web.md#det-web-05-force-brute-sur-une-page-dauthentification) `DET-WEB-05`
- [Poste interne qui télécharge un exécutable par le proxy](requetes/aql/22-detections-systemes-web.md#det-web-06-poste-interne-qui-télécharge-un-exécutable-par-le-proxy) `DET-WEB-06`

## ELK : bases et filtres Kibana (KQL)

- [Une adresse, comme source ou comme client](requetes/elk/00-bases-kql.md#kql-01-une-adresse-comme-source-ou-comme-client) `KQL-01`
- [Une plage d'adresses](requetes/elk/00-bases-kql.md#kql-02-une-plage-dadresses) `KQL-02`
- [Erreurs du serveur sur une application](requetes/elk/00-bases-kql.md#kql-03-erreurs-du-serveur-sur-une-application) `KQL-03`
- [Requêtes réussies sur un chemin sensible](requetes/elk/00-bases-kql.md#kql-04-requêtes-réussies-sur-un-chemin-sensible) `KQL-04`
- [Traces d'injection dans le chemin ou les paramètres](requetes/elk/00-bases-kql.md#kql-05-traces-dinjection-dans-le-chemin-ou-les-paramètres) `KQL-05`
- [Méthodes inhabituelles](requetes/elk/00-bases-kql.md#kql-06-méthodes-inhabituelles) `KQL-06`
- [Agents utilisateurs d'outils](requetes/elk/00-bases-kql.md#kql-07-agents-utilisateurs-doutils) `KQL-07`
- [Agent utilisateur absent](requetes/elk/00-bases-kql.md#kql-08-agent-utilisateur-absent) `KQL-08`
- [Envoi de fichier puis appel d'un script](requetes/elk/00-bases-kql.md#kql-09-envoi-de-fichier-puis-appel-dun-script) `KQL-09`
- [Réponses volumineuses](requetes/elk/00-bases-kql.md#kql-10-réponses-volumineuses) `KQL-10`
- [Requêtes lentes](requetes/elk/00-bases-kql.md#kql-11-requêtes-lentes) `KQL-11`
- [Erreurs applicatives autour d'un instant](requetes/elk/00-bases-kql.md#kql-12-erreurs-applicatives-autour-dun-instant) `KQL-12`
- [Échecs d'authentification d'un compte](requetes/elk/00-bases-kql.md#kql-13-échecs-dauthentification-dun-compte) `KQL-13`
- [Succès d'authentification depuis l'extérieur](requetes/elk/00-bases-kql.md#kql-14-succès-dauthentification-depuis-lextérieur) `KQL-14`
- [Événements Windows sensibles](requetes/elk/00-bases-kql.md#kql-15-événements-windows-sensibles) `KQL-15`
- [Requêtes DNS vers un domaine](requetes/elk/00-bases-kql.md#kql-16-requêtes-dns-vers-un-domaine) `KQL-16`
- [Réponses « domaine inexistant » d'un poste](requetes/elk/00-bases-kql.md#kql-17-réponses--domaine-inexistant--dun-poste) `KQL-17`
- [Types d'enregistrement rares](requetes/elk/00-bases-kql.md#kql-18-types-denregistrement-rares) `KQL-18`
- [Sorties vers Internet hors ports usuels](requetes/elk/00-bases-kql.md#kql-19-sorties-vers-internet-hors-ports-usuels) `KQL-19`
- [Événements du pare-feu applicatif pour une règle](requetes/elk/00-bases-kql.md#kql-20-événements-du-pare-feu-applicatif-pour-une-règle) `KQL-20`
- [Recherche plein texte d'un indicateur](requetes/elk/00-bases-kql.md#kql-21-recherche-plein-texte-dun-indicateur) `KQL-21`
- [Origine géographique inattendue](requetes/elk/00-bases-kql.md#kql-22-origine-géographique-inattendue) `KQL-22`
- [Requêtes venant d'un site référent externe](requetes/elk/00-bases-kql.md#kql-23-requêtes-venant-dun-site-référent-externe) `KQL-23`

## ELK : compter et agréger (ES|QL)

- [Adresses les plus actives](requetes/elk/01-agregations-esql.md#esql-01-adresses-les-plus-actives) `ESQL-01`
- [Répartition des codes de réponse par application](requetes/elk/01-agregations-esql.md#esql-02-répartition-des-codes-de-réponse-par-application) `ESQL-02`
- [Découverte de contenu : beaucoup de 404 distincts](requetes/elk/01-agregations-esql.md#esql-03-découverte-de-contenu--beaucoup-de-404-distincts) `ESQL-03`
- [Une attaque a-t-elle abouti : codes par chemin pour une adresse](requetes/elk/01-agregations-esql.md#esql-04-une-attaque-a-t-elle-abouti--codes-par-chemin-pour-une-adresse) `ESQL-04`
- [Courbe à la minute sur une application](requetes/elk/01-agregations-esql.md#esql-05-courbe-à-la-minute-sur-une-application) `ESQL-05`
- [Taux d'erreur par application](requetes/elk/01-agregations-esql.md#esql-06-taux-derreur-par-application) `ESQL-06`
- [Agents utilisateurs rares](requetes/elk/01-agregations-esql.md#esql-07-agents-utilisateurs-rares) `ESQL-07`
- [Volume répondu par adresse](requetes/elk/01-agregations-esql.md#esql-08-volume-répondu-par-adresse) `ESQL-08`
- [Pulvérisation de mots de passe](requetes/elk/01-agregations-esql.md#esql-09-pulvérisation-de-mots-de-passe) `ESQL-09`
- [Force brute sur un compte](requetes/elk/01-agregations-esql.md#esql-10-force-brute-sur-un-compte) `ESQL-10`
- [Succès et échecs par adresse](requetes/elk/01-agregations-esql.md#esql-11-succès-et-échecs-par-adresse) `ESQL-11`
- [Clients DNS avec beaucoup de domaines inexistants](requetes/elk/01-agregations-esql.md#esql-12-clients-dns-avec-beaucoup-de-domaines-inexistants) `ESQL-12`
- [Noms DNS anormalement longs](requetes/elk/01-agregations-esql.md#esql-13-noms-dns-anormalement-longs) `ESQL-13`
- [Balayage de ports](requetes/elk/01-agregations-esql.md#esql-14-balayage-de-ports) `ESQL-14`
- [Volumes sortants par machine](requetes/elk/01-agregations-esql.md#esql-15-volumes-sortants-par-machine) `ESQL-15`
- [Règles du pare-feu applicatif les plus déclenchées](requetes/elk/01-agregations-esql.md#esql-16-règles-du-pare-feu-applicatif-les-plus-déclenchées) `ESQL-16`
- [Candidat faux positif : une règle, beaucoup d'utilisateurs, une URI](requetes/elk/01-agregations-esql.md#esql-17-candidat-faux-positif--une-règle-beaucoup-dutilisateurs-une-uri) `ESQL-17`
- [Dernier document reçu par serveur](requetes/elk/01-agregations-esql.md#esql-18-dernier-document-reçu-par-serveur) `ESQL-18`

## ELK : agrégations en DSL (console Dev Tools)

- [Adresses les plus actives sur une heure](requetes/elk/02-agregations-dsl.md#dsl-01-adresses-les-plus-actives-sur-une-heure) `DSL-01`
- [Codes de réponse par application](requetes/elk/02-agregations-dsl.md#dsl-02-codes-de-réponse-par-application) `DSL-02`
- [Courbe à la minute pour une adresse](requetes/elk/02-agregations-dsl.md#dsl-03-courbe-à-la-minute-pour-une-adresse) `DSL-03`
- [Pulvérisation de mots de passe](requetes/elk/02-agregations-dsl.md#dsl-04-pulvérisation-de-mots-de-passe) `DSL-04`
- [Valeurs rares d'un champ](requetes/elk/02-agregations-dsl.md#dsl-05-valeurs-rares-dun-champ) `DSL-05`
- [Première et dernière apparition d'une adresse](requetes/elk/02-agregations-dsl.md#dsl-06-première-et-dernière-apparition-dune-adresse) `DSL-06`
- [Champs réellement présents dans un index](requetes/elk/02-agregations-dsl.md#dsl-07-champs-réellement-présents-dans-un-index) `DSL-07`
