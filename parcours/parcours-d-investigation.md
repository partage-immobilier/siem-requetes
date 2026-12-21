# Parcours d'investigation

Un parcours part d'une alerte ou d'une demande et donne les requêtes à lancer **dans l'ordre**, avec ce qu'on
cherche à chaque étape et la décision à la fin. Chaque identifiant est un lien vers la requête.

## Contournement du WAF (accès direct par l'adresse IP ou par un nom non protégé)

**Point de départ :** une règle signale des requêtes web dont le nom d'hôte demandé n'est pas dans la liste des
noms protégés. Question : quelqu'un atteint-il l'application sans passer par ses protections ?

1. [WAF-07 Requêtes adressées à l'adresse IP et non au nom de l'application](../requetes/aql/02-waf.md#waf-07-requêtes-adressées-à-ladresse-ip-et-non-au-nom-de-lapplication) : quels noms d'hôte hors liste sont demandés, par combien d'adresses, bloqués ou non.
   Une adresse IP à la place du nom : balayage d'Internet le plus souvent. Un vrai nom absent de la liste : liste incomplète.
2. [WAF-08 Contrôle de la liste des noms protégés](../requetes/aql/02-waf.md#waf-08-contrôle-de-la-liste-des-noms-protégés) : contrôler la liste elle-même. Un nom légitime marqué « hors liste » est un faux positif à corriger
   en complétant le jeu de référence, pas en fermant l'alerte.
3. [QF-02 Tout ce que le WAF a vu de cette adresse sur ce créneau, bloqué ou non ?](../requetes/aql/08-questions-frequentes.md#qf-02-tout-ce-que-le-waf-a-vu-de-cette-adresse-sur-ce-créneau-bloqué-ou-non-) : pour l'adresse la plus active, tout ce que le WAF a vu sur le créneau, bloqué ou non.
4. [WAF-06 Candidat scanner : une adresse, beaucoup de signatures](../requetes/aql/02-waf.md#waf-06-candidat-scanner--une-adresse-beaucoup-de-signatures) : cette adresse déclenche-t-elle beaucoup de signatures différentes ? Si oui, c'est un scanner.
5. [WAF-11 Recoupement avec le serveur web derrière le WAF](../requetes/aql/02-waf.md#waf-11-recoupement-avec-le-serveur-web-derrière-le-waf) : la requête est-elle arrivée jusqu'au serveur web, et avec quel code de réponse ?
   403 ou 404 : sans effet. 200 sur un chemin sensible : à traiter.
6. [WEB-04 Accès directs au serveur sans passer par le WAF](../requetes/aql/06-pare-feu-proxy-web.md#web-04-accès-directs-au-serveur-sans-passer-par-le-waf) : le serveur reçoit-il des requêtes qui ne viennent pas du WAF ? C'est le vrai contournement :
   seules les adresses internes prévues devraient apparaître.
7. [IDS-07 Second avis : l'IDS a-t-il vu ce que le WAF a signalé](../requetes/aql/05-dhcp-ids.md#ids-07-second-avis--lids-a-t-il-vu-ce-que-le-waf-a-signalé) : second avis, la sonde et le pare-feu ont-ils vu la même adresse ?
8. [QF-14 Cette adresse est-elle déjà venue, et depuis quand ?](../requetes/aql/08-questions-frequentes.md#qf-14-cette-adresse-est-elle-déjà-venue-et-depuis-quand-) : depuis quand cette adresse vient-elle ?

**Décision :**
- nom légitime absent de la liste : compléter la liste, fermer en faux positif, noter le nom ajouté ;
- balayage par adresse IP, tout bloqué ou sans réponse utile : fermer en bruit, envisager d'exclure ce cas de la règle ;
- requêtes directes reçues par le serveur avec des réponses 200 : incident, faire fermer l'accès direct au serveur.

Pour réduire le volume d'alertes de cette règle : [OFF-06 Qui alimente une règle bruyante](../requetes/aql/07-offenses-regles-chasse.md#off-06-qui-alimente-une-règle-bruyante) (qui l'alimente) puis [OFF-08 Essai à blanc d'une condition de règle](../requetes/aql/07-offenses-regles-chasse.md#off-08-essai-à-blanc-dune-condition-de-règle) (essai à blanc d'une condition corrigée).

## Une adresse externe signalée

**Point de départ :** on te donne une adresse et un créneau.

1. [QF-14 Cette adresse est-elle déjà venue, et depuis quand ?](../requetes/aql/08-questions-frequentes.md#qf-14-cette-adresse-est-elle-déjà-venue-et-depuis-quand-) : est-elle déjà venue, depuis quand, vue par quels équipements.
2. [BASE-07 Tout ce qu'une adresse a fait, toutes sources confondues](../requetes/aql/00-bases.md#base-07-tout-ce-quune-adresse-a-fait-toutes-sources-confondues) : tout ce qu'elle a fait, toutes sources confondues.
3. [QF-01 Qu'est-ce que le WAF a bloqué pour cette adresse sur ce créneau ?](../requetes/aql/08-questions-frequentes.md#qf-01-quest-ce-que-le-waf-a-bloqué-pour-cette-adresse-sur-ce-créneau-) puis [QF-02 Tout ce que le WAF a vu de cette adresse sur ce créneau, bloqué ou non ?](../requetes/aql/08-questions-frequentes.md#qf-02-tout-ce-que-le-waf-a-vu-de-cette-adresse-sur-ce-créneau-bloqué-ou-non-) : ce que le WAF a bloqué, puis tout ce qu'il a vu.
4. [QF-08 Le pare-feu a-t-il bloqué cette adresse ?](../requetes/aql/08-questions-frequentes.md#qf-08-le-pare-feu-a-t-il-bloqué-cette-adresse-) : ce que le pare-feu a refusé.
5. [WEB-03 Une attaque a-t-elle abouti : codes de réponse pour une adresse et un chemin](../requetes/aql/06-pare-feu-proxy-web.md#web-03-une-attaque-a-t-elle-abouti--codes-de-réponse-pour-une-adresse-et-un-chemin) : les codes de réponse du serveur pour cette adresse.
6. [CHA-01 Une adresse vue par plusieurs couches de défense](../requetes/aql/07-offenses-regles-chasse.md#cha-01-une-adresse-vue-par-plusieurs-couches-de-défense) : est-elle signalée par plusieurs couches de défense.
7. [QF-15 Y a-t-il une offense ouverte sur cette adresse ?](../requetes/aql/08-questions-frequentes.md#qf-15-y-a-t-il-une-offense-ouverte-sur-cette-adresse-) : a-t-elle déjà alimenté une offense.

**Décision :** tout bloqué ou sans réponse utile : bruit, éventuellement ajout à une liste de blocage. Réponses 200 sur
des chemins sensibles ou authentification réussie : poursuivre avec le parcours « compte compromis ».

## Compte verrouillé ou soupçonné d'être compromis

1. [QF-11 Pourquoi ce compte est-il verrouillé ?](../requetes/aql/08-questions-frequentes.md#qf-11-pourquoi-ce-compte-est-il-verrouillé-) : quels échecs, depuis quelle machine.
2. [QF-10 Ce compte s'est-il connecté, d'où et quand ?](../requetes/aql/08-questions-frequentes.md#qf-10-ce-compte-sest-il-connecté-doù-et-quand-) : où et quand le compte s'est connecté avec succès.
3. [KRB-01 Toute l'activité Kerberos d'un compte](../requetes/aql/12-investigation-par-protocole.md#krb-01-toute-lactivité-kerberos-dun-compte) et [NTLM-01 Authentifications NTLM d'un compte](../requetes/aql/12-investigation-par-protocole.md#ntlm-01-authentifications-ntlm-dun-compte) : le détail Kerberos et NTLM.
4. [AUTH-04 Succès après une série d'échecs](../requetes/aql/04-authentification-annuaire.md#auth-04-succès-après-une-série-déchecs) : sur l'adresse suspecte, y a-t-il un succès après une série d'échecs.
5. [CHA-04 Un compte utilisé depuis plusieurs adresses en peu de temps](../requetes/aql/07-offenses-regles-chasse.md#cha-04-un-compte-utilisé-depuis-plusieurs-adresses-en-peu-de-temps) : le compte est-il utilisé depuis plusieurs adresses en peu de temps.
6. [VPN-01 Cet utilisateur s'est-il connecté au VPN, d'où et quand ?](../requetes/aql/09-messagerie-vpn.md#vpn-01-cet-utilisateur-sest-il-connecté-au-vpn-doù-et-quand-) : connexions à distance, pays, horaires.
7. [POSTE-01 Quels programmes cet utilisateur a-t-il lancés ?](../requetes/aql/10-postes-linux.md#poste-01-quels-programmes-cet-utilisateur-a-t-il-lancés-) : ce que le compte a lancé une fois connecté.
8. [AUTH-10 Ajouts à un groupe sensible](../requetes/aql/04-authentification-annuaire.md#auth-10-ajouts-à-un-groupe-sensible) et [AUTH-11 Créations, activations et réinitialisations de comptes](../requetes/aql/04-authentification-annuaire.md#auth-11-créations-activations-et-réinitialisations-de-comptes) : a-t-il modifié des groupes ou des comptes.

**Décision :** échecs venant d'un seul poste connu : mot de passe enregistré périmé (tâche, téléphone, lecteur réseau).
Succès depuis une adresse ou un pays inhabituel : réinitialiser le mot de passe, fermer les sessions, élargir.

## Hameçonnage signalé par un utilisateur

1. [MAIL-01 Cet utilisateur a-t-il reçu ce message ?](../requetes/aql/09-messagerie-vpn.md#mail-01-cet-utilisateur-a-t-il-reçu-ce-message-) : retrouver le message.
2. [MAIL-02 Qui d'autre a reçu ce message ?](../requetes/aql/09-messagerie-vpn.md#mail-02-qui-dautre-a-reçu-ce-message-) : qui d'autre l'a reçu.
3. [MAIL-05 Quelles pièces jointes à risque sont arrivées ?](../requetes/aql/09-messagerie-vpn.md#mail-05-quelles-pièces-jointes-à-risque-sont-arrivées-) : pièces jointes à risque du même expéditeur.
4. [QF-07 Qui a essayé d'aller sur ce site, et le proxy l'a-t-il laissé passer ?](../requetes/aql/08-questions-frequentes.md#qf-07-qui-a-essayé-daller-sur-ce-site-et-le-proxy-la-t-il-laissé-passer-) : qui est allé sur le domaine du lien, et le proxy l'a-t-il laissé passer.
5. [DNS-06 Qui a demandé ce domaine](../requetes/aql/03-anti-ddos-dns.md#dns-06-qui-a-demandé-ce-domaine) : qui a résolu ce domaine (utile si le proxy n'a rien vu).
6. [EDR-01 Qu'est-ce que la protection a détecté sur cette machine ?](../requetes/aql/10-postes-linux.md#edr-01-quest-ce-que-la-protection-a-détecté-sur-cette-machine-) : la protection du poste a-t-elle détecté quelque chose chez ceux qui ont cliqué.
7. [QF-10 Ce compte s'est-il connecté, d'où et quand ?](../requetes/aql/08-questions-frequentes.md#qf-10-ce-compte-sest-il-connecté-doù-et-quand-) : connexions inhabituelles des comptes concernés dans les heures qui suivent.

**Décision :** personne n'a cliqué : faire bloquer l'expéditeur et le domaine. Des clics : traiter chaque compte comme
potentiellement compromis.

## Poste suspect

1. [EDR-01 Qu'est-ce que la protection a détecté sur cette machine ?](../requetes/aql/10-postes-linux.md#edr-01-quest-ce-que-la-protection-a-détecté-sur-cette-machine-) : ce que la protection a détecté.
2. [POSTE-05 Qui a ouvert une session sur cette machine ?](../requetes/aql/10-postes-linux.md#poste-05-qui-a-ouvert-une-session-sur-cette-machine-) : qui a ouvert une session sur la machine.
3. [POSTE-02 Une application de bureautique a-t-elle lancé un interpréteur de commandes ?](../requetes/aql/10-postes-linux.md#poste-02-une-application-de-bureautique-a-t-elle-lancé-un-interpréteur-de-commandes-) et [POSTE-03 Lignes de commande PowerShell suspectes](../requetes/aql/10-postes-linux.md#poste-03-lignes-de-commande-powershell-suspectes) : interpréteur lancé par la bureautique, PowerShell suspect.
4. [POSTE-04 Services et tâches planifiées créés récemment](../requetes/aql/10-postes-linux.md#poste-04-services-et-tâches-planifiées-créés-récemment) : services et tâches planifiées créés.
5. [BASE-07 Tout ce qu'une adresse a fait, toutes sources confondues](../requetes/aql/00-bases.md#base-07-tout-ce-quune-adresse-a-fait-toutes-sources-confondues) : toute l'activité de son adresse.
6. [PF-07 Mouvement latéral : une machine interne qui en contacte beaucoup d'autres en administration](../requetes/aql/06-pare-feu-proxy-web.md#pf-07-mouvement-latéral--une-machine-interne-qui-en-contacte-beaucoup-dautres-en-administration) : contacte-t-elle beaucoup d'autres machines en administration.
7. [PF-09 Connexions régulières vers une même destination (balise)](../requetes/aql/06-pare-feu-proxy-web.md#pf-09-connexions-régulières-vers-une-même-destination-balise) : connexions régulières vers une même destination externe.
8. [EDR-03 Cette menace est-elle présente sur d'autres machines ?](../requetes/aql/10-postes-linux.md#edr-03-cette-menace-est-elle-présente-sur-dautres-machines-) : la même menace est-elle présente ailleurs.

**Décision :** exécution suspecte confirmée ou mouvement latéral : isoler le poste, puis élargir aux machines contactées.

## Exfiltration soupçonnée

1. [PF-08 Volumes sortants par machine (flux)](../requetes/aql/06-pare-feu-proxy-web.md#pf-08-volumes-sortants-par-machine-flux) : les plus gros volumes sortants.
2. [QF-17 Quel volume cette adresse a-t-elle échangé, et avec qui ?](../requetes/aql/08-questions-frequentes.md#qf-17-quel-volume-cette-adresse-a-t-elle-échangé-et-avec-qui-) : pour la machine concernée, avec qui et combien.
3. [PROXY-03 Envois volumineux vers l'extérieur](../requetes/aql/06-pare-feu-proxy-web.md#proxy-03-envois-volumineux-vers-lextérieur) : envois volumineux par le web.
4. [DNS-03 Noms anormalement longs (canal caché dans le DNS)](../requetes/aql/03-anti-ddos-dns.md#dns-03-noms-anormalement-longs-canal-caché-dans-le-dns) : noms DNS anormalement longs.
5. [NET-03 Envois de courrier hors des serveurs de messagerie](../requetes/aql/12-investigation-par-protocole.md#net-03-envois-de-courrier-hors-des-serveurs-de-messagerie) : courrier envoyé hors des serveurs de messagerie.
6. [PART-03 Un compte lit-il ou modifie-t-il des fichiers en masse ?](../requetes/aql/11-bases-de-donnees-partages.md#part-03-un-compte-lit-il-ou-modifie-t-il-des-fichiers-en-masse-) : lecture de fichiers en masse avant l'envoi.
7. [NET-07 Noms de serveur demandés en TLS par une machine](../requetes/aql/12-investigation-par-protocole.md#net-07-noms-de-serveur-demandés-en-tls-par-une-machine) : destinations en TLS.

**Décision :** destination connue et justifiée (sauvegarde, mise à jour) : faux positif à documenter. Sinon, incident.

## Déni de service

1. [DDOS-01 Attaques détectées par nom et par action](../requetes/aql/03-anti-ddos-dns.md#ddos-01-attaques-détectées-par-nom-et-par-action) : quelles attaques, quelle action de l'équipement.
2. [DDOS-03 Courbe à la minute pendant un incident](../requetes/aql/03-anti-ddos-dns.md#ddos-03-courbe-à-la-minute-pendant-un-incident) : la courbe à la minute sur la cible.
3. [DDOS-04 Sources d'une attaque : concentrées ou réparties](../requetes/aql/03-anti-ddos-dns.md#ddos-04-sources-dune-attaque--concentrées-ou-réparties) : sources concentrées ou réparties.
4. [DDOS-05 L'attaque a-t-elle atteint le WAF ou le serveur ?](../requetes/aql/03-anti-ddos-dns.md#ddos-05-lattaque-a-t-elle-atteint-le-waf-ou-le-serveur-) : l'attaque a-t-elle traversé jusqu'au WAF ou au serveur.
5. [WEB-01 Codes de réponse par application](../requetes/aql/06-pare-feu-proxy-web.md#web-01-codes-de-réponse-par-application) : les codes de réponse de l'application pendant l'attaque.
6. [COL-04 Courbe horaire d'une source](../requetes/aql/01-sante-collecte.md#col-04-courbe-horaire-dune-source) : la collecte a-t-elle tenu (un trou fausserait la lecture).

**Décision :** absorbée par l'équipement, application disponible : suivi. Erreurs côté application : escalade.

## Règle bruyante à réduire

1. [OFF-03 Déclenchements par règle](../requetes/aql/07-offenses-regles-chasse.md#off-03-déclenchements-par-règle) : quelles règles tirent le plus.
2. [OFF-05 Courbe d'une règle : avant et après un réglage](../requetes/aql/07-offenses-regles-chasse.md#off-05-courbe-dune-règle--avant-et-après-un-réglage) : la courbe de la règle sur trente jours.
3. [OFF-06 Qui alimente une règle bruyante](../requetes/aql/07-offenses-regles-chasse.md#off-06-qui-alimente-une-règle-bruyante) : les quelques couples source et cible qui font le volume.
4. [OFF-04 Événements qui ont satisfait une règle donnée](../requetes/aql/07-offenses-regles-chasse.md#off-04-événements-qui-ont-satisfait-une-règle-donnée) : relire des événements réels qui satisfont la règle.
5. [OFF-08 Essai à blanc d'une condition de règle](../requetes/aql/07-offenses-regles-chasse.md#off-08-essai-à-blanc-dune-condition-de-règle) : essai à blanc de la condition corrigée.

**Décision :** exclure une source documentée, resserrer la condition, ou relever le seuil, puis remesurer avec l'étape 2.
