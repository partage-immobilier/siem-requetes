# Parcours d'investigation

Un parcours part d'une alerte ou d'une demande et donne les requêtes à lancer **dans l'ordre**, avec ce qu'on
cherche à chaque étape et la décision à la fin. Chaque identifiant est un lien vers la requête.

## Contournement du WAF (accès direct par l'adresse IP ou par un nom non protégé)

**Point de départ :** une règle signale des requêtes web dont le nom d'hôte demandé n'est pas dans la liste des
noms protégés. Question : quelqu'un atteint-il l'application sans passer par ses protections ?

1. [[WAF-07]] : quels noms d'hôte hors liste sont demandés, par combien d'adresses, bloqués ou non.
   Une adresse IP à la place du nom : balayage d'Internet le plus souvent. Un vrai nom absent de la liste : liste incomplète.
2. [[WAF-08]] : contrôler la liste elle-même. Un nom légitime marqué « hors liste » est un faux positif à corriger
   en complétant le jeu de référence, pas en fermant l'alerte.
3. [[QF-02]] : pour l'adresse la plus active, tout ce que le WAF a vu sur le créneau, bloqué ou non.
4. [[WAF-06]] : cette adresse déclenche-t-elle beaucoup de signatures différentes ? Si oui, c'est un scanner.
5. [[WAF-11]] : la requête est-elle arrivée jusqu'au serveur web, et avec quel code de réponse ?
   403 ou 404 : sans effet. 200 sur un chemin sensible : à traiter.
6. [[WEB-04]] : le serveur reçoit-il des requêtes qui ne viennent pas du WAF ? C'est le vrai contournement :
   seules les adresses internes prévues devraient apparaître.
7. [[IDS-07]] : second avis, la sonde et le pare-feu ont-ils vu la même adresse ?
8. [[QF-14]] : depuis quand cette adresse vient-elle ?

**Décision :**
- nom légitime absent de la liste : compléter la liste, fermer en faux positif, noter le nom ajouté ;
- balayage par adresse IP, tout bloqué ou sans réponse utile : fermer en bruit, envisager d'exclure ce cas de la règle ;
- requêtes directes reçues par le serveur avec des réponses 200 : incident, faire fermer l'accès direct au serveur.

Pour réduire le volume d'alertes de cette règle : [[OFF-06]] (qui l'alimente) puis [[OFF-08]] (essai à blanc d'une condition corrigée).

## Une adresse externe signalée

**Point de départ :** on te donne une adresse et un créneau.

1. [[QF-14]] : est-elle déjà venue, depuis quand, vue par quels équipements.
2. [[BASE-07]] : tout ce qu'elle a fait, toutes sources confondues.
3. [[QF-01]] puis [[QF-02]] : ce que le WAF a bloqué, puis tout ce qu'il a vu.
4. [[QF-08]] : ce que le pare-feu a refusé.
5. [[WEB-03]] : les codes de réponse du serveur pour cette adresse.
6. [[CHA-01]] : est-elle signalée par plusieurs couches de défense.
7. [[QF-15]] : a-t-elle déjà alimenté une offense.

**Décision :** tout bloqué ou sans réponse utile : bruit, éventuellement ajout à une liste de blocage. Réponses 200 sur
des chemins sensibles ou authentification réussie : poursuivre avec le parcours « compte compromis ».

## Compte verrouillé ou soupçonné d'être compromis

1. [[QF-11]] : quels échecs, depuis quelle machine.
2. [[QF-10]] : où et quand le compte s'est connecté avec succès.
3. [[KRB-01]] et [[NTLM-01]] : le détail Kerberos et NTLM.
4. [[AUTH-04]] : sur l'adresse suspecte, y a-t-il un succès après une série d'échecs.
5. [[CHA-04]] : le compte est-il utilisé depuis plusieurs adresses en peu de temps.
6. [[VPN-01]] : connexions à distance, pays, horaires.
7. [[POSTE-01]] : ce que le compte a lancé une fois connecté.
8. [[AUTH-10]] et [[AUTH-11]] : a-t-il modifié des groupes ou des comptes.

**Décision :** échecs venant d'un seul poste connu : mot de passe enregistré périmé (tâche, téléphone, lecteur réseau).
Succès depuis une adresse ou un pays inhabituel : réinitialiser le mot de passe, fermer les sessions, élargir.

## Hameçonnage signalé par un utilisateur

1. [[MAIL-01]] : retrouver le message.
2. [[MAIL-02]] : qui d'autre l'a reçu.
3. [[MAIL-05]] : pièces jointes à risque du même expéditeur.
4. [[QF-07]] : qui est allé sur le domaine du lien, et le proxy l'a-t-il laissé passer.
5. [[DNS-06]] : qui a résolu ce domaine (utile si le proxy n'a rien vu).
6. [[EDR-01]] : la protection du poste a-t-elle détecté quelque chose chez ceux qui ont cliqué.
7. [[QF-10]] : connexions inhabituelles des comptes concernés dans les heures qui suivent.

**Décision :** personne n'a cliqué : faire bloquer l'expéditeur et le domaine. Des clics : traiter chaque compte comme
potentiellement compromis.

## Poste suspect

1. [[EDR-01]] : ce que la protection a détecté.
2. [[POSTE-05]] : qui a ouvert une session sur la machine.
3. [[POSTE-02]] et [[POSTE-03]] : interpréteur lancé par la bureautique, PowerShell suspect.
4. [[POSTE-04]] : services et tâches planifiées créés.
5. [[BASE-07]] : toute l'activité de son adresse.
6. [[PF-07]] : contacte-t-elle beaucoup d'autres machines en administration.
7. [[PF-09]] : connexions régulières vers une même destination externe.
8. [[EDR-03]] : la même menace est-elle présente ailleurs.

**Décision :** exécution suspecte confirmée ou mouvement latéral : isoler le poste, puis élargir aux machines contactées.

## Exfiltration soupçonnée

1. [[PF-08]] : les plus gros volumes sortants.
2. [[QF-17]] : pour la machine concernée, avec qui et combien.
3. [[PROXY-03]] : envois volumineux par le web.
4. [[DNS-03]] : noms DNS anormalement longs.
5. [[NET-03]] : courrier envoyé hors des serveurs de messagerie.
6. [[PART-03]] : lecture de fichiers en masse avant l'envoi.
7. [[NET-07]] : destinations en TLS.

**Décision :** destination connue et justifiée (sauvegarde, mise à jour) : faux positif à documenter. Sinon, incident.

## Déni de service

1. [[DDOS-01]] : quelles attaques, quelle action de l'équipement.
2. [[DDOS-03]] : la courbe à la minute sur la cible.
3. [[DDOS-04]] : sources concentrées ou réparties.
4. [[DDOS-05]] : l'attaque a-t-elle traversé jusqu'au WAF ou au serveur.
5. [[WEB-01]] : les codes de réponse de l'application pendant l'attaque.
6. [[COL-04]] : la collecte a-t-elle tenu (un trou fausserait la lecture).

**Décision :** absorbée par l'équipement, application disponible : suivi. Erreurs côté application : escalade.

## Règle bruyante à réduire

1. [[OFF-03]] : quelles règles tirent le plus.
2. [[OFF-05]] : la courbe de la règle sur trente jours.
3. [[OFF-06]] : les quelques couples source et cible qui font le volume.
4. [[OFF-04]] : relire des événements réels qui satisfont la règle.
5. [[OFF-08]] : essai à blanc de la condition corrigée.

**Décision :** exclure une source documentée, resserrer la condition, ou relever le seuil, puis remesurer avec l'étape 2.
