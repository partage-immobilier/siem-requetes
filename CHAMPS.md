# Noms utilisés dans les requêtes

Ces noms sont des exemples : chaque environnement a les siens. Si une requête ne renvoie rien ou signale
un champ inconnu, remplacer le nom de la première colonne par celui de son SIEM.

## Propriétés QRadar (entre guillemets doubles dans les requêtes)

| Nom dans les requêtes | Clé dans les sources |
|---|---|
| `HTTP Host` | `cp.http_host` |
| `HTTP URI` | `cp.http_uri` |
| `HTTP Method` | `cp.http_method` |
| `HTTP Status` | `cp.http_status` |
| `HTTP User Agent` | `cp.http_user_agent` |
| `HTTP Referer` | `cp.http_referer` |
| `Client IP` | `cp.client_ip_reelle` |
| `WAF Policy` | `cp.waf_politique` |
| `WAF Module` | `cp.waf_module` |
| `WAF Signature` | `cp.waf_signature` |
| `WAF Signature ID` | `cp.waf_signature_id` |
| `WAF Action` | `cp.waf_action` |
| `DDoS Attack Name` | `cp.ddos_attaque` |
| `DDoS Action` | `cp.ddos_action` |
| `DNS Query` | `cp.dns_requete` |
| `DNS Query Type` | `cp.dns_type` |
| `DNS Response Code` | `cp.dns_reponse` |
| `Event ID` | `cp.win_event_id` |
| `Logon Type` | `cp.win_logon_type` |
| `Status Code` | `cp.win_statut` |
| `Ticket Encryption Type` | `cp.win_chiffrement_ticket` |
| `Service Name` | `cp.win_service` |
| `Process Name` | `cp.win_processus` |
| `Command Line` | `cp.win_ligne_commande` |
| `Group Name` | `cp.win_groupe` |
| `Target Username` | `cp.win_cible` |
| `MAC Address` | `cp.dhcp_mac` |
| `Client Hostname` | `cp.dhcp_nom_hote` |
| `IDS Signature` | `cp.ids_signature` |
| `IDS Classification` | `cp.ids_classification` |
| `IDS Priority` | `cp.ids_priorite` |
| `Firewall Action` | `cp.pf_action` |
| `Firewall Rule` | `cp.pf_regle` |
| `URL Category` | `cp.proxy_categorie` |
| `Bytes Sent` | `cp.octets_envoyes` |
| `Proxy Action` | `cp.proxy_action` |
| `Sender` | `cp.mail_expediteur` |
| `Recipient` | `cp.mail_destinataire` |
| `Subject` | `cp.mail_objet` |
| `Mail Action` | `cp.mail_action` |
| `Attachment Name` | `cp.mail_piece_jointe` |
| `Mail Verdict` | `cp.mail_verdict` |
| `Assigned IP` | `cp.vpn_ip_attribuee` |
| `Source Country` | `cp.pays_source` |
| `Threat Name` | `cp.edr_menace` |
| `EDR Action` | `cp.edr_action` |
| `File Path` | `cp.fichier_chemin` |
| `File Hash` | `cp.fichier_empreinte` |
| `Parent Process Name` | `cp.win_processus_parent` |
| `Command` | `cp.linux_commande` |
| `SQL Statement` | `cp.bdd_requete` |
| `Database Name` | `cp.bdd_base` |
| `Share Name` | `cp.partage_nom` |
| `Object Name` | `cp.partage_fichier` |
| `Failure Code` | `cp.krb_code_echec` |
| `Authentication Package` | `cp.win_paquet_auth` |
| `Workstation Name` | `cp.win_poste_appelant` |
| `Object DN` | `cp.ad_objet` |
| `Attribute Name` | `cp.ad_attribut` |
| `LDAP Filter` | `cp.ldap_filtre` |
| `Bind Type` | `cp.ldap_type_liaison` |
| `SMB Operation` | `cp.smb_operation` |
| `SSH Auth Method` | `cp.ssh_methode` |
| `TLS Server Name` | `cp.tls_nom_serveur` |
| `Certificate Subject` | `cp.tls_sujet` |
| `Reason Code` | `cp.radius_raison` |
| `Switch Port` | `cp.reseau_port_commutateur` |

## Valeurs propres au parsing

| Nom dans les requêtes | Clé dans les sources |
|---|---|
| `detect` | `val.waf_passif` |
| `block` | `val.waf_bloquant` |
| `deny` | `val.pf_refus` |
| `allow` | `val.pf_accepte` |
| `blocked` | `val.proxy_bloque` |

## Types et groupes de sources de journaux

| Nom dans les requêtes | Clé dans les sources |
|---|---|
| `Web Application Firewall` | `ls.waf_type` |
| `WAF` | `ls.waf_groupe` |
| `Anti DDoS` | `ls.ddos_type` |
| `DNS Server` | `ls.dns_type` |
| `Microsoft Windows Security Event Log` | `ls.windows_type` |
| `DHCP Server` | `ls.dhcp_type` |
| `Intrusion Detection System` | `ls.ids_type` |
| `Firewall` | `ls.pf_type` |
| `Web Proxy` | `ls.proxy_type` |
| `Apache HTTP Server` | `ls.web_type` |
| `Domain Controllers` | `ls.ad_groupe` |
| `Mail Gateway` | `ls.mail_type` |
| `VPN Gateway` | `ls.vpn_type` |
| `Endpoint Protection` | `ls.edr_type` |
| `Linux OS` | `ls.linux_type` |
| `Database Audit` | `ls.bdd_type` |
| `Samba Server` | `ls.samba_type` |
| `Directory Server` | `ls.ldap_type` |
| `RADIUS Server` | `ls.radius_type` |
| `Network Switch` | `ls.commutateur_type` |
| `Network Sensor` | `ls.sonde_type` |

## Jeux de référence

| Nom dans les requêtes | Clé dans les sources |
|---|---|
| `WAF_Protected_Hosts` | `rs.waf_hotes_proteges` |
| `Threat_IPs` | `rs.ip_menace` |
| `Authorized_Scanners` | `rs.ip_scanners_autorises` |
| `Privileged_Accounts` | `rs.comptes_privilegies` |
| `Service_Accounts` | `rs.comptes_de_service` |
| `Suspicious_User_Agents` | `rs.agents_suspects` |
| `Authorized_DNS_Servers` | `rs.serveurs_dns_autorises` |
| `Authorized_DHCP_Servers` | `rs.serveurs_dhcp_autorises` |
| `Domain_Controllers_IP` | `rs.controleurs_domaine` |
| `Dynamic_DNS_Domains` | `rs.domaines_dns_dynamiques` |
| `Remote_Access_Tool_Domains` | `rs.domaines_acces_distant` |
| `Tor_Exit_Nodes` | `rs.noeuds_tor` |
| `Authorized_MAC_Addresses` | `rs.cartes_reseau_autorisees` |

## Motifs d'index Elasticsearch

| Nom dans les requêtes | Clé dans les sources |
|---|---|
| `logs-web.access-*` | `idx.web_acces` |
| `logs-web.error-*` | `idx.web_erreur` |
| `logs-auth-*` | `idx.auth` |
| `logs-dns-*` | `idx.dns` |
| `logs-network-*` | `idx.reseau` |
| `logs-waf-*` | `idx.waf` |

## Champs Elasticsearch

| Nom dans les requêtes | Clé dans les sources |
|---|---|
| `@timestamp` | `f.horodatage` |
| `source.ip` | `f.source_ip` |
| `client.ip` | `f.client_ip` |
| `destination.ip` | `f.dest_ip` |
| `destination.port` | `f.dest_port` |
| `url.domain` | `f.http_host` |
| `url.path` | `f.http_uri` |
| `url.query` | `f.http_requete` |
| `http.request.method` | `f.http_methode` |
| `http.response.status_code` | `f.http_statut` |
| `http.response.body.bytes` | `f.http_octets` |
| `event.duration` | `f.http_duree` |
| `http.request.referrer` | `f.http_referer` |
| `user_agent.original` | `f.user_agent` |
| `user.name` | `f.utilisateur` |
| `event.outcome` | `f.resultat` |
| `event.action` | `f.action` |
| `event.code` | `f.code` |
| `host.name` | `f.hote` |
| `message` | `f.message` |
| `dns.question.name` | `f.dns_question` |
| `dns.question.type` | `f.dns_type` |
| `dns.response_code` | `f.dns_code` |
| `network.bytes` | `f.reseau_octets` |
| `network.direction` | `f.reseau_direction` |
| `source.geo.country_iso_code` | `f.pays` |
| `rule.name` | `f.waf_regle` |
| `log.level` | `f.erreur_niveau` |
