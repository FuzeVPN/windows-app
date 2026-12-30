# Autorisation des serveurs par le service

Le service SYSTEM ne fait pas confiance à l'interface pour choisir le serveur
VPN. Il contrôle lui-même chaque demande `wireguard.connect`,
`wireguard.connectAmneziaWg`, `wireguard.connectStealth` et
`openvpn.importAndConnect` avant de la transmettre au moteur
(`AuthorizeConnectServer` dans `windows/runner/privileged_broker.cpp`, règles
dans `windows/runner/server_authorization.h`).

## Pourquoi pas une liste de serveurs récupérée par le service

Le service ne peut pas confirmer seul, sans modification du backend, qu'un
endpoint et sa clé appartiennent à FuzeVPN. Cette piste (le service interroge
lui-même `https://api.fuzevpn.com` en WinHTTP, avec le magasin de confiance du
système, puis compare l'endpoint, la clé WireGuard ou l'empreinte de la CA
OpenVPN) a été examinée le 5 décembre 2026 et écartée pour les raisons
suivantes.

1. **Le catalogue public ne contient aucune donnée vérifiable.** La réponse
   réelle de `GET /v1/locations` (13 emplacements, sans authentification)
   contient seulement `id`, `city`, `country_code`, `display_name`,
   `supported_protocols`, `supported_ip_families`, `p2p_allowed` et
   `latency_url`. Il n'y a ni endpoint, ni port, ni clé publique WireGuard, ni
   CA ou nom de serveur OpenVPN. Le modèle `Location` de l'interface
   (`lib/core/models.dart`) lit les sept premiers champs et, s'il est présent,
   `protocol_capabilities` ; aucun ne contient ces données.
2. **`latency_url` ne fait pas autorité.** Le nom d'hôte
   `<id>.fuzevpn.com` de cette URL de mesure de latence n'est ni un contrat
   documenté ni lu par l'application. En déduire une adresse imposerait une
   résolution DNS non authentifiée, et rien ne garantit que l'endpoint VPN
   d'un emplacement soit l'adresse de cet hôte (adresse dédiée au tunnel,
   IPv6, répartition de charge). Un refus fondé sur cette correspondance
   risquerait de bloquer des connexions légitimes ; un simple avertissement
   n'apporterait aucune protection.
3. **Les données vérifiables ne sont renvoyées que par des appels
   authentifiés et modifiants.** L'endpoint et `server_public_key` ne viennent
   que de `POST /v1/devices` (enregistrement d'une clé publique d'appareil) ;
   l'endpoint, la CA, `server_name` et le certificat client ne viennent que de
   `POST /v1/devices/{id}/profiles/openvpn` (ou `/renew`), qui signe une CSR et
   émet un certificat. Les lectures disponibles ne les contiennent pas :
   `GET /v1/devices` renvoie l'identifiant, le nom, l'emplacement et la date
   de création de chaque appareil ; `GET /v1/devices/{id}/profiles` renvoie seulement le protocole
   et l'état de chaque profil. Rejouer ces `POST` depuis le service
   modifierait le compte (nouvel enregistrement, nouveau certificat) à chaque
   connexion.
4. **Le service ne détient aucun jeton d'API.** Tout appel authentifié
   demanderait à l'interface de lui transmettre le jeton de session : c'est
   précisément l'interface compromise que le contrôle doit contourner, et le
   service SYSTEM détiendrait alors un secret de compte qu'il n'a jamais eu.
5. **Le service n'a pas accès à l'API pendant la connexion.** Quand la
   protection réseau est préparée, seule l'interface est autorisée à joindre
   les adresses de l'API en HTTPS (`AddUiPermits` dans
   `windows/runner/network_protection.cpp`, limitées aux adresses du résolveur
   d'amorçage). Le processus du service n'a que deux autorisations : le port 53
   en UDP et TCP (`AddEnginePermits`), et l'UDP du tunnel
   (`AddTransportPermits`). Cet UDP est limité aux adresses et aux ports
   déclarés pour la connexion ; un nom d'hôte ouvre son port vers toute adresse
   jusqu'à sa résolution, et tout l'UDP reste permis tant que rien n'est
   déclaré. Pour AmneziaWG et Furtif, seul le transport du tunnel est ouvert en
   plus du port 53 : l'UDP vers les adresses déclarées pour le premier, le TCP
   vers une seule adresse pour le second (`AddStealthPermit`). Une requête HTTPS
   du service au moment du `connect` serait donc bloquée, sauf à ouvrir une
   nouvelle exception pour un processus SYSTEM. Ce point seul ne serait pas
   bloquant (un catalogue récupéré et mis en cache au démarrage du service, hors
   protection, l'éviterait) ; ce sont
   les points 1 à 4 qui sont décisifs : même récupéré, le catalogue public ne
   contient rien qui permette de reconnaître un serveur.

Le service ne fait donc aucune requête réseau au moment de la connexion : sa
décision ne dépend pas de la disponibilité de l'API. Deux contrats backend
permettraient une vérification par le service : l'attestation signée décrite
ci-dessous (retenue, prête côté client), ou, à défaut, un catalogue public
signé listant pour chaque serveur son endpoint, sa clé WireGuard et
l'empreinte SHA-256 de sa CA OpenVPN, que le service pourrait mettre en cache
et vérifier hors ligne.

## Contrôles appliqués dès maintenant

Une configuration légitime FuzeVPN les respecte toujours ; le modèle de
l'interface refuse déjà toute autre forme.

- Tunnel complet uniquement : `AllowedIPs` vaut `0.0.0.0/0`, ou
  `0.0.0.0/0, ::/0` en double pile. Le tunnel fractionné reste une option
  locale appliquée par les moteurs. Une activation OpenVPN historique sans
  `allowed_ips` est traitée comme un tunnel complet.
- Résolveurs DNS joints par le tunnel : jamais de boucle locale, de lien local,
  de multidiffusion ou de diffusion. Au moins un résolveur doit appartenir à
  une famille que le tunnel transporte (sinon `dns_outside_tunnel`). Pour rester
  compatible avec une liste de résolveurs mixte renvoyée par l'API, un résolveur
  d'une famille que le tunnel ne transporte pas (IPv6 sur un tunnel IPv4 seul)
  est toléré dans la demande, mais il est retiré avant la transmission au
  moteur : il serait interrogé hors du tunnel.
- Endpoint distant : jamais `localhost`, la boucle locale, le lien local, la
  multidiffusion, une adresse réservée (`0.0.0.0/8`, `240.0.0.0/4`), ni
  l'adresse du tunnel lui-même. Les adresses privées (`10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) sont acceptées par ce
  contrôle.

Un refus renvoie le code existant `invalid_configuration` avec les détails
`stage = server_authorization` et `reason` (identifiant fixe). Aucune valeur de
la demande n'est renvoyée ni journalisée.

## Attestation signée par l'API (prévue, désactivée)

Dès qu'une clé est épinglée dans `kPinnedApiKeys`, toute attestation qui la
nomme est vérifiée. Tant que la liste est vide, une attestation éventuelle est
ignorée, jamais considérée comme fiable. Quand `kRequireApiAttestation` passe à
`true`, une demande sans attestation valide est refusée (fail-closed). Exiger
l'attestation sans clé épinglée refuse toutes les connexions.

### Contrat attendu du backend

La configuration WireGuard d'un appareil et l'activation OpenVPN ajoutent :

| Champ API | Champ transmis au service | Contenu |
| --- | --- | --- |
| `server_authorization_key_id` | `serverAuthorizationKeyId` | identifiant de la clé, 64 caractères au plus, sans virgule |
| `server_authorization_expires` | `serverAuthorizationExpires` | secondes Unix, au plus 30 jours dans le futur |
| `server_authorization_signature` | `serverAuthorizationSignature` | base64 des 64 octets `r‖s` d'une signature ECDSA P-256 |

La signature porte sur SHA-256 de la charge canonique suivante, en UTF-8,
lignes terminées par `\n`, listes jointes par des virgules dans l'ordre reçu :

```text
fuzevpn-server-authorization-v1
protocol=wireguard|openvpn
key_id=<serverAuthorizationKeyId>
expires=<serverAuthorizationExpires>
endpoint=<endpoint>
server_public_key=<clé WireGuard>            (WireGuard)
device_id=<device_id>                        (WireGuard)
ca_sha256=<SHA-256 hexadécimal du PEM CA>    (OpenVPN)
server_name=<server_name>                    (OpenVPN)
client_certificate_sha256=<SHA-256 hexadécimal du PEM client>  (OpenVPN)
addresses=<adresses du tunnel>
allowed_ips=<AllowedIPs>
dns=<résolveurs>
```

L'interface transmet déjà ces trois champs tels quels quand l'API les
renvoie (`ServerAuthorization` dans `lib/core/models.dart`, vers les arguments
`serverAuthorization*` des deux ponts) ; une attestation mal formée n'est pas
transmise. Pour activer la vérification : publier la clé publique P-256 (X et
Y, 32 octets chacun) et l'ajouter à `kPinnedApiKeys`, puis, une fois toutes
les réponses de l'API signées, passer `kRequireApiAttestation` à `true` dans
une version ultérieure. Avant ce dernier changement, la demande
`wireguard.connectAmneziaWg` doit elle aussi porter ces trois champs, que sa
table dans `windows/runner/broker_protocol.h` refuse et que l'interface
n'envoie pas encore : sinon, toutes les connexions AmneziaWG seraient refusées.

Tant que le backend ne signe pas les configurations, cette protection reste
partielle : les contrôles de forme ci-dessus limitent ce
qu'une interface compromise peut demander, mais elle peut encore choisir un
serveur en tunnel complet avec ses propres clés. Sortir OpenVPN 3 du
processus SYSTEM n'est pas fait.

## Durcissement de l'interface signée (défense en profondeur seulement)

`windows/runner/main.cpp` désactive les points d'extension (DLL AppInit,
hooks globaux, LSP, IME hérités), refuse les images distantes ou de faible
intégrité, privilégie System32 et restreint la DACL du processus et de son
thread principal : un processus du même compte qui ouvre l'interface déjà
lancée ne peut plus écrire dans sa mémoire, y créer un thread, dupliquer ses
handles, détourner le contexte ou les APC du thread principal, ni modifier ces
DACL (ACE `OWNER RIGHTS`).

Ces mesures ne ferment pas la frontière de confiance. Le service admet tout
processus dont l'image est l'exécutable signé de l'interface. Or :

- un attaquant du même compte peut lancer lui-même cet exécutable (au besoin
  suspendu) : `CreateProcess` lui rend un handle complet avant que
  `HardenUiProcess` ne s'exécute, et il peut injecter du code puis le
  reprendre ;
- les threads que Flutter crée ensuite gardent la DACL par défaut du jeton.
  Cette DACL par défaut n'est volontairement pas modifiée : elle protège aussi
  tous les objets créés sans descripteur, comme le mutex d'instance unique
  qu'un second lancement doit ouvrir.

Seule l'attestation signée par l'API, exigée par le service
(`kRequireApiAttestation = true`), retire à une interface compromise le choix
du serveur.
