# Protection réseau persistante et récupération

Le kill switch conserve sa politique si l’interface ou le moteur privilégié
s’arrête. Les exceptions de l’interface graphique et du tunnel sont
temporaires : elles disparaissent avec le processus qui les a autorisées. Au
démarrage suivant, le moteur restaure une protection préparée, puis attend une
nouvelle connexion ou une déconnexion explicite. Il ne réutilise aucune
ancienne exception d’interface tunnel. Le compte Windows propriétaire n’est
restauré que si son tunnel avait été établi (voir « Poste partagé »).

Sans kill switch, la politique vit dans la session WFP dynamique du moteur.
Le mode **IPv4 uniquement** peut bloquer l’IPv6 dès la préparation de la
connexion (voir plus bas). Un redémarrage ou un plantage du moteur ne laisse
alors aucun blocage.

Pour rétablir l’accès réseau sans VPN, ouvrir FuzeVPN avec le même compte
Windows et choisir **Déconnecter**. Fermer la fenêtre, quitter l’interface
d’une copie installée, arrêter le service ou interrompre un processus conserve
l’intention de protection. Le redémarrage Windows conserve cette intention ;
la continuité effective du filtrage pendant le démarrage ou la reprise de BFE
doit être validée sur les versions Windows prises en charge.

## Déconnecter et quitter

Avec le kill switch, la protection persiste après une erreur, un délai dépassé,
une annulation qui échoue ou la fermeture de la fenêtre. **Déconnecter** reste
disponible pendant une connexion, une reconnexion automatique ou un
renouvellement de certificat. L’opération en
cours est annulée, puis le tunnel est arrêté et la protection retirée.
L’interface envoie d’abord `cancelConnect` au moteur par un canal séparé, que
seul le compte propriétaire de la connexion (ou un administrateur élevé) peut
utiliser. Les deux moteurs cessent alors d’attendre : WireGuard n’essaie plus
d’autre point de terminaison et interrompt l’attente de l’adaptateur, du
service ou de la poignée de main ; OpenVPN interrompt son attente de 25 s. Ils
nettoient la tentative comme un échec, conservent la protection préparée et
renvoient `connection_cancelled`. Un moteur plus ancien répond qu’il n’a rien
annulé, et l’annulation prend alors effet au retour de l’appel en cours.
L’interface affiche « Déconnexion en cours » jusque-là et n’annonce « Non
protégé » qu’après avoir relu l’absence des deux tunnels et des deux
protections. Après une telle demande, FuzeVPN ne se connecte ni ne se
reconnecte plus de lui-même jusqu’à la prochaine connexion demandée par
l’utilisateur ou au prochain lancement.

La reprise automatique ne retire jamais la protection et ne démarre jamais le
moteur privilégié : tant qu’aucun moteur n’existe, elle attend que l’interface
en observe un. Les changements de réseau relancent son cycle de tentatives au
plus cinq fois par interruption ; ensuite l’état « Trafic bloqué » attend
l’utilisateur, avec **Déconnecter** et la nouvelle tentative proposées.

La confirmation **Quitter FuzeVPN** n’est jamais désactivée.

- Copie installée : **Quitter l’interface FuzeVPN** ferme immédiatement
  l’interface et rien d’autre. Le service Windows conserve le tunnel et le
  kill switch, et termine l’opération qu’il a déjà reçue. Tant qu’une
  opération est en cours, qu’Internet est bloqué par une protection conservée
  ou que l’état du VPN est inconnu, la même fenêtre propose **Déconnecter**,
  qui retire la protection sans fermer l’application.
- Copie portable : **Quitter FuzeVPN** effectue d’abord la déconnexion
  explicite, tunnel arrêté et protections retirées, et ne ferme l’application
  qu’une fois cet arrêt confirmé. Si l’arrêt échoue, l’application reste
  ouverte, le blocage est conservé et son motif est affiché, avec
  **Déconnecter** pour réessayer. Un second appui sur **Quitter FuzeVPN**,
  pendant l’arrêt ou après son échec, ferme immédiatement : la protection
  alors conservée est signalée à la prochaine ouverture, comme décrit
  ci-dessous ; la fenêtre de confirmation prévient que le kill switch peut
  continuer à bloquer Internet après la fermeture. **Annuler** laisse
  l’application ouverte ; un arrêt déjà demandé se termine quand même.
- Fermeture de session ou arrêt de Windows : une copie portable (ou de mode
  inconnu) dont le VPN est engagé effectue la même déconnexion explicite, sous
  une raison de blocage d’arrêt, à la réception de `WM_ENDSESSION` confirmant
  la fin de session (accusé attendu 3 s, nettoyage borné à 20 s). Rien n’est
  fait à `WM_QUERYENDSESSION` : si l’arrêt est annulé, le VPN et son kill
  switch restent en place. Une copie installée laisse le VPN à son service.
  « Mode inconnu » veut dire « mode illisible » : sa lecture échoue ou reste
  sans réponse pendant une seconde.

## Changement de compte et identité VPN

La connexion à un compte, ou le changement de compte, est refusée tant qu’un
tunnel est établi, qu’une protection est conservée ou de statut inconnu,
qu’une commande VPN, un arrêt, une vérification, une révocation d’appareil ou
une mise à jour est en cours (« Déconnectez le VPN avant de vous connecter à
votre compte. »). Pendant la connexion au compte, aucune commande VPN autre
qu’un arrêt ne démarre et les reconnexions en attente sont annulées. Côté
moteur, le remplacement de l’identité WireGuard refuse lui-même avec le code
`tunnel_active` dès qu’il devrait arrêter ou libérer quelque chose : service
de tunnel autre qu’arrêté, politique WireGuard préparée ou promue, état du
service ou de la protection illisible. Rien n’est alors arrêté ni retiré. Si
l’interface ne voit ensuite aucun tunnel ni protection, elle passe en erreur
avec l’action **Déconnecter**, qui arrête les deux moteurs et lève le refus.

**Se déconnecter et oublier cet appareil** (fenêtre du compte) révoque
l’appareil côté serveur, arrête les deux tunnels, efface l’identité VPN et le
profil locaux, puis ferme la session. Un refus du serveur ne change rien.
La déconnexion simple du compte conserve l’identité VPN pour une reconnexion
ultérieure et révoque la session côté serveur ; une révocation qui échoue est
conservée et rejouée plus tard.

## Interface ouverte sans moteur privilégié

Après un redémarrage de Windows tant que le service installé, à démarrage
différé, n’est pas lancé, après la relance d’une copie portable ou lorsque le
service est arrêté, aucun processus privilégié ne peut répondre à l’interface.
La politique persistante reste pourtant appliquée par Windows. L’interface lit
alors elle-même, sans élévation et sans rien modifier, l’intention conservée
dans BFE : le protocole qui a armé la protection, l’état du kill switch et le
compte Windows propriétaire. Elle signale cette protection comme active, en
phase préparée, pour ce protocole.

- Une lecture d’état ne démarre jamais le moteur.
- Si Windows ne permet pas de lire l’intention (BFE indisponible, accès refusé,
  délai d’attente dépassé, intention endommagée ou d’une version inconnue),
  l’état est déclaré inconnu. Il n’est jamais supposé absent.
- **Déconnecter** est la seule action qui démarre alors le moteur, comme le
  fait une connexion : le moteur restaure la politique, puis la retire.
  Lorsque l’intention est illisible, la demande est transmise de la même façon
  et le moteur tranche. Sans intention persistante, rien n’est démarré.
- Le service installé est démarré par l’interface elle-même, sans invite
  d’élévation : son ACL accorde aux utilisateurs le droit de le démarrer,
  mais ni de l’arrêter ni de le reconfigurer. L’installeur la pose, et la
  validation de chaque installation ou mise à niveau la réapplique. Le
  service refuse lui-même de tourner pendant une maintenance, depuis une
  installation non protégée ou lorsqu’un autre moteur détient le verrou
  machine. L’interface ne le démarre pas pendant un relais vers une copie
  portable. L’invite d’élévation ne reste nécessaire que si ce démarrage
  direct est impossible (service absent, désactivé, relais portable en cours
  ou ACL sans ce droit), ainsi que pour une copie portable ou de
  développement.
- Si l’intention appartient à un autre compte Windows, la déconnexion est
  refusée sans invite d’élévation. Seul ce compte, ou la récupération
  administrateur décrite plus bas, peut retirer le blocage. Une intention
  laissée par une tentative de connexion dont le tunnel n’a jamais été établi
  n’appartient à personne : tout compte peut la retirer par **Déconnecter**
  (la lecture renvoie alors le compte de l’interface elle-même).

À l’arrêt du moteur, une politique encore active est ramenée à sa base
préparée, sans exception d’interface ni de tunnel, et conservée. Une politique
déjà retirée par une déconnexion explicite n’est pas réinstallée.

## Poste partagé : moteur détenu par un autre compte

Le service libère de lui-même le moteur et le kill switch persistant d’un
compte Windows qui n’a plus de session :

- 30 s après la fermeture de la dernière session du compte propriétaire. Un
  arrêt, un redémarrage, une mise en veille, une hibernation ou un démarrage
  rapide (Fast Startup) ne déclenchent pas cette libération : la protection
  est conservée.
- Environ 5 s après l’ouverture de session d’un autre compte alors que le
  propriétaire n’a aucune session (par exemple après un redémarrage).

Le propriétaire ne devient durable qu’une fois son tunnel établi (audit M6,
troisième remède). L’intention persistée d’une tentative de connexion
(préparation avec le kill switch) ne nomme aucun compte ; la promotion au
tunnel y inscrit le propriétaire, et toute nouvelle tentative l’efface de
nouveau. Le propriétaire n’est inscrit qu’après la validation des exceptions
du tunnel, par une seconde réécriture de la partie persistante : une
promotion qui échoue à mi-chemin laisse l’intention sans propriétaire, et un
échec de cette réécriture laisse le tunnel actif avec une intention toujours
sans propriétaire (un redémarrage restaure alors un blocage sans verrou, jamais
l’inverse). Pendant la vie du moteur, la tentative appartient au compte qui l’a
lancée. Après un redémarrage, un plantage ou une relance du service :

- une politique dont le tunnel avait été établi revient avec son propriétaire,
  comme décrit ci-dessus ;
- une politique dont le tunnel n’a jamais été établi garde son blocage
  machine (traitement fail-closed : le kill switch armé reste appliqué, sans
  exception d’interface ni de tunnel), mais aucun compte n’en est
  propriétaire. Tout compte peut la retirer par **Déconnecter**, la remplacer
  par sa propre connexion, ou faire une requête ponctuelle (identité, clé)
  sans se l’approprier. Rien ne la libère automatiquement : la libération à la
  fermeture de session ne s’applique qu’à un propriétaire, et la libération
  administrateur n’est pas nécessaire.

Une ancienne version (1.3.1 ou antérieure) lit une telle intention comme
endommagée : après un retour arrière pendant une tentative de connexion, son
moteur refuse de démarrer et le blocage reste en place jusqu’à la
récupération administrateur.

Dans tous les autres cas, une interface élevée ne peut pas arrêter le moteur
d’un autre compte par une simple déconnexion. Seule la récupération explicite
le permet : l’action « libération administrateur » de l’interface relance
`fuzevpn_windows.exe --fuzevpn-release-runtime` élevé (invite UAC rattachée à
la fenêtre FuzeVPN), qui appelle la méthode de service `broker.releaseRuntime`.
Le service ne l’accorde qu’à un jeton élevé de BUILTIN\Administrators ; il
déconnecte alors les deux protocoles et retire le moteur et le kill switch
persistant de l’autre compte. Elle n’existe pas en mode portable.

## Mise à jour intégrée

La mise à jour proposée par l’application lève le kill switch avant de lancer
l’installateur ou l’assistant portable : après la vérification de la
publication et du téléchargement signé, elle effectue une déconnexion
explicite (tunnel arrêté, protections retirées, absence des deux tunnels et
des deux protections relue) et ne lance l’installation qu’ensuite. Jusqu’à la
prochaine connexion VPN, le trafic passe donc sans protection VPN. La fenêtre
de confirmation de l’installation le dit. Si l’arrêt échoue, la mise à jour
n’est pas lancée et le blocage est conservé. Si la mise à jour est abandonnée,
la reconnexion automatique qu’elle avait suspendue est rétablie, sauf si
l’utilisateur a arrêté le VPN entre-temps, si la session a changé ou si la
reconnexion automatique est désactivée.

Un paquet de mise à jour n’est accepté que si son éditeur correspond aux
binaires FuzeVPN en cours d’exécution (nom, clé publique de la racine,
identité Artifact Signing) et si son statut de révocation est connu ; hors
ligne, la mise à jour est reportée.

## Installation, réparation et désinstallation

Une mise à niveau, une réparation ou son annulation lancée hors de
l’application conserve la protection pendant le remplacement des fichiers. Le
service relancé restaure son état avant d’accepter des requêtes. Pendant
l’installation, une action différée de l’installeur met à niveau un pilote
ovpn-dco plus ancien que celui embarqué ; le service le fait aussi à chaque
démarrage, sans attendre une connexion OpenVPN. L’installeur crée
`%ProgramData%\FuzeVPN` et `%ProgramData%\FuzeVPN-Updates` par handle, au
mieux ; le moteur reste l’autorité et revalide ou remplace ces dossiers à
chaque usage.

Une désinstallation complète retire uniquement les règles possédées par
FuzeVPN lors de sa validation finale. Un échec de suppression conserve le
blocage et rétablit la porte de maintenance pour permettre une réparation
ultérieure. Elle retire aussi les adaptateurs ovpn-dco créés par FuzeVPN et,
si aucun autre produit OpenVPN n’est enregistré, les paquets de pilote
inutilisés ; elle renvoie 3010 si ce retrait demande un redémarrage.

## Récupération administrateur si la copie portable a disparu

La récupération suivante est une demande explicite de retirer le blocage
FuzeVPN. Elle utilise `fuzevpn-runtime.exe`, le petit assistant signé qui
n’importe que des bibliothèques Windows. Elle ne dépend pas de l’ancien
chemin de l’interface ou de ses fichiers VPN.

1. Fermer les autres copies de FuzeVPN. Si le service installé est en cours
   d’exécution, l’arrêter depuis une console PowerShell ouverte en tant
   qu’administrateur :

   ```powershell
   Stop-Service -Name FuzeVPNService
   ```

2. Depuis cette même console administrateur, utiliser l’assistant d’une
   distribution signée intacte, par exemple :

   ```powershell
   & 'C:\Program Files\FuzeVPN\fuzevpn-runtime.exe' --fuzevpn-recover-network
   $LASTEXITCODE
   ```

   Adapter le chemin à l’assistant disponible. Si l’ancienne copie a été
   supprimée et que le réseau est bloqué, une distribution signée peut être
   apportée depuis un autre appareil. Il n’est pas nécessaire de remettre
   l’ancienne interface à son emplacement d’origine. Une copie de développement
   non signée est refusée par cette commande.

La commande vérifie l’élévation, la signature du fichier épinglé, l’exclusivité
du moteur et l’absence de tunnel, processus, carte active ou règle résiduelle
inconnue. Elle valide la signature avec le magasin de confiance local, sans
requête réseau. Elle n’arrête aucun processus ou service elle-même. Si un
moteur est actif ou si Windows ne permet pas d’établir son état, elle conserve
le blocage et renvoie une erreur. Le code `0` signifie que la récupération a
réussi ; `5` indique un refus d’accès ou de validation ; `170` indique qu’une
ressource est encore occupée. Les règles des autres produits ne sont pas
supprimées.

Ne pas remplacer cette commande par l’élévation d’une copie déplacée de
`fuzevpn-service.exe` : ce dernier charge les bibliothèques du moteur VPN et
n’est pas le point d’entrée de récupération autonome.

## Kill switch désactivé

Le kill switch ne décide que de ce qui se passe **sans tunnel**, à une
exception près : les adresses des domaines inclus ne sont bloquées hors du
tunnel qu’avec le kill switch (voir « Domaines »). Pour le reste, tant qu’un
tunnel est établi, la politique est la même avec ou sans kill switch :

- IPv4, IPv6 et trafic transféré (voir plus bas) ne sortent que par
  l’interface du tunnel. Un réseau hostile qui annonce un sous-réseau
  « on-link » ou des routes DHCP option 121 plus spécifiques (attaque de type
  TunnelVision) ne fait donc plus sortir de trafic en clair : il est bloqué.
- Seules sortent hors du tunnel les exceptions configurées par l’utilisateur
  (tunnel fractionné, réseau local en mode exclusion), le moteur (transport VPN
  et résolution d’amorçage), DHCP et la découverte de voisins IPv6.
- Conséquence : sans tunnel fractionné, le réseau local n’est pas joignable
  pendant la connexion, kill switch ou non. Pour l’autoriser, activer
  l’exclusion avec l’accès au réseau local.
- Les protections DNS et WebRTC sélectives sont englobées : tout ce qu’elles
  bloquaient hors du tunnel l’est désormais. Elles n’installent plus de filtre
  propre.

Sans kill switch et sans le mode **IPv4 uniquement** :

- la préparation d’une connexion n’installe rien : le trafic sort sans VPN
  pendant la connexion et la reconnexion ;
- toute la politique du tunnel vit dans la session WFP dynamique : aucun
  filtre persistant, aucune intention lisible par l’interface. Elle disparaît
  avec **Déconnecter**, avec la tentative de connexion suivante du même
  protocole (qui remplace ce tunnel), ou avec le moteur (arrêt, plantage,
  redémarrage de Windows). Aucun filtre ne coupe donc DNS, UDP ou IPv6
  après un redémarrage ou un plantage. Après un plantage du moteur seul, la
  règle NRPT d’OpenVPN peut encore empêcher la résolution des noms jusqu’au
  démarrage suivant du moteur (voir « Routes et adaptateur OpenVPN ») ;
- elle disparaît aussi avec le tunnel lui-même, sans **Déconnecter** : le
  moteur vérifie chaque seconde l’interface protégée et retire la politique
  dès que cette interface n’existe plus (service de tunnel WireGuard arrêté
  ou planté, carte supprimée) ou que son lien reste coupé pendant trois
  vérifications consécutives (l’adaptateur ovpn-dco subsiste et signale
  seulement son lien coupé après un événement fatal). Une coupure plus brève
  ne retire rien ; un état d’interface illisible conserve le blocage. Une
  lecture d’état retire aussi immédiatement la politique d’une interface
  supprimée. La connexion suivante, manuelle comme automatique, joint donc
  l’API sans dépendre d’une préparation ;
- un échec de ce retrait laisse un état inconnu (aucun filtre ne s’applique
  plus) et le moteur retente à la vérification suivante ;
- jusqu’à la version 1.3.1, les blocages DNS, UDP et IPv6 de ce mode étaient
  persistants alors que l’exception du tunnel était dynamique. Au démarrage
  suivant, le moteur retire cette ancienne politique avant d’accepter une
  requête ; un échec de ce retrait conserve le blocage et empêche le
  démarrage, comme toute restauration en échec.

### IPv4 uniquement

Le réglage **Réglages → Sécurité → IPv4 uniquement** est désactivé par
défaut et se modifie une fois déconnecté. Il s’applique à WireGuard, OpenVPN,
AmneziaWG et au mode furtif. Dès la préparation et pendant les reconnexions,
WFP bloque l’IPv6 y compris sur le tunnel, le réseau local, les exclusions
du tunnel fractionné et le trafic transféré. Le blocage s’applique aussi
sans kill switch.
**Déconnecter** retire le filtre. Les destinations accessibles uniquement en
IPv6 deviennent injoignables.

WireGuard choisit un point de terminaison et des DNS IPv4 parmi ceux du profil
et signale leur absence. En mode furtif, seule l’adresse IPv4 de chaque entrée
est essayée. OpenVPN et AmneziaWG utilisent déjà l’IPv4 pour le
transport et les DNS.

## Trafic transféré : WSL2, Hyper-V, Docker, partage de connexion

Le trafic qu’un invité WSL2 en mode NAT, une machine virtuelle Hyper-V ou
Docker sur un commutateur NAT ou « Default Switch », ou un appareil utilisant
le partage de connexion envoie est routé par l’hôte sans passer par les
couches ALE. FuzeVPN le filtre aux couches `IPFORWARD` (IPv4 et IPv6) :

- kill switch activé : blocage persistant de tout trafic transféré, dès la
  préparation, après un plantage et au redémarrage (dès que BFE charge la
  politique) ; avec le tunnel, autorisation dynamique du trafic dont
  l’interface de réception ou d’émission est celle du tunnel ;
- kill switch désactivé : même blocage, dynamique, pendant le tunnel
  seulement ;
- le trafic propre à l’hôte classé « pass-through » (hôte faible) reste
  soumis à la seule décision ALE ;
- tunnel fractionné : une plage exclue ou le réseau local autorisé est
  joignable depuis l’invité (destination dans la plage ; réponses : source
  dans la plage et destination privée). En inclusion, les plages listées ne
  sont transférées que par le tunnel, le reste par la carte physique.

Limites connues :

- les couches `IPFORWARD` n’exposent aucun port : le blocage DNS du tunnel
  fractionné ne s’applique pas au trafic transféré. Un invité peut donc
  interroger en clair un résolveur situé dans une plage exclue (ou, en
  inclusion, hors des plages listées) ;
- démarrage de Windows : avec le kill switch, deux filtres de démarrage
  (`BOOTTIME`) bloquent tout trafic transféré aux couches `IPFORWARD` avant
  que BFE charge la politique persistante. WFP ne documente aucune
  restriction de couche pour ces filtres, mais leur acceptation et leur
  application à ces couches n’ont pas été observées sur une machine réelle :
  ils sont ajoutés après la validation de la politique, dans une transaction
  séparée, et un refus ne fait que priver de cette couverture (la politique
  reste complète, aucun échec n’est signalé). À valider en VM ;
- un commutateur Hyper-V **externe** (pont vers la carte physique) et le mode
  réseau **mirrored** de WSL2 font sortir le trafic de l’invité sans le
  router par la pile IP de l’hôte : aucun filtre `IPFORWARD` ni ALE ne le
  voit. FuzeVPN n’agit pas sur ces invités : ils n’utilisent pas non plus le
  tunnel de l’hôte quand il est établi. Utiliser le mode NAT de WSL2 et un
  commutateur NAT ou « Default Switch », ou un VPN dans l’invité. Options
  évaluées et écartées :
  - les couches vSwitch de WFP (`FWPM_LAYER_INGRESS_VSWITCH_*`) ne voient le
    trafic que si l’extension « Microsoft Windows Filtering Platform » est
    activée sur chaque commutateur, ce que l’utilisateur ou un administrateur
    peut défaire, et ne s’appliquent pas au mode mirrored ;
  - le pare-feu Hyper-V (`MSFT_NetFirewallHyperVRule`,
    `Set-NetFirewallHyperVVMSetting -DefaultOutboundAction`) n’existe qu’à
    partir de Windows 11 22H2, ne s’applique qu’aux machines d’un créateur
    enregistré (en pratique WSL, `{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}`),
    pas aux machines Hyper-V classiques d’un commutateur externe, et une
    stratégie d’entreprise peut ignorer les règles locales
    (`AllowLocalFirewallRules`). Ses règles vivent dans le magasin du pare-feu
    Windows, hors du fournisseur WFP de FuzeVPN : elles ne peuvent pas être
    posées ni retirées dans la même transaction que le kill switch, ne
    disparaissent pas avec le moteur et devraient être retirées séparément
    par chaque chemin de récupération (déconnexion, plantage, maintenance,
    désinstallation), sous peine de couper durablement WSL. Changer l’action
    sortante par défaut écraserait en outre un réglage de l’utilisateur. Sans
    machine virtuelle pour valider ce comportement, il n’est pas implémenté ;
- services de l’hôte pour ses réseaux internes : tant que le confinement
  bloque IPv4 hors tunnel (kill switch pendant la connexion, ou tunnel établi
  avec ou sans kill switch), seuls le serveur DHCP (port 67, depuis le port
  client 68, et ses réponses) et le proxy DNS (port local 53, UDP et TCP) de
  l’hôte restent joignables, par le seul hôte de services système
  (`svchost.exe`) et seulement depuis ses interfaces internes
  (`network_protection_host_services.h`). Une interface est interne si elle
  est active, n’est ni la boucle locale ni le tunnel, ne porte aucune route
  par défaut (IPv4 ou IPv6) et a une adresse IPv4, et si elle est une carte
  Ethernet ou Wi-Fi virtuelle (côté hôte d’un commutateur Hyper-V interne ou
  NAT, dont « Default Switch » et WSL2, point d’accès mobile) ou porte
  l’adresse du partage de connexion (`ScopeAddress` de `SharedAccess`,
  192.168.137.1 par défaut). La carte physique et l’hôte d’un commutateur
  externe, qui portent la route par défaut, n’en font jamais partie. Le
  paquet doit en outre arriver par une interface interne (condition
  `IP_ARRIVAL_INTERFACE`), et les réponses du serveur DHCP en repartir
  (`IP_NEXTHOP_INTERFACE`) : l’ICS et la NAT Hyper-V activent le transfert sur
  leurs interfaces, ce qui fait accepter par l’hôte, sur la carte physique, un
  paquet destiné à une adresse interne (hôte faible) ; un poste du réseau
  local qui route vers 192.168.137.1 par la carte physique n’atteint donc
  aucun de ces services. Ces
  autorisations sont locales (couches ALE) : rien de plus n’est transféré vers
  la carte physique, et les requêtes que le proxy DNS envoie lui-même restent
  confinées au tunnel. Elles ne vivent que dans la session dynamique (un
  identifiant d’interface n’est jamais réutilisé après un redémarrage ou un
  plantage, qui retombent sur le blocage). Limites : la liste des interfaces
  est lue à chaque installation de la politique (préparation, promotion,
  reconnexion) ; un commutateur créé ensuite n’est couvert qu’à la suivante.
  Une carte virtuelle d’un autre produit sans route par défaut admettrait ces
  deux services s’ils y écoutaient. IPv6 (DHCPv6 serveur) n’est pas ouvert. À
  valider en VM ;
- le passage effectif de la NAT WinNAT/ICS par les couches `IPFORWARD` doit
  être confirmé en machine virtuelle, comme les autres transitions système.

## Exceptions par application

- Moteur privilégié, résolution d’amorçage : DNS sortant vers le port 53
  (UDP, repli TCP), vers tout résolveur puisqu’ils suivent les cartes réseau.
  Seule exception du moteur dans la base persistante.
- Transport VPN (UDP du moteur et, pour WireGuard, de l’hôte du service de
  tunnel) : limité aux points de terminaison de la connexion en cours, en
  sortie comme en entrée (adresse et port). Le service les déclare pour chaque
  demande de connexion autorisée, avant que le moteur arme sa politique
  (`DeclareNetworkProtectionEngineEndpoints`) : l’endpoint WireGuard tel quel,
  l’adresse OpenVPN avec le port fixe du profil généré (1194, une seule
  directive `remote`, pas de liste). La déclaration ne vaut que pour sa
  demande : la préparation (`PrepareNetworkProtection`) que le moteur exécute
  pendant cette demande la lie à sa tentative, et le service la retire à la
  fin de la demande (`WithdrawNetworkProtectionEngineEndpoints`). Une demande
  refusée, annulée ou qui échoue avant la préparation ne change donc rien ;
  une déclaration mal formée ou absente n’en laisse aucune. Une préparation
  sans déclaration (la préparation de l’interface avant sa demande de
  connexion, une reconnexion depuis le cache) reprend les points de
  terminaison de la dernière tentative de ce protocole dont le tunnel a été
  établi, qui est celle que le cache de reconnexion contient. Cette
  autorisation vit dans la session
  dynamique et change dans la même transaction que les autres exceptions ; un
  plantage ne laisse que la résolution d’amorçage. Un nom d’hôte WireGuard
  n’épingle que son port, à toute adresse, jusqu’à ce que le moteur remplace
  les points de terminaison par les adresses résolues
  (`ApplyNetworkProtectionEngineEndpoints`, qui ne reconstruit que la session
  dynamique de la politique active, dans la même phase, candidat d’abord : un
  échec garde la session précédente et toutes ses exceptions). Le moteur
  WireGuard l’appelle dès sa résolution, avant le premier candidat
  (`ConnectTunnel`) ; s’il échoue, la connexion échoue sans démarrer de
  tunnel et la politique préparée reste en place. Ces liaisons vivent en
  mémoire du service. La conservation des profils de reprise dépend du
  protocole, comme indiqué ci-dessous. Tant
  qu’aucune demande de connexion d’un protocole n’a atteint sa préparation
  dans le processus, son transport garde l’ancienne autorisation (tout UDP).
  Aucune connexion TCP entrante, aucun autre port TCP, aucun ICMP.
- En mode **Furtif**, WireGuardNT envoie ses datagrammes à Xray sur
  `127.0.0.1`. Le service déclare l’adresse IP et le port TCP de l’entrée
  choisie pour cette tentative (`DeclareStealthTransport`). L’exception WFP
  correspondante est réservée à `fuzevpn-amneziawg.exe` et vit dans la session
  dynamique. Xray lie ses connexions TCP à l’interface physique choisie avant
  le démarrage du tunnel. Ce choix ne crée aucune route d’exclusion pour les
  autres applications. Pour un tunnel complet, le service donne à WireGuardNT
  les deux moitiés `/1` de chaque route par défaut. Cela préserve la couverture
  de la route `/0` sans activer le pare-feu interne de WireGuard qui bloquerait
  la connexion TCP de Xray. Le service FuzeVPN gère le coupe-circuit avec WFP.
- Interface, phase préparée seulement : HTTPS sortant (TCP 443) vers les
  adresses de l’API que le résolveur d’amorçage du moteur lui a renvoyées,
  ou vers toute adresse tant qu’aucune n’est connue. Une nouvelle adresse
  étend l’exception en place, sans jamais la réduire. Ni DNS, ni UDP, ni
  connexion entrante. Si l’extension échoue, le moteur ne transmet à
  l’interface que les adresses que l’exception admet déjà
  (`RecordNetworkProtectionApiAddresses`, paramètre `permitted`), et échoue
  s’il n’en reste aucune, plutôt que de lui donner une adresse bloquée.

## Sélection automatique et reprise

**Automatique**, le choix par défaut, essaie WireGuard direct, puis
AmneziaWG, puis Furtif selon leur disponibilité. La première connexion qui
fonctionne termine la recherche. L’emplacement choisi reste le même à chaque
étape. OpenVPN exige un choix manuel. Le choix **Furtif** limite la recherche
aux entrées furtives.

Une fois l’adaptateur prêt, le moteur attend la poignée de main authentifiée
pendant environ 8 secondes. Il vérifie ensuite le trafic de retour pendant
15 secondes au maximum. Il annonce la connexion dès que les deux contrôles
réussissent. Ces délais initiaux restent à ajuster lors des
[essais sur Windows](development.md#stealth-windows-qualification).

- Pour WireGuard direct et Furtif, le service envoie des requêtes DNS dans
  le tunnel et exige une hausse du compteur de réception du pair après la
  poignée de main.
- Pour AmneziaWG, les compteurs d’émission et de réception doivent progresser.
  Le moteur vérifie aussi l’accès HTTPS à l’API. En cas d’échec, une réponse
  valide du résolveur DNS du VPN peut confirmer le passage du trafic. Les
  deux sondes utilisent l’interface du tunnel.

Le mode automatique mémorise le dernier protocole qui a fonctionné sur ce
réseau et ce nœud. Il recommence par WireGuard direct si le réseau change ou reste
indéterminé, si le nœud change ou après 24 h. Les reconnexions réussies
ne repoussent pas cette échéance.

Le protocole mémorisé est seulement essayé en premier. S’il échoue, les
autres étapes suivent dans l’ordre habituel : WireGuard direct, AmneziaWG,
puis Furtif. Un succès de WireGuard direct efface la mémoire. Un succès
d’une autre étape la remplace sans repousser l’échéance. Si toutes les
étapes échouent, la mémoire reste inchangée.

Dès que l’API est joignable, le client peut inscrire un nouvel appareil sur
le nœud choisi ou compléter les profils d’un appareil déjà inscrit sur son
nœud actuel. Les profils WireGuard et AmneziaWG ont des clés distinctes et
occupent une seule place dans le quota. Le client conserve ces profils et
les entrées furtives du profil WireGuard actif dans le stockage protégé.
Le profil AmneziaWG lie l’appareil à son nœud : lors d’un changement de
serveur, le client le rend de lui-même avant de déplacer l’appareil, sans
intervention de l’utilisateur.

### État disponible après un arrêt du service

| Protocole | État disponible au redémarrage | Reprise |
| --- | --- | --- |
| WireGuard | Le service perd son cache mémoire. Le client peut conserver l’activation dans le stockage protégé. | L’interface peut réutiliser l’activation si elle correspond au compte, à l’appareil, à la clé locale et au nœud choisis. |
| AmneziaWG | Le client conserve le profil préparé dans le stockage protégé. | Le service peut aussi relire le profil d’une connexion précédente pour reprendre une protection AmneziaWG conservée. |
| OpenVPN | Le cache de connexion est perdu. L’identité locale peut subsister. | Une nouvelle activation doit être obtenue auprès de l’API. |
| Furtif | Le stockage protégé par DPAPI conserve l’activation WireGuard et les entrées associées au compte et à l’appareil. | L’interface peut réessayer les entrées encore valides pour cette activation, dans l’ordre initial, même si l’API est inaccessible. |

En mode furtif, la protection persistante reste celle de WireGuard.
Chaque connexion repart de la première entrée dans l’ordre reçu de l’API
(nœud puis relais), même si le relais a fonctionné la fois précédente. Pour
chaque entrée, le client essaie REALITY sur RAW puis sur XHTTP si disponible.
L’interface renouvelle les entrées à partir de `refresh_after` en utilisant
le tunnel lorsqu’il est ouvert. Elle cesse de les essayer à `valid_until`.
Un changement de nœud exige des entrées pour la nouvelle activation.

Pour AmneziaWG, le service vérifie que la protection conservée appartient
à l’utilisateur Windows actuel. Il valide à nouveau le profil et exige
que l’identité locale corresponde au compte et à la clé publique mémorisés.
La reprise doit ensuite réussir la négociation et la sonde réseau. Si le
profil est absent, illisible ou incompatible, la reprise locale est indisponible.

Une déconnexion explicite réussie vide le cache de reprise du service et
libère la protection. Les profils préparés peuvent rester enregistrés pour
la prochaine connexion demandée par l’utilisateur. Le retrait du profil
AmneziaWG suivi d’une réinitialisation locale réussie efface ce profil et
son identité.

## Descripteurs de sécurité WFP

Deux descripteurs, protégés contre l’héritage, n’accordent l’écriture qu’à
SYSTEM et aux administrateurs élevés. Le fournisseur, le sous-calque et tous
les filtres appliqués utilisent le descripteur de gestion, illisible pour les
autres comptes. Seul le filtre d’intention ajoute la lecture pour tous les
comptes, afin que l’interface non élevée lise l’intention conservée.

Jusqu’à la version 1.3.1, le fournisseur et le sous-calque recevaient eux
aussi la lecture pour tous, et leur création laisse intact un objet existant.
Avant chaque installation, hors transaction comme WFP l’exige, le moteur
réapplique donc la DACL de gestion à ceux qui existent déjà
(`RefreshManagementDescriptors`). Un échec n’installe rien et conserve la
politique en place.

## Tunnel fractionné

Le tunnel fractionné agit par adresses IP, IPv4 ou IPv6, par nom de
domaine et, en exclusion, par application (voir ci-dessous). Il est désactivé
par défaut. Chaque plage
est revalidée à la frontière privilégiée (`split_tunnel_policy.h`) : 16
plages au plus, bits d’hôte nuls. Boucle locale, multidiffusion, plages
réservées et route par défaut sont refusées.

- **Exclusion** : tout passe par le VPN, sauf les plages listées.
  - WireGuard reçoit `AllowedIPs` = moitiés `/1` moins les plages exclues.
  - OpenVPN reçoit une route `net_gateway` par plage exclue, sur la passerelle
    physique relevée à la connexion. La reconnexion la met à jour.
    OpenVPN ignore les routes poussées par le serveur, en exclusion comme en
    inclusion : elles ramèneraient une plage exclue dans le VPN, ou y feraient
    entrer une plage absente de la liste. La passerelle poussée reste acceptée.
    Le sous-réseau de l’interface vient encore du serveur : il entoure toujours
    l’adresse validée à l’activation, et la connexion est refusée si ce
    sous-réseau atteint des adresses publiques. Des adresses privées autour de
    l’adresse VPN peuvent donc encore entrer dans le VPN : en inclusion, hors de
    la liste ; en exclusion, dans une plage exclue qui contient l’adresse VPN,
    surtout en IPv6 (par exemple `fc00::/7`).
- **Inclusion** : seules les plages listées passent par le VPN, moins
  l’adresse du serveur VPN. OpenVPN ignore alors un `redirect-gateway` poussé.
  Tant que le tunnel est établi, les plages listées sont bloquées hors du
  tunnel avec ou sans kill switch :
  - si le serveur ne fournit pas d’IPv6, une plage IPv6 incluse n’a aucune
    route dans le tunnel : elle est injoignable, jamais envoyée en clair. Les
    deux moteurs joignent ces plages à leur réponse de connexion sous le code
    stable `split_tunnel_ranges_unrouted` (`SplitTunnelUnroutedPrefixes`), et
    l’interface affiche un avis après la connexion ;
  - l’adresse du serveur, retirée des routes pour éviter une boucle, n’est
    joignable en clair que par le moteur. Si elle provient d’un DNS local
    falsifié qui la fait pointer vers une adresse listée (TunnelCrack
    « ServerIP »), le trafic des applications vers cette adresse échoue au
    lieu de fuir.

  Sans kill switch, une coupure ou une reconnexion retire cette politique :
  les plages listées peuvent alors sortir hors du VPN jusqu’au retour du
  tunnel. Avec **IPv4 uniquement**, elles restent bloquées après une coupure
  et pendant les tentatives de reconnexion, tant que le moteur fonctionne. Si
  une connexion échoue ou est annulée sans nouvelle tentative prévue,
  l’interface retire aussi ce blocage. Les adresses des domaines listés n’ont
  aucun filtre hors du tunnel sans kill switch, même tunnel établi (voir
  « Domaines »).

  Une fois connecté en inclusion, l’interface et l’infobulle de l’icône
  affichent « Protection partielle » au lieu de « Protégé ». « Trafic bloqué »
  ne change pas : l’interface ne sait pas si le blocage est partiel. Devant le
  tunnel d’un autre compte Windows, elle affiche seulement « VPN connecté » :
  elle n’en connaît pas les réglages.
- **Réseau local** (exclusion seulement) : liste fixe de plages non routables
  (RFC 1918, link-local, ULA et multidiffusion locale), jamais « le
  sous-réseau annoncé ». Un réseau hostile ne peut donc pas élargir
  l’exception (TunnelCrack LocalNet). Désactivé, l’accès est bloqué même sans
  kill switch, sauf pour une plage locale ajoutée explicitement aux
  exclusions. DHCP et la découverte de voisins IPv6 restent autorisés (0xF).
- **DNS** : les serveurs DNS du VPN restent toujours routés dans le tunnel.
  Un blocage des ports 53 et 853 hors tunnel prime sur toutes les
  exceptions, même sans kill switch ni protection DNS.

Côté WFP, les exceptions sont des filtres de la session dynamique, en deux
plages de poids :
- poids 0xE : blocage du DNS, du réseau local quand son accès est désactivé
  et, en inclusion avec ou sans kill switch, des plages protégées ;
- poids 0xD : autorisation des plages exclues ou du trafic hors inclusion.

Ces plages se situent sous les autorisations moteur et interface VPN (0xF), et
au-dessus des blocages de base (poids automatique), persistants avec le kill
switch, dynamiques sans. Les règles d’adresse sont reproduites aux couches
`IPFORWARD` (voir « Trafic transféré »).

Avec le kill switch, les exceptions restent actives pendant la préparation et
la reconnexion : comportement de Mullvad et PIA. En inclusion, les plages
listées restent bloquées hors tunnel. Après un crash ou un redémarrage, seule
la base persistante subsiste : tout est bloqué, exceptions comprises, jusqu’au
réarmement.

Tant que le tunnel fractionné est actif :
- WireGuard ne reçoit jamais de `/0` : son pare-feu interne bloquerait les
  exceptions depuis son propre sous-calque.
- OpenVPN ne reçoit ni `block-local` ni `block-ipv6`, pour la même raison.
  La politique du service reste alors la seule protection.

### Domaines

Un domaine couvre aussi ses sous-domaines (`example.com` couvre
`www.example.com`). 16 domaines au plus par mode, sous forme canonique : ASCII
en minuscules, noms internationalisés en `xn--`, au moins deux étiquettes.
Le client utilise ICU fourni par Windows pour normaliser et valider les
étiquettes internationalisées (UTS #46, traitement non transitionnel).
Deux écritures canoniquement équivalentes forment une seule règle.
Si une règle d’inclusion enregistrée est illisible ou si une liste ne
tient plus dans les limites, le client conserve la valeur enregistrée,
désactive le tunnel fractionné et signale l’erreur. Une ancienne étiquette
`xn--` non valide doit être saisie à nouveau depuis son nom Unicode.
Les noms à usage local (`localhost`, `.local`, `.invalid`, `.arpa`, `.onion`)
sont refusés, dans l’interface comme à la frontière privilégiée.

Aucun pilote n’est nécessaire ; tout se fait dans le runtime privilégié
(`split_tunnel_domains.cpp`) :
- Une règle NRPT volatile, `FuzeVPNSplitDomainV1-<pid>-<création>`, envoie
  les requêtes du client DNS de Windows pour ces domaines vers un résolveur
  du runtime sur `127.65.43.21:53` (UDP et TCP). Le port est lié en exclusif
  avant l’écriture de la règle : un autre processus ne peut pas recevoir ces
  noms. La règle rejoint les règles de stratégie de groupe si elles existent,
  comme celles d’OpenVPN.
- Les sockets du résolveur sont ouverts avec `WSA_FLAG_OVERLAPPED`. Le
  résolveur peut répondre pendant que le fil d’écoute attend la requête
  suivante. L’arrêt annule les opérations en attente afin que la déconnexion
  aboutisse. Lorsque la politique par domaine est active, l’exception au
  blocage DNS de boucle locale d’OpenVPN se limite au résolveur FuzeVPN à
  `127.65.43.21:53`.
- Le résolveur transmet la question aux serveurs DNS du VPN, par le tunnel,
  avec un identifiant aléatoire. Seules les adresses (A, AAAA, indications
  des enregistrements HTTPS/SVCB) du nom demandé ou de sa chaîne CNAME sont
  retenues, 32 au plus par réponse et 1 024 par connexion.
- Chaque socket vers un DNS du VPN est lié à l’interface du tunnel. Le kill
  switch autorise en effet le DNS du moteur sur toutes les interfaces : sans ce
  lien, une question posée après la perte du tunnel partirait en clair par la
  carte physique. Un socket lié n’a plus de route ; l’application reçoit
  SERVFAIL. Une réponse reçue après un détachement est rejetée. OpenVPN
  détache aussi le résolveur dès que le tunnel se ferme, avant le délai de
  reconnexion.
- Avant de rendre la réponse, il installe pour chaque adresse :
  - **Exclusion** : un filtre WFP d’autorisation (poids 0xD) et une route
    d’hôte par la passerelle physique, ou en lien direct si l’adresse est sur
    le réseau local. Les serveurs DNS du VPN restent dans le tunnel.
  - **Inclusion** : un blocage hors tunnel avec le kill switch (poids 0xE),
    une route d’hôte sur l’adaptateur VPN et, pour WireGuard, l’adresse
    ajoutée aux `AllowedIPs` du pair sans remplacer les autres. Le serveur VPN,
    les adresses locales et link-local n’entrent jamais dans le tunnel. Sans
    IPv6 dans le tunnel, aucune réponse AAAA n’est donnée pour ces noms.
- Si une adresse incluse ne peut pas être installée, la réponse est un échec
  (SERVFAIL) : l’application ne la reçoit pas. Une exclusion qui échoue
  laisse seulement l’adresse dans le VPN.
- Les adresses apprises restent jusqu’à la déconnexion explicite, y compris
  pendant les reconnexions : une connexion ouverte d’après une réponse en
  cache garde son chemin. Elles sont réappliquées au nouvel adaptateur, et
  les routes d’exclusion suivent un changement de passerelle physique.
- Déconnexion : règle, routes et filtres sont retirés et le cache DNS vidé.
  Après un crash, le runtime suivant supprime la règle et les routes d’un
  propriétaire disparu (journal volatile ci-dessous). Un redémarrage de
  Windows efface la règle.

Le journal natif consigne les étapes d’attachement du résolveur, d’écriture de
la règle NRPT et d’arrêt. Les noms de domaine et le contenu des requêtes DNS
sont exclus du journal.

Limites :
- Le routage reste par adresse IP : un site hébergé sur la même adresse qu’un
  domaine de la liste (même hébergeur ou CDN) suit la même règle.
- Un navigateur réglé sur un DNS sécurisé personnalisé (DoH) ne passe pas par
  le client DNS de Windows : la règle ne s’applique pas à lui.
- Une connexion ouverte avant l’ajout du domaine garde son chemin jusqu’à sa
  fermeture.
- La résolution se fait par le DNS du VPN : un domaine exclu peut recevoir une
  adresse de CDN proche du serveur VPN plutôt que de l’utilisateur.
- Pendant une reconnexion, les noms de la liste reçoivent SERVFAIL. En
  inclusion sans kill switch, une connexion existante vers une adresse
  incluse peut sortir hors VPN jusqu’au retour du tunnel, comme pour les
  plages.
- À valider sur machine virtuelle : prise en compte d’un serveur NRPT de
  boucle locale par le client DNS, comportement avec le kill switch,
  reconnexions WireGuard et OpenVPN, changement de réseau.

### Applications

En mode exclusion seulement, l’utilisateur peut choisir jusqu’à 16
programmes dont le trafic sort hors du VPN, avec l’adresse IP réelle. Les
programmes qu’ils lancent suivent la même règle. Windows ne permet pas de le
faire sans pilote noyau, et Artifact Signing ne signe pas de pilote :
FuzeVPN utilise donc, sans le modifier, le pilote de tunnel fractionné de
Mullvad 1.3.1.0 (`mullvad-split-tunnel.sys`), signé par Mullvad et par
Microsoft (Windows Hardware Compatibility Publisher). Le contrôleur est
`split_tunnel_driver.h` ; le paquet, partagé avec l’installeur,
`split_tunnel_driver_package.h`.

- **Liste** (`split_tunnel_apps.h`, vérifiée dans l’interface et à la
  frontière privilégiée) : chemins locaux absolus d’au plus 1 024 caractères.
  Une entrée invalide refuse toute la liste. Sont refusés les chemins
  relatifs, UNC ou de périphérique, les flux de données alternatifs, les
  jokers et les noms que Windows réécrirait (point ou espace final). Sont
  aussi refusés, par nom de fichier, les exécutables qui feraient sortir le
  système ou FuzeVPN du tunnel : `svchost.exe`, `services.exe`, `lsass.exe`,
  `csrss.exe`, `wininit.exe`, `winlogon.exe`, `smss.exe`, `explorer.exe`
  (tout ce que l’utilisateur lance en hériterait) et ceux de FuzeVPN.
- **Résolution** : à chaque connexion, le service convertit les chemins en
  chemins de périphérique NT, liens suivis (`split_tunnel_resolve.h`). Un
  programme absent, sur un partage réseau ou non résolu dans le délai est
  ignoré.
- **Chargement** : le pilote n’est jamais installé par son INF. Le service
  crée son propre service noyau à la demande, `FuzeVPNSplitTunnel`, qui
  pointe vers `split-tunnel\<version>\mullvad-split-tunnel.sys` dans le
  dossier d’installation. Il ne le démarre que si l’empreinte SHA-256 du
  fichier est celle compilée dans le service. Le pilote reste chargé tant
  que des applications sont exclues, puis il est réinitialisé et déchargé.
  Une mise à jour qui change de version installe le nouveau fichier à côté
  de l’ancien, jamais par-dessus un fichier chargé.
- **Disponibilité** : la version portable ne propose pas la fonction. Le
  pilote n’admet qu’une instance par machine : si un autre logiciel l’a
  installé (même arrêté) ou chargé, FuzeVPN n’y touche pas. La fonction est alors désactivée et l’interface nomme le produit à
  désinstaller (8 au plus). Un pilote en attente de redémarrage ou un
  fichier manquant la désactivent aussi, avec un message dédié.
- **Priorité de l’application** : le pilote place ses filtres dans le
  sous-calque WFP de FuzeVPN. Pour les seules applications exclues, ils
  l’emportent sur le kill switch, le blocage DNS (ports 53 et 853) et le
  blocage du réseau local. L’interface rappelle que ce trafic n’est protégé
  ni par le VPN ni par le kill switch. Le pilote ouvre sa propre session
  WFP : il n’est jamais appelé pendant une transaction de FuzeVPN.
- **Kill switch** : avec le kill switch, les applications exclues contournent
  le blocage dès la préparation de la connexion et pendant les
  reconnexions. Une adresse de documentation (RFC 5737) tient lieu
  d’adresse du tunnel jusqu’à son arrivée. Tant que le tunnel manque, leurs
  nouvelles résolutions de noms échouent pourtant : le client DNS de
  Windows reste soumis au blocage (voir **DNS**). Seuls les noms en cache,
  les connexions ouvertes et un DNS propre à l’application (DoH)
  fonctionnent. Sans kill switch, l’exclusion commence une fois le tunnel
  établi. Après un redémarrage de Windows, le pilote n’est pas chargé : la
  base persistante bloque aussi les applications exclues jusqu’au
  réarmement. Après un crash du service, en revanche, le pilote reste
  chargé et engagé : les applications exclues contournent la base
  persistante jusqu’au redémarrage du service, qui le réinitialise d’abord,
  ou jusqu’au redémarrage de Windows.
- **Réseau** : le pilote reçoit les adresses du tunnel et celles de
  l’interface Internet (meilleure route par défaut hors tunnel). Elles lui
  sont renvoyées 500 ms après un changement d’adresse ou de route. Pour une
  famille présente dans le tunnel mais sans adresse Internet (IPv6 du VPN
  sur un réseau IPv4 seulement), le pilote bloque ce trafic des
  applications exclues dans le tunnel et elles se replient sur l’autre
  famille. Sans aucune adresse Internet, le pilote reste désengagé. En mode
  **IPv4 uniquement**, aucune adresse IPv6 n’est transmise.
- **Processus** : le service transmet au pilote la liste des processus.
  Un parent n’est retenu que s’il figure dans cette liste et a été créé
  avant son enfant, comme le fait le client de Mullvad : un identifiant
  recyclé ne doit pas faire sortir du tunnel un processus étranger. Un
  processus listé mais déjà terminé est transmis sans image, pour que le
  pilote efface le lien des enfants qu’il a lancés entre-temps.
  Retirer une application efface d’abord la configuration du pilote, pour
  que les processus qu’elle a lancés ne restent pas exclus.
- **Programmes lancés** : tout programme qu’une application exclue lance est
  exclu aussi, par exemple un navigateur ouvert depuis un lien dans une
  messagerie ; l’interface le signale. C’est pourquoi l’Explorateur, les
  invites de commandes et terminaux (`cmd.exe`, PowerShell, Windows
  Terminal, `conhost.exe`) et les programmes de FuzeVPN ne peuvent pas être
  exclus : tout ce qu’on y lance, FuzeVPN compris, sortirait du tunnel.
- **DNS** : le client DNS de Windows, un service `svchost.exe`, reste dans
  le tunnel. Les noms qu’il résout pour une application exclue passent donc
  par le DNS du VPN. Une application qui résout elle-même (DoH d’un
  navigateur, par exemple) le fait hors tunnel.
- **État des exclusions** — Une exclusion impossible ne fait pas échouer
  la connexion. Les applications résolues peuvent rester hors tunnel
  même si une autre exclusion échoue. La connexion, la reprise et le
  contrôle du tunnel indiquent l’état effectif dans `splitTunnelAppsState`
  (`applied`, `partial`, `unavailable` ou `unknown`). Le drapeau historique
  `splitTunnelAppsUnavailable` signale aussi les trois derniers états
  à la connexion. Si une adresse manque, le pilote reste en attente et
  peut reprendre les exclusions à son retour. Si le minuteur ou le suivi
  du réseau échoue deux fois, le service libère le pilote et affiche un
  avis. Les codes du contrôleur ne contiennent jamais de chemin.
- **Reconnexion** — Le service résout à nouveau les chemins des
  applications. L’interface conserve les avis d’exclusion et de plages
  non routées après la reprise. Le contrôle périodique du tunnel actualise
  l’avis d’exclusion si l’état du pilote change.
- **Arrêt** : déconnexion, désactivation et maintenance réinitialisent puis
  déchargent le pilote avant de retirer les filtres de FuzeVPN. Au
  démarrage, le service réinitialise d’abord un pilote resté engagé par un
  processus FuzeVPN disparu, puis reconstruit la politique. Si un autre
  processus tient encore ce pilote, la politique est reconstruite autour de
  lui : le sous-calque de FuzeVPN reste en place au lieu de faire échouer le
  démarrage.
- **Pilote bloqué** : si la réinitialisation échoue, le pilote reste chargé
  avec ses filtres jusqu’au redémarrage de Windows ; le décharger
  provoquerait un arrêt du système. La clé volatile
  `HKLM\SOFTWARE\FuzeVPN\PendingSplitTunnelRestart` le signale et la
  fonction reste indisponible jusque-là. Le sous-calque et le fournisseur
  WFP de FuzeVPN, que ses filtres occupent encore, restent en place ; le
  reste de la politique est retiré normalement. Ce cas rare (en général
  après un redémarrage du moteur de filtrage de Windows) n’est pas
  neutre : le suivi des processus du pilote est arrêté mais ses filtres
  restent actifs. De nouvelles connexions peuvent rester bloquées, et un
  processus qui reprend l’identifiant d’une application exclue disparue
  passe hors tunnel. Il faut redémarrer Windows.

Limites :
- L’exclusion porte sur le programme et ce qu’il lance : le trafic qu’il
  confie à un processus existant (service Windows, programme de mise à jour
  séparé) suit la règle de ce processus.
- Vérifié sur machine virtuelle x64, avec les paquets DevTest non signés
  (Windows 11 25H2 et le MSI, Insider et l’EXE, Tiny11 et la version
  portable) : chargement et déchargement du pilote ; WireGuard, OpenVPN et
  Furtif ; IPv4 uniquement avec OpenVPN ; contournement du kill switch
  tunnel coupé, puis reprise de WireGuard ; redémarrage de Windows avec le
  kill switch ; arrêt brutal du processus privilégié ; désinstallation EXE
  et MSI ; conflit avec un produit dont le pilote est installé mais arrêté ;
  version portable.
- À valider sur machine virtuelle : changement de réseau, reconnexion
  OpenVPN, conflit avec un pilote étranger démarré, échec de
  réinitialisation du pilote, relance du service signé après un plantage
  (les paquets DevTest passent par le broker de développement), ARM64.

### Routes et adaptateur OpenVPN

La règle NRPT qu’OpenVPN crée pour le DNS du VPN est une clé volatile, comme
celle des domaines : après une coupure de courant, Windows redémarre sans elle.
Si seul le moteur plante, elle reste jusqu’au démarrage suivant du moteur, qui
la supprime.

Le client ignore un proxy poussé par le serveur (`dhcp-option PROXY_*`) et ne
modifie jamais le proxy du compte Windows.

Les routes qu’OpenVPN crée hors du tunnel (serveur, exclusions) et
l’adaptateur DCO qu’il tient sont notés dans une clé volatile,
`HKLM\SOFTWARE\FuzeVPN\OpenVpnNetworkState`, par processus propriétaire. Un
redémarrage de Windows l’efface en même temps que cet état.
- Au démarrage du runtime, les routes d’un propriétaire disparu sont
  supprimées, tuple exact par tuple exact.
- Un adaptateur DCO qui garde des adresses ou des routes est normalement
  ignoré, car un autre VPN peut l’utiliser. Il est récupéré seulement si tous
  ceux qui l’ont tenu sont des processus FuzeVPN disparus, et pendant que nous
  détenons son handle exclusif. Sans cela, un crash du service empêchait toute
  connexion OpenVPN jusqu’au redémarrage de Windows.
- Limite connue : quand une interface tombe, Windows supprime ces routes
  pendant la connexion. OpenVPN ne les recrée qu’à sa propre reconnexion,
  après son keepalive (environ 3 minutes). Relancer la session dès le retour
  du réseau bloquait le moteur DCO dans un appel noyau ; ce n’est donc pas
  fait.

Le trafic exclu sort avec l’adresse IP réelle.

## Validation

Le test `split_tunnel_dns` couvre sans réseau la politique des domaines et
l’analyse DNS du résolveur : formes canoniques et noms réservés, questions
et réponses malformées, pointeurs de compression, chaînes CNAME,
indications HTTPS et choix des adresses orientables. Le test
`split_tunnel_sockets` ouvre en boucle locale des sockets créés comme ceux du
résolveur et vérifie qu’une réponse part pendant qu’un autre fil attend la
question suivante, et que l’arrêt met fin aux attentes en cours : des sockets
ouverts sans `WSA_FLAG_OVERLAPPED` laissaient le résolveur sans réponse et
empêchaient la déconnexion d’aboutir. Les règles NRPT, routes et filtres réels
du résolveur relèvent de la validation en machine virtuelle.

Le test `split_tunnel_driver` couvre sans pilote la validation des chemins,
le format binaire des requêtes, la détection des conflits et l’enchaînement
du contrôleur (chargement, reconfiguration, réinitialisation, pilote
bloqué). Dans `network_filters`, le scénario des applications exclues suit
la politique avec un pilote simulé : engagement après la validation des
filtres, suivi du tunnel, changement d’adresse, désactivation, kill switch
désactivé et échec de réinitialisation. La sonde
`fuzevpn-split-tunnel-probe.exe` (cible `fuzevpn_split_tunnel_probe`, absente
des paquets) sert à la qualification : `status` est en lecture seule ;
`engage <luid|0> <secondes> <C:\app.exe>...` et `reset` chargent le pilote et
se lancent uniquement sur une machine virtuelle.

Sur la version DevTest 1.4.4 déjà essayée sur Insider, l’inclusion et
l’exclusion de domaines ont fonctionné avec WireGuard. Les essais OpenVPN ont
confirmé le blocage DNS de boucle locale dans les deux modes et le nettoyage
à la déconnexion. La correction OpenVPN et le mode **IPv4 uniquement** sont
encore à vérifier sur une machine virtuelle double pile. Pour **IPv4
uniquement**, couvrir les trois protocoles et le mode furtif, avec et sans
kill switch, et vérifier l’accès IPv4, le blocage IPv6 pendant une reconnexion
et le retour de l’IPv6 après **Déconnecter**.

Les tests `network_filters`, `native_security` et `runtime_network_recovery`
utilisent des adaptateurs Windows simulés. Ils couvrent la persistance après
perte de tous les handles, le retrait des exceptions UI/tunnel, la restauration
du propriétaire, les échecs de transaction, la maintenance et les conditions
de récupération administrateur. `network_filters` couvre aussi le trafic
transféré, le confinement au tunnel sans kill switch et sa disparition au
plantage ou avec son interface (supprimée, lien coupé durablement, coupure
brève, état illisible, échec puis reprise du retrait), le retrait au
démarrage d’une ancienne politique sans kill switch, les plages incluses
jamais envoyées en clair, la portée des exceptions par application, les
adresses transmises après une extension refusée et le descripteur lisible par
tous limité au filtre d’intention, y compris sur un fournisseur et un
sous-calque hérités de 1.3.1, le propriétaire durable seulement après
l’établissement du tunnel (bloc restauré sans propriétaire sinon), le
transport limité aux points de terminaison déclarés, les services DHCP et DNS
de l’hôte sur ses seules interfaces internes et les filtres de démarrage du
trafic transféré, refus compris. La détection réelle de la suppression d’un
adaptateur WireGuardNT et de la coupure du lien ovpn-dco reste à confirmer en
machine virtuelle.
Le modèle de filtrage de ce test combine les conditions d’un même champ par
OU et celles de champs différents par ET, comme WFP. Une validation en machine virtuelle reste
nécessaire pour mesurer les paquets réels au démarrage Windows, à l’arrêt de
BFE et lors des transitions entre fournisseurs WFP. Les documents Microsoft
décrivent différemment le chargement des filtres persistants d’un fournisseur
sans nom de service : [Object Management](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)
et [FWPM_FILTER0](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0).
Les règles de démarrage demandées par le code et les tests simulés ne suffisent
donc pas à certifier l’absence de fuite pendant ces transitions système.

Les tests `network_filters` et `runtime_absent_channel` couvrent aussi
l’interface ouverte sans moteur : intention lue présente avec son protocole,
son kill switch et son compte, absente, ou inconnue lorsqu’elle est illisible
ou endommagée ; réponses d’état correspondantes ; déconnexion transmise avec
démarrage du moteur, locale sans intention, refusée pour un autre compte. La
lecture réelle par l’interface non élevée repose sur le droit de lecture
accordé à tous les comptes sur le seul filtre d’intention. Un processus non
élevé ouvre bien le moteur de filtrage et obtient une absence confirmée quand
aucune intention n’existe, alors que les filtres des autres produits lui sont
refusés. La lecture d’une intention existante par un compte standard reste à
confirmer en machine virtuelle ; en cas de refus, l’interface affiche un état
inconnu et **Déconnecter** reste transmis au moteur.
