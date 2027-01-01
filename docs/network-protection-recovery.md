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

Si le moteur de filtrage de Windows (BFE) redémarre alors que le moteur
FuzeVPN tourne encore, les sessions WFP de celui-ci sont perdues, mais pas les
filtres persistants. **Déconnecter** les retire par une nouvelle session. Un
arrêt interne (mise à jour, extinction du service) qui trouve un blocage
conservé incomplet le réinstalle au lieu d’attendre qu’il se vérifie. Tant que
BFE ne répond pas, les deux opérations échouent et le blocage est conservé.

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
service ou de la poignée de main ; OpenVPN ne démarre plus son moteur après la
préparation du pilote, ou interrompt ce démarrage et son attente de 25 s. Ils
nettoient la tentative comme un échec, conservent la protection préparée et
renvoient `connection_cancelled`. Une annulation qui arrive avant que le moteur
ait commencé la connexion n’interrompt rien : l’interface la renvoie, au moins
une fois par seconde, jusqu’à ce qu’elle prenne ou que la connexion se termine.
Un moteur plus ancien répond toujours qu’il n’a rien annulé, et l’annulation
prend alors effet au retour de l’appel en cours. Le moteur d’une copie portable
a le même canal, réservé à l’interface qui l’a lancé. Si cette interface
disparaît, fermée de force par exemple, il interrompt lui-même la connexion en
cours, conserve la protection préparée et s’arrête. L’arrêt du service, ou celui
de Windows, interrompt de la même façon la connexion en cours : la protection
préparée est conservée et le service continue d’annoncer sa progression.
L’annulation n’attend pas la réponse d’une simple lecture auprès de l’API
(session, abonnement, appareils, serveurs) ni celle d’un accès Furtif : arrivée
plus tard, elle ne relance rien. Elle attend en revanche une demande qui
inscrit, retire ou déplace un appareil, pour ne perdre aucun appareil créé.
L’interface affiche « Déconnexion en cours » jusque-là et n’annonce « Non
protégé » qu’après avoir relu l’absence des deux tunnels et des deux
protections. Après une telle demande, FuzeVPN ne se connecte ni ne se
reconnecte plus de lui-même jusqu’à la prochaine connexion demandée par
l’utilisateur ou au prochain lancement.

La reprise automatique ne retire jamais la protection. Tant qu’une protection
est conservée sans moteur privilégié, elle n’en démarre pas : elle attend que
l’interface en observe un. Une lecture restée sans réponse, par exemple pendant
le démarrage du service, ne change rien à cette attente, et un blocage trouvé
seulement par une lecture suivante est repris de même. Sans protection
conservée (kill switch désactivé), elle redémarre le service installé, sans
invite d’élévation dans le cas normal ; une copie portable attend une nouvelle
connexion demandée par l’utilisateur, pour que Windows n’affiche jamais d’invite
d’élévation inattendue.

Un cycle compte cinq tentatives, espacées de 3 à 48 secondes. Les changements de
réseau le relancent au plus cinq fois par interruption ; plusieurs signaux reçus
avant l’essai qu’ils ont avancé comptent pour une seule relance. Tant que le
kill switch bloque le trafic, une tentative suit ensuite toutes les 90
secondes : il bloque aussi les sondes avec lesquelles Windows constate le retour
d’Internet, et ce signal peut donc manquer. Ces tentatives s’arrêtent si le
compte ou l’appareil est refusé et que seule une action de l’utilisateur peut y
répondre, ou si aucune configuration de reprise n’existe, ni dans le service ni
sur le PC. Sans kill switch, la reprise s’arrête après son cycle, et un retour
du réseau peut encore la relancer. Une seule tentative suit encore quand le mode
furtif attend cinq minutes avant de redemander ses accès : le cycle, plus court,
n’a pas pu les demander. Une fenêtre ouverte après la perte du tunnel ne la
connaît pas : sans kill switch, rien n’en reste sur le PC, et elle attend une
demande de l’utilisateur, sauf connexion au démarrage.

Sous le kill switch, **Déconnecter** reste proposé pendant tout ce temps. Sans
lui, plus rien n’est à déconnecter entre deux essais : la fenêtre et la zone de
notification proposent **Annuler** à côté de **Connexion rapide**, aussi
longtemps que FuzeVPN peut encore se connecter de lui-même, connexion au
démarrage comprise. **Annuler** vaut **Déconnecter** : plus rien ne se connecte
sans une demande de l’utilisateur, et le moteur du tunnel perdu, qui pourrait le
rétablir de lui-même, est arrêté aussi, tant qu’aucun autre ne l’a remplacé. Si
ce tunnel revient avant, la fenêtre l’affiche.

Au réveil du PC après une veille classique, le tunnel est relancé une fois.
Windows envoie un second signal quand une personne revient, parfois des heures
plus tard : il ne relance qu’un tunnel arrêté ou une reprise en attente, jamais
un tunnel qui fonctionne. En veille moderne, le tunnel est d’abord vérifié
([Réveil du PC](#réveil-du-pc)).

Quand une tentative échoue pour une raison qui demande un geste de
l’utilisateur, le message le dit, avec ou sans kill switch : autre VPN actif,
composant réseau encore en préparation, ancien tunnel que Windows n’a pas fini
de supprimer, nom de tunnel « FuzeVPN » déjà utilisé par un autre programme,
fichier manquant, service indisponible, copie portable à déplacer ou à quitter,
carte réseau ou certificat OpenVPN, redémarrage requis, domaines du tunnel
fractionné non appliqués (port DNS déjà pris et service « Client DNS » arrêté
compris), IPv4 indisponible pour WireGuard, par exemple. Un serveur qui ne
répond pas ne laisse d’ordinaire que la phrase générale. Le rythme des
tentatives ne change pas.

La reprise n’attend pas que le compte soit vérifié : si l’API ne répond pas
depuis l’ouverture de FuzeVPN, le service reprend son tunnel, ou l’interface
utilise l’activation enregistrée. Sans l’un ni l’autre, et si le trafic n’est
pas bloqué, la tentative vérifie d’abord la session enregistrée. Sous blocage,
quand le service n’a plus de configuration de reprise et que le compte est déjà
vérifié, la tentative passe par une connexion complète, sans lever la
protection.

Avec **Connexion au démarrage**, la connexion part aussitôt si une activation
est enregistrée sur le PC, même sans réseau ni API ; sinon elle attend que le
compte soit vérifié. Si le premier cas échoue, la reprise automatique prend la
suite comme après une coupure, avec ou sans kill switch : le VPN se connecte
donc quand le réseau arrive plus tard. Sous le blocage que cet essai a préparé,
elle vérifie le compte auprès de l’API quand aucun serveur ne répond à
l’activation. Quand **Reconnexion automatique** est désactivée, cet essai reste
le seul.

Si FuzeVPN s’ouvre sous un blocage conservé, par exemple après un redémarrage
de Windows, **Connexion au démarrage** se connecte sans jamais lever la
protection. Avec la reconnexion automatique, ses essais peuvent alors vérifier
le compte auprès de l’API, par l’exception de la phase préparée, même après un
**Réessayer** qui a échoué. Sans elle, un seul essai est fait, dès qu’un service
répond : l’option demande une connexion à l’ouverture, pas une reprise
continue. S’il échoue, le trafic reste bloqué et **Réessayer** reste proposé.
Quand **Connexion au démarrage** est désactivée, rien n’est envoyé sans la
reconnexion automatique.

Sous « Trafic bloqué », la fenêtre et la zone de notification proposent
**Réessayer** à côté de **Déconnecter**, y compris entre deux essais de la
reprise automatique. Le bouton est absent quand seul un autre geste, proposé
par le message affiché, peut résoudre le problème (nouvelle identité,
renouvellement du profil OpenVPN, PC retiré du compte).

Une nouvelle tentative demandée par l’utilisateur garde elle aussi la
protection en place. Si l’interface a été ouverte pendant le blocage, elle
essaie d’abord l’activation enregistrée sur le PC, sans l’API. S’il n’y en a
pas, elle vérifie la session enregistrée auprès de l’API, par l’exception de la
phase préparée, puis se connecte. Elle la vérifie aussi quand aucun serveur ne
répond à cette activation, comme la **Connexion au démarrage**, mais sans
attendre l’API plus de 10 secondes : une clé ou une adresse de serveur changée
est alors relue puis essayée, et un abonnement terminé, un PC retiré du compte
ou une session expirée est signalé. Si l’API ne répond pas, l’activation est
gardée pour l’essai suivant. Sans blocage, une connexion demandée ou une reprise
automatique la vérifie de la même façon.

Si une connexion demandée pendant une coupure échoue, la reprise automatique
continue, vers le serveur demandé et avec le protocole choisi, même quand il
remplace AmneziaWG sous le blocage. Il en va de même d’un serveur choisi dans la
liste pendant la reprise : les tentatives suivantes s’y connectent, jamais au
serveur précédent. La reprise s’arrête après **Déconnecter**, une annulation ou
un refus que seul l’utilisateur peut lever. Quand elle rejoue la configuration
que le service a gardée et qu’aucun serveur n’y répond, un compte déjà vérifié
est relu de la même façon, et les essais suivants partent de l’activation
enregistrée sur le PC, qui a pu être renouvelée depuis. S’il n’y en a pas pour
le serveur visé, la même tentative en demande une à l’API.

La politique que laisse un tunnel perdu ne laisse passer que lui, pas même les
requêtes de l’interface, avec ou sans kill switch. Un tunnel WireGuard,
AmneziaWG ou Furtif dont le serveur ne répond plus garde en plus son interface,
vers laquelle Windows dirige encore ces requêtes. Quand la tentative a besoin de
l’API, elle arrête donc d’abord ce tunnel, puis repasse à la phase préparée,
avant de renouveler la session, d’interroger le compte, de demander si le mode
furtif est disponible ou de rendre un profil AmneziaWG qui retient le PC sur
l’ancien serveur. Ni le kill switch ni le blocage d’**IPv4 uniquement** ne sont
levés. Sans l’un ni l’autre, la politique du tunnel disparaît avec lui, comme à
chaque nouvelle connexion. Si le tunnel ne s’arrête pas, le trafic reste bloqué,
la fenêtre le dit et l’essai suivant l’arrête de nouveau.

La clé d’un profil AmneziaWG rendu est remplacée. Une fois ce profil rendu, un
échec de la suite n’arrête pas la reprise vers le serveur demandé, et revenir à
l’ancien serveur demande une connexion complète.

Avec OpenVPN, la tentative vers un autre serveur demande d’abord à l’API d’y
déplacer l’appareil, ce qui peut durer. C’est aussi le cas d’une connexion
demandée par l’utilisateur pendant une coupure : la reprise attend derrière elle
de la même façon. La reprise n’essaie rien d’autre pendant
ce temps : la connexion suit d’elle-même la fin du déplacement, et le message
affiché reste le sien. Si l’API abandonne un déplacement commencé, la reprise
repart vers le serveur où elle situe l’appareil. Si c’est la connexion suivante
qui échoue, la reprise repart vers le serveur choisi. Si la session du compte
expire pendant le déplacement, ou pendant une connexion avec le kill switch,
plus rien ne se reconnecte et le blocage reste : une notification Windows le dit
et demande de se connecter de nouveau au compte. Sans blocage, elle dit
seulement que la connexion a échoué.

Après une interruption que la reprise automatique ne suit pas, par exemple parce
qu’elle est désactivée, le moteur peut rétablir le tunnel de lui-même.
L’interface relit donc l’état du tunnel toutes les 12 secondes, sans rien
demander d’autre au moteur, et affiche de nouveau la connexion quand il est
revenu. Une interface ouverte après la perte du tunnel le fait aussi, tant que
la politique de ce tunnel bloque encore le trafic ; avec la reconnexion
automatique, elle le rétablit elle-même, avec ou sans kill switch. Dès que le
tunnel est revenu, elle vérifie le compte qu’elle n’avait pas pu joindre et
charge la liste des serveurs. Quand il n’est pas revenu, elle relit aussi la
protection qu’il a laissée. Si celle-ci a disparu, parce que le service s’est
arrêté, que l’interface du tunnel n’existe plus ou qu’un administrateur l’a
levée, service arrêté ou non, l’interface cesse d’annoncer un blocage et dit que
la connexion s’est interrompue. Une lecture sans réponse ne change rien. Quand
le service n’a rien répondu à la fin d’une tentative ou à l’ouverture de la
fenêtre, l’interface dit que l’état ne peut pas être confirmé et le relit au même
rythme, jusqu’à ce qu’il réponde. La fin d’un tunnel dont la déconnexion a été
demandée, et dont seule la réponse s’est perdue, n’est pas une interruption. Une
connexion demandée ensuite avec un autre protocole arrête d’abord le moteur
OpenVPN resté en marche, sans lever la protection déjà préparée. Le service le
fait lui-même avant tout tunnel WireGuard, furtif ou AmneziaWG, car une
interface ouverte après la perte du tunnel ne sait pas que ce moteur tourne
encore. S’il ne s’arrête pas, la connexion échoue avec `tunnel_active` et rien
ne démarre à côté de lui. À l’inverse, le service refuse OpenVPN avec
`tunnel_active` tant qu’un moteur AmneziaWG tourne. L’interface arrête alors ce
moteur, sans lever le kill switch ni le blocage d’**IPv4 uniquement**, puis
renouvelle sa demande une fois.

Une session qui revient ainsi d’elle-même n’installe sa politique que par-dessus
la sienne, ou quand il n’y en a plus. Elle ne remplace ni celle d’un autre
protocole, ni celle qu’une connexion plus récente a préparée avec le kill
switch ou le blocage IPv6 : elle échoue alors et s’arrête.

Un serveur WireGuard refuse une négociation datée d’avant la dernière qu’il a
acceptée de la même clé. Le moteur AmneziaWG livré applique la même règle.
L’interface retient donc l’heure du PC tant qu’un tunnel WireGuard, furtif ou
AmneziaWG est actif, et l’enregistre à la connexion puis au plus toutes les
30 minutes. AmneziaWG, qui a sa propre clé, a sa propre heure, oubliée quand
cette clé est remplacée. Si le serveur ne répond plus à la négociation et
que l’heure a reculé d’au moins deux minutes, le message le dit et propose de
vérifier l’heure de Windows ou de choisir un autre emplacement. La durée réelle
du refus reste à mesurer avec un serveur.

Dans l’état « Trafic bloqué », choisir un serveur dans **Emplacements** propose
de s’y connecter. Une fois confirmée, la connexion se fait sans retirer la
protection, et la page **Connexion** en montre le résultat ; si elle échoue, le
trafic reste bloqué. La reprise automatique vise alors toujours le dernier
serveur choisi, même après la fermeture et la réouverture de l’interface : la
configuration que le moteur garde en mémoire ne sert que si elle mène à ce
serveur. Un essai vers un autre serveur que le dernier confirmé la rend
incertaine : l’interface l’enregistre avec les emplacements récents, et la
reprise fait une connexion complète jusqu’à la prochaine connexion confirmée. Si
cet enregistrement échoue, celui d’une connexion confirmée compris, choisir le
serveur que la liste enregistrée donne encore pour celui du moteur est refusé
lui aussi, pour ne pas faire croire que le moteur y mène. Si le serveur choisi
est complet ou n’est plus proposé, le trafic reste bloqué et la reprise s’arrête
jusqu’à un autre choix. Devant le VPN d’un autre compte Windows, le choix est
seulement enregistré pour la prochaine connexion.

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
  pendant l’arrêt ou après son échec, ferme immédiatement ; il n’est pris
  en compte qu’à partir d’une seconde après le premier, pour qu’un double-clic
  ou une touche maintenue ne ferme jamais sans arrêt confirmé. La protection
  alors conservée est signalée à la prochaine ouverture, comme décrit
  ci-dessous ; la fenêtre de confirmation prévient que le kill switch peut
  continuer à bloquer Internet après la fermeture. **Annuler** laisse
  l’application ouverte ; un arrêt déjà demandé se termine quand même.
- Fermeture de session ou arrêt de Windows : une copie portable (ou de mode
  inconnu) dont le VPN est engagé effectue la même déconnexion explicite, sous
  une raison de blocage d’arrêt, à la réception de `WM_ENDSESSION` confirmant
  la fin de session (accusé attendu 3 s, nettoyage borné à 20 s). Rien n’est
  fait à `WM_QUERYENDSESSION` : si l’arrêt est annulé, le VPN et son kill
  switch restent en place. Si l’arrêt est annulé plus tard, la déconnexion a
  déjà eu lieu ; elle est refaite à la fin de session suivante. Rien ne se
  reconnecte tout seul : l’interface relit toutes les 3 s si Windows arrête
  encore la session (`SM_SHUTTINGDOWN`) et, sinon, une seule notification
  annonce « VPN déconnecté » et « VPN : non protégé ». Elle n’est pas envoyée
  si les notifications sont désactivées, si l’utilisateur avait lui-même
  demandé cet arrêt ou s’il a relancé le VPN entre-temps. Une copie
  installée laisse le VPN à son service. Le moteur portable et son assistant
  élevé se placent après l’interface dans l’ordre d’arrêt de Windows
  (`shutdown_order.h`) : Windows ne doit les fermer qu’une fois ce nettoyage
  terminé. « Mode inconnu » veut dire « mode illisible » : sa lecture échoue ou
  reste sans réponse pendant une seconde.
- Installation d’un autre logiciel qui demande à FuzeVPN de se fermer
  (gestionnaire de redémarrage de Windows) : la session continue, donc la
  demande est refusée. L’interface, le VPN et ses protections restent en place.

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
- Le service installé peut avoir restauré lui-même, à son démarrage, une
  protection laissée active : celle d’une copie portable interrompue, ou la
  sienne après un redémarrage de Windows ou du service. Il ne retient pas
  quelle copie l’avait armée. Il la cède à la copie portable du même compte
  Windows (ou de n’importe quel compte si elle n’appartient à personne) tant
  qu’aucune commande ne l’a utilisée depuis ce démarrage et que les deux
  tunnels sont confirmés arrêtés. Windows continue de l’appliquer pendant le
  relais ; le moteur portable la restaure, puis **Déconnecter** la retire.
- Une demande de relais reçue pendant la vérification du pilote ovpn-dco, que
  le service fait à chaque démarrage, attend la fin de cette vérification :
  rien n’est cédé avant. Si elle dure plus de huit secondes, rien n’est cédé et
  la copie portable demande de réessayer.
- Dans les autres cas, le service garde le VPN et la copie portable dit
  pourquoi. Si un autre compte Windows l’utilise ou garde sa protection, elle
  indique que le VPN est utilisé par une autre session Windows : seul ce
  compte, ou un administrateur, peut le libérer. Sinon (tunnel actif, ou
  protection armée ou reprise depuis le démarrage du service), elle demande de
  la quitter et de choisir **Déconnecter** dans la version installée.
- Le service installé est démarré par l’interface elle-même, sans invite
  d’élévation : son ACL accorde aux utilisateurs le droit de le démarrer,
  mais ni de l’arrêter ni de le reconfigurer. L’installeur la pose, et la
  validation de chaque installation ou mise à niveau la réapplique. Le
  service refuse lui-même de tourner pendant une maintenance, depuis une
  installation non protégée ou lorsqu’un autre moteur détient le verrou
  machine. L’invite d’élévation ne reste nécessaire que si ce démarrage
  direct est impossible (service absent, désactivé ou ACL sans ce droit),
  ainsi que pour une copie portable ou de développement.
- Pendant un relais vers une copie portable ouverte dans une autre session
  Windows, l’interface installée ne démarre pas le service et ne demande
  aucune élévation, qui ne pourrait pas aboutir. Elle indique que le VPN est
  utilisé par une autre session. Elle reconnaît ce relais au canal que le
  moteur portable publie dans la clé de registre protégée du service.
- Un service que Windows démarre pendant qu’une copie portable tourne (son
  démarrage différé, par exemple) s’arrête sans erreur, pour que Windows ne le
  relance pas en boucle. L’assistant portable le démarre à la fin du moteur
  portable. Si cet assistant est tué, le service revient au prochain démarrage
  de Windows ou à la prochaine connexion demandée dans la version installée.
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
compte Windows qui n’a plus de session, mais seulement si un autre compte
utilise réellement le PC, c’est-à-dire si sa session est active :

- 30 s après la fermeture de la dernière session du compte propriétaire, si la
  session d’un autre compte est active à ce moment.
- Environ 5 s après qu’un autre compte a ouvert sa session, l’a retrouvée
  (changement d’utilisateur, Bureau à distance) ou l’a déverrouillée, alors que
  le propriétaire n’a aucune session.
- Environ 5 s après le démarrage du service, si un autre compte avait ouvert sa
  session avant lui (par exemple après un redémarrage).
- Environ 5 s après la sortie de veille, si la session d’un autre compte est
  active à ce moment (la veille avait pu interrompre le délai de 30 s).

Tant que personne d’autre n’utilise le PC, la fermeture de session du
propriétaire ne libère rien : le VPN et la protection restent en place. Windows
ferme en effet les sessions au début d’un arrêt, puis peut travailler longtemps
(mises à jour, machines virtuelles) avant de prévenir le service. Un arrêt ou un
redémarrage, même long, une mise en veille, une hibernation ou un démarrage
rapide (Fast Startup) ne déclenchent donc jamais cette libération : au réveil
sur l’écran d’ouverture de session, la protection est toujours là. Une session
laissée ouverte par un autre compte, mais inactive, ne suffit pas non plus.

Sans kill switch, un tunnel tombé ne laisse ni connexion ni blocage : il n’y a
plus rien à réserver, même si la session du propriétaire reste ouverte.

- Une tentative de connexion ou de reconnexion qui échoue rend le moteur dès
  qu’il ne reste ni tunnel, ni protection.
- Si rien n’est tenté (reconnexion automatique désactivée), le moteur est
  proposé aux autres comptes une fois que la fenêtre de l’un d’eux a constaté,
  pendant une minute, l’absence de tunnel, de protection et de demande du
  propriétaire. L’offre tient ensuite sans limite de temps. Elle cesse à la
  première demande du propriétaire, ou si une lecture ou une demande d’un autre
  compte constate de nouveau un tunnel ou une protection ; l’état est toujours
  revérifié au moment de la connexion. Lire cet état ne change rien : seule une
  connexion demandée par un autre compte arrête ce qui reste du moteur et prend
  la place. Une déconnexion demandée par un autre compte reste refusée.

Une protection encore active n’est jamais proposée ainsi.

Le propriétaire est le compte sous lequel l’interface tourne. Si elle a été
lancée avec les identifiants d’un autre compte (« Exécuter en tant qu’autre
utilisateur », ou un administrateur dont on a saisi le mot de passe), ce compte
n’a pas de session à lui : le service retient alors aussi le compte de la
session Windows où l’interface est affichée. Le propriétaire compte comme
présent tant que l’une ou l’autre de ces sessions est ouverte. Ce second compte
n’obtient aucun droit sur le moteur ; il est inscrit dans l’intention persistée
avec le propriétaire, pour qu’un redémarrage ne retire pas la protection de la
personne qui l’a demandée. Windows ne donne ce compte qu’au service : le moteur
d’une copie portable retient celui dont le bureau affiche l’interface, car le
service installé peut ensuite restaurer la protection. S’il ne peut pas le lire,
seul le propriétaire est retenu.

Le propriétaire ne devient durable qu’une fois son tunnel établi. L’intention
persistée d’une tentative de connexion (préparation avec le kill switch) ne
nomme aucun compte ; la promotion au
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
  administrateur n’est pas nécessaire. Une connexion **sans** kill switch laisse
  ce blocage en place pendant sa tentative, avec les seules exceptions dont elle
  a besoin (transport VPN, interface vers l’API). C’est vrai de tous les
  protocoles, avec ou sans **IPv4 uniquement**. L’établissement de son tunnel
  le remplace, sans intervalle, par les réglages du compte qui se connecte ;
  avec AmneziaWG, seulement une fois le serveur vérifié à travers le tunnel. Si
  la tentative échoue avant, le blocage reste, toujours sans propriétaire.

Une ancienne version (1.3.1 ou antérieure) lit comme endommagée une intention
qu’elle ne connaît pas : celle d’une tentative de connexion, mais aussi celle
d’un tunnel établi en AmneziaWG ou avec **IPv4 uniquement**. Si une telle
version est lancée alors que cette intention est encore conservée, son moteur
refuse de démarrer et le blocage reste en place. Relancer une version récente
(1.4.6 ou ultérieure) suffit : elle relit l’intention, et **Déconnecter** la
retire. À défaut, utiliser la récupération administrateur. Il en va de même,
jusqu’à la version 1.5.1, d’une intention qui retient aussi le compte de la
session : une version plus récente, la copie portable qui l’a écrite par exemple,
la relit.

Dans tous les autres cas, une interface élevée ne peut pas arrêter le moteur
d’un autre compte par une simple déconnexion. Seule la récupération explicite
le permet : l’action « libération administrateur » de l’interface relance
`fuzevpn_windows.exe --fuzevpn-release-runtime` élevé (invite UAC rattachée à
la fenêtre FuzeVPN), qui appelle la méthode de service `broker.releaseRuntime`.
Le service ne l’accorde qu’à un jeton élevé de BUILTIN\Administrators ; il
déconnecte alors les deux protocoles et retire le moteur et le kill switch
persistant de l’autre compte. Elle n’existe pas en mode portable.

Pendant ce temps, la fenêtre des autres comptes relit l’état toutes les
4 secondes. Une lecture sans réponse, par exemple pendant un redémarrage du
service, ne change pas le propriétaire connu. Cette fenêtre ne reprend jamais
le VPN de l’autre compte, même une fois qu’il l’a libéré.

Le service dit à chaque compte qu’un tunnel est actif, sans dire à qui il est :
seul l’état de la protection le dit (`ownedByAnotherUser`). La fenêtre lit donc
cet état avec chaque tunnel qu’elle trouve, puis de nouveau quand un tunnel n’a
plus de protection : il vient de finir. Quand on demande une connexion, si
l’état dit que le VPN est à un autre compte et que la lecture suivante reste
sans réponse, il reste à cet autre compte. Le tunnel d’un autre compte n’a ici
ni serveur ni durée, même en furtif, dont cette fenêtre garde une configuration.
Il met fin à tout ce qui était prévu : reconnexion, connexion au démarrage,
reprise après un changement de serveur. Une notification ne l’annonce jamais
comme la connexion de la personne, ni sa fin comme une coupure : elle répond à
une connexion demandée ici, dit que le VPN de cette fenêtre s’est interrompu, ou
que le kill switch de l’autre compte bloque.

La fenêtre du compte dont un administrateur vient de libérer le VPN ne le
reprend pas non plus d’elle-même, avec ou sans kill switch : un autre compte se
sert peut-être du PC. Il en va de même quand le mot de passe donné à Windows est
celui de ce compte. Le service retient ce compte et donne à lui seul, avec
l’état de la protection, un nombre qui désigne cette libération
(`administratorRelease`, zéro s’il n’en connaît aucune). Tant que ce compte ne
l’a pas lu, le service refuse ses demandes de connexion avec
`connection_cancelled` : une tentative commencée avant la libération s’arrête
là. Sans kill switch, une tentative qui échoue ne laisse aucun propriétaire
jusqu’à la suivante : le service se souvient alors du compte qui l’a faite, et
une libération demandée à ce moment vaut pour lui. Il l’oublie dès que ce compte
se déconnecte ou qu’un compte commence une connexion. La fenêtre qui le lit
abandonne la reprise automatique, tentative prévue ou en cours comprise, dit que
la connexion s’est interrompue, aussi par une notification de Windows, et attend
que la personne se connecte. Chaque connexion demandée lit d’abord ce nombre :
une libération survenue juste avant un arrêt, ou alors que rien n’était
connecté, n’est pas prise ensuite pour la fin de la nouvelle connexion. Une
fenêtre qui la trouve à sa toute première lecture n’en connaît pas la date : la
connexion au démarrage a lieu.

Un service arrêté ou relancé depuis ne sait plus rien de cette libération. La
fenêtre la reconnaît alors à la disparition du kill switch, qui survit au
service et qu’elle n’a pas levé. Sans kill switch, dans ce seul cas, elle ne
peut pas la distinguer d’une coupure ordinaire.

## Mise à jour intégrée

L’application recherche une nouvelle version à l’ouverture, puis toutes les
24 heures. Une recherche qui échoue est refaite toutes les 30 minutes, sauf
pendant un blocage par le kill switch ou une opération VPN. Une version déjà
proposée, un téléchargement ou une installation en cours ne sont jamais
dérangés.

La mise à jour proposée par l’application lève le kill switch avant de lancer
l’installateur ou l’assistant portable : après la vérification de la
publication et du téléchargement signé, elle effectue une déconnexion
explicite (tunnel arrêté, protections retirées, absence des deux tunnels et
des deux protections relue) et ne lance l’installation qu’ensuite. Jusqu’à la
prochaine connexion VPN, le trafic passe donc sans protection VPN. La fenêtre
de confirmation de l’installation le dit. Si l’arrêt échoue, la mise à jour
n’est pas lancée et le blocage est conservé. Elle n’est pas lancée non plus
quand l’état du VPN ne peut pas être lu ou quand le VPN appartient à une autre
session Windows ; l’application en donne la raison. Une mise à jour ne se
télécharge pas tant que le kill switch bloque le trafic : l’interface ne joint
alors que l’API. L’application désactive le bouton et demande de reconnecter ou
de déconnecter le VPN. Si la mise à jour est
abandonnée, la reconnexion automatique qu’elle avait suspendue est rétablie,
sauf si l’utilisateur a arrêté le VPN entre-temps, si la session a changé ou si
la reconnexion automatique est désactivée. L’arrêt a vidé la configuration de
reprise du service : le VPN revient alors par une connexion complète.

Un paquet de mise à jour n’est accepté que si son éditeur correspond aux
binaires FuzeVPN en cours d’exécution (nom, clé publique de la racine,
identité Artifact Signing) et si son statut de révocation est connu ; hors
ligne, la mise à jour est refusée, et l’utilisateur la relance une fois
connecté.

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
ultérieure. Elle retire aussi les adaptateurs ovpn-dco marqués par FuzeVPN et
le pilote qu’ils utilisaient, sauf si un autre adaptateur ovpn-dco ou un autre
produit OpenVPN est présent ; elle renvoie 3010 si ce retrait demande un
redémarrage. Un adaptateur sans cette marque est conservé avec son pilote : il
vient d’un autre VPN, ou de FuzeVPN 1.3.1 ou antérieur.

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
   $assistant = 'C:\Program Files\FuzeVPN\fuzevpn-runtime.exe'
   (Start-Process -FilePath $assistant -ArgumentList '--fuzevpn-recover-network' -Wait -PassThru).ExitCode
   ```

   La seconde ligne affiche le code de résultat décrit ci-dessous.
   L’assistant n’a pas de console et n’affiche rien lui-même : lancé
   directement avec `&`, il rendrait la main aussitôt, sans code de résultat.

   Adapter le chemin à l’assistant disponible. Si l’ancienne copie a été
   supprimée et que le réseau est bloqué, une distribution signée peut être
   apportée depuis un autre appareil. Il n’est pas nécessaire de remettre
   l’ancienne interface à son emplacement d’origine. Une copie de développement
   non signée est refusée par cette commande.

La commande vérifie l’élévation, la signature du fichier épinglé, l’exclusivité
du moteur et l’absence de tunnel, processus, carte active ou règle résiduelle
inconnue. Elle valide la signature avec le magasin de confiance local, sans
requête réseau. Elle n’arrête aucun processus ou service elle-même. Elle
supprime les règles DNS (NRPT) qu’un moteur FuzeVPN disparu a laissées, celle
des domaines comprise ; la désinstallation complète le fait aussi. Celles d’un
moteur encore actif restent. Si un moteur est actif ou si Windows ne permet pas
d’établir son état, elle conserve le blocage et renvoie une erreur.
Le code `0` signifie que la récupération a réussi ; `5` indique un refus
d’accès ou de validation ; `170` indique qu’une ressource est encore occupée.
Les règles des autres produits ne sont pas supprimées.

Après un code `170`, fermer FuzeVPN et les autres VPN, puis recommencer. S’il
revient, redémarrer Windows et relancer la commande avant tout VPN : le
redémarrage efface les tunnels et les règles temporaires. Une règle DNS
`OpenVPNDNSRouting…`, sans marque FuzeVPN, continue de bloquer : elle vient d’un
autre client OpenVPN, ou d’une très ancienne version de FuzeVPN. La supprimer
seulement après avoir vérifié qu’aucun autre VPN ne l’utilise.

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
- En tunnel complet, OpenVPN bloque aussi tout le trafic hors du tunnel dans
  son propre sous-calque (`block-local`), dès la pose des routes. Une
  autorisation du service n’y a pas d’effet : OpenVPN autorise donc lui-même
  le client DHCP de Windows, le serveur DHCP des réseaux virtuels internes et
  la découverte de voisins. Les règles du service les limitent ensuite.
- Les protections DNS et WebRTC sélectives sont englobées : tout ce qu’elles
  bloquaient hors du tunnel l’est désormais. Elles n’installent plus de filtre
  propre : activer ou couper ces deux réglages ne change rien, et leur texte le
  dit.

Sans kill switch et sans le mode **IPv4 uniquement** :

- la préparation d’une connexion n’installe rien : le trafic sort sans VPN
  pendant la connexion et la reconnexion. AmneziaWG fait exception : il
  confine déjà le trafic pendant sa tentative, une minute au plus ;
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
  l’API sans dépendre d’une préparation. Un tunnel WireGuard, AmneziaWG ou
  Furtif dont le serveur ne répond plus garde au contraire son interface : le
  trafic reste bloqué jusqu’à **Déconnecter** ou jusqu’à la connexion
  suivante, et la fenêtre le dit ;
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
Sans kill switch et tant qu’aucun tunnel n’est établi (connexion, coupure,
reconnexion, échec), rien d’autre n’est bloqué, sauf les plages de la liste
d’inclusion : l’IPv4, le DNS et le réseau local restent joignables, quel que
soit le protocole. Un blocage de kill switch déjà en place, laissé par un autre
compte, reste entier (voir « Poste partagé »).
**Déconnecter** retire le filtre. Les destinations accessibles uniquement en
IPv6 deviennent injoignables.

WireGuard choisit un point de terminaison et des DNS IPv4 parmi ceux du profil
et signale leur absence. En mode furtif, seule l’adresse IPv4 de chaque entrée
est essayée. OpenVPN et AmneziaWG utilisent déjà l’IPv4 pour le
transport et les DNS. OpenVPN ne pose alors ni adresse ni route IPv6 dans le
tunnel. Il fait de même, sans ce réglage, quand Windows ne donne pas d’IPv6 à
son adaptateur (valeur de registre `DisabledComponents`, par exemple) : la
connexion se fait en IPv4 et le service bloque l’IPv6 hors du tunnel.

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
  sont transférées que par le tunnel, le reste par la carte physique. Les
  adresses apprises des domaines suivent les mêmes règles ; celles d’un
  domaine inclus ne sont bloquées hors du tunnel qu’avec le kill switch, comme
  pour l’hôte.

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
  deux services s’ils y écoutaient. IPv6 (DHCPv6 serveur) n’est pas ouvert.
  WireGuard direct ne fait pas exception, même avec le kill switch : il reçoit
  les deux moitiés `/1` de chaque route par défaut, et jamais `/0`, qui
  armerait son propre pare-feu, que ces autorisations ne peuvent pas lever. La
  politique du service est alors la seule barrière. C’est possible parce que
  l’exception DNS du moteur vise son compte, et pas seulement le chemin de son
  exécutable (`kEngineDnsPermitsBoundToAccount`). À valider en VM ;
- le passage effectif de la NAT WinNAT/ICS par les couches `IPFORWARD` doit
  être confirmé en machine virtuelle, comme les autres transitions système.

## Exceptions par application

- Moteur privilégié, résolution d’amorçage : DNS sortant vers le port 53
  (UDP, repli TCP), vers tout résolveur puisqu’ils suivent les cartes réseau.
  Seule exception du moteur dans la base persistante. Elle exige aussi le compte
  du moteur : SYSTEM, ou un administrateur élevé pour la copie portable, soit
  les comptes qui peuvent déjà modifier la politique. Un compte ordinaire qui
  lance lui-même `fuzevpn-service.exe` n’en profite pas. Chaque socket est lié à
  la carte qui porte le résolveur, sauf pour un résolveur local du PC
  (127.0.0.0/8 ou `::1` : filtre DNS, proxy DNS chiffré, agent d’entreprise),
  que Windows refuse de joindre depuis une carte physique. Le kill switch
  préparé bloque aussi les questions que ce programme transmet : si le PC n’a
  pas d’autre serveur DNS, le moteur réutilise alors la dernière adresse connue
  de l’API ou du serveur WireGuard, et apprend celle de l’API juste avant
  d’armer la protection (1,5 s au plus : les autres demandes attendent pendant
  ce temps). Cette mémoire ne survit pas au moteur. Limites, avec un
  résolveur local comme seul DNS : après un redémarrage qui a restauré le
  blocage, l’API reste injoignable jusqu’à la connexion du VPN ou jusqu’à
  **Déconnecter** ; un serveur WireGuard désigné par un nom encore jamais résolu
  ne peut pas l’être une fois le kill switch préparé. La recherche de l’adresse
  de l’API, de 6 s au plus quand les serveurs DNS restent muets, se fait à côté
  des autres demandes : **Déconnecter** ne l’attend pas. Elle ne pose plus
  aucune question si le tunnel change entre-temps.
- DHCP (v4 et v6) : `svchost.exe` et l’identité du service Client DHCP
  (`NT SERVICE\Dhcp`), que Windows place dans le jeton de ce service. Un autre
  service ou un programme lancé dans `svchost.exe` ne peut pas s’en servir.
  Le serveur n’est pas limité : un renouvellement peut lui être adressé
  directement.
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
  n’épingle que son port, à toute adresse mais pour le seul compte du moteur,
  jusqu’à ce que le moteur remplace les points de terminaison par les adresses
  résolues
  (`ApplyNetworkProtectionEngineEndpoints`, qui ne reconstruit que la session
  dynamique de la politique active, dans la même phase, candidat d’abord : un
  échec garde la session précédente et toutes ses exceptions). Le moteur
  WireGuard l’appelle dès sa résolution, avant le premier candidat
  (`ConnectTunnel`) ; s’il échoue, la connexion échoue sans démarrer de
  tunnel et la politique préparée reste en place. Ces liaisons vivent en
  mémoire du service. La conservation des profils de reprise dépend du
  protocole, comme indiqué ci-dessous. Tant
  qu’aucune demande de connexion d’un protocole n’a atteint sa préparation
  dans le processus, son transport garde l’ancienne autorisation (tout UDP),
  réservée au compte du moteur.
  Aucune connexion TCP entrante, aucun autre port TCP, aucun ICMP.
- En mode **Furtif**, WireGuardNT envoie ses datagrammes à Xray sur
  `127.0.0.1`. Le relais ne sert que l’adresse `127.0.0.1` et le port local
  du pilote, que le service lui indique, et ignore les autres programmes du
  PC. Le service déclare l’adresse IP et le port TCP de l’entrée choisie pour
  cette tentative (`DeclareStealthTransport`). L’exception WFP
  correspondante est réservée à `fuzevpn-amneziawg.exe` et vit dans la session
  dynamique. Xray lie chacune de ses connexions TCP à une interface physique,
  choisie avant le démarrage du tunnel puis à chaque nouvelle connexion : la
  meilleure route vers l’entrée, sans compter les cartes de FuzeVPN. Le tunnel
  survit ainsi à un changement de réseau. Ce choix ne crée aucune route
  d’exclusion pour les autres applications. Pour un tunnel complet, le service
  donne à WireGuardNT les deux moitiés `/1` de chaque route par défaut. Cela
  préserve la couverture de la route `/0` sans activer le pare-feu interne de
  WireGuard qui bloquerait la connexion TCP de Xray. Le service FuzeVPN gère le
  coupe-circuit avec WFP.
- En tunnel complet comme en tunnel fractionné, chaque moteur pose une route
  d’hôte (`/32` ou `/128`) vers chaque serveur DNS du VPN, sur l’adaptateur du
  tunnel. Sans elle, un réseau local dont la plage contient cette adresse
  recevrait les questions DNS, que le confinement bloque : le VPN resterait
  connecté, sans résolution de noms.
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
  Le moteur interroge aussi le résolveur DNS du VPN : une réponse valide
  confirme le passage du trafic. Il ne vérifie l’accès HTTPS à l’API qu’après
  une réponse inutilisable. Les deux sondes utilisent l’interface du tunnel.
  La connexion n’est confirmée que si le trafic passe encore quatre secondes
  ou plus après la préparation de l’adaptateur : un réseau filtré peut laisser
  un tunnel démarrer puis le couper en quelques secondes, et le mode
  automatique doit alors passer au mode furtif.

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
intervention de l’utilisateur. Quand aucun serveur ne répond à une activation
conservée et que l’API est joignable, le client relit sa configuration et ne
recommence la connexion que si elle a changé.

Un tunnel WireGuard, AmneziaWG ou Furtif devenu muet garde son interface, qui
reçoit aussi les requêtes de FuzeVPN. Avant de joindre l’API, le client le fait
donc arrêter, même quand une tentative interrompue avait déjà préparé la
protection ou quand la fenêtre a été rouverte entre-temps. La protection reste
en place.

Un signal de réseau reçu pendant une tentative automatique est gardé jusqu’à la
fin de celle-ci. S’il s’agissait de la dernière, les tentatives reprennent, dans
la même limite que pour les autres signaux.

### Réveil du PC

Après une veille classique, l’interface relance le tunnel au réveil. Un PC en
veille moderne (S0) y entre chaque fois que son écran s’éteint, souvent sans
couper le tunnel. L’interface demande alors à Windows de lui signaler la fin de
cette veille et vérifie d’abord que le tunnel reçoit encore des données,
pendant 15 secondes au maximum. Un tunnel qui répond n’est pas touché ; un
tunnel muet est relancé, sans attendre que le moteur constate la perte (environ
3 minutes pour OpenVPN). WireGuard direct se rétablit seul et n’est relancé que
si le service le déclare arrêté. Si le trafic est bloqué, les tentatives
reprennent aussitôt. À vérifier sur un PC en veille moderne.

### État disponible après un arrêt du service

| Protocole | État disponible au redémarrage | Reprise |
| --- | --- | --- |
| WireGuard | Le service perd son cache mémoire. Le client peut conserver l’activation dans le stockage protégé. | La reprise automatique réutilise l’activation, sans l’API ni retrait du kill switch, si elle correspond au compte, à l’appareil, à la clé locale et au nœud de l’appareil. |
| AmneziaWG | Le client conserve le profil préparé dans le stockage protégé. | Le service peut aussi relire le profil d’une connexion précédente pour reprendre une protection AmneziaWG conservée. |
| OpenVPN | Le cache de connexion est perdu. L’identité locale peut subsister. | Une nouvelle activation doit être obtenue auprès de l’API. La reprise automatique la demande, sans lever la protection, dès que le compte est vérifié. Dans une fenêtre ouverte pendant le blocage, il ne l’est pas encore : la nouvelle tentative demandée par l’utilisateur, **Connexion au démarrage** ou l’essai qui suit le choix d’un autre serveur le vérifient d’abord. |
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

Une reprise depuis le cache ou le profil enregistré transmet toujours les
réglages de protection du moment : kill switch, DNS, WebRTC, IPv4 uniquement
et tunnel fractionné. Ils ont pu changer entre deux essais. Le moteur les
applique à la place de ceux de la connexion précédente. AmneziaWG n’a pas
de tunnel fractionné : s’il a été activé depuis la connexion, la reprise est
refusée avec le même message qu’une connexion. Les essais suivants reprennent
le tunnel dès que ce réglage est de nouveau désactivé.

Ces réglages et le protocole ne se modifient que si l’interface sait qu’aucun
tunnel ne tourne. Ils restent verrouillés tant que le service n’a pas répondu à
la première lecture d’état, ou que l’état du VPN ne peut pas être vérifié : un
tunnel lancé avant la fermeture de la fenêtre peut encore tourner avec les
anciens réglages. Pour un tunnel trouvé actif, revenu de lui-même ou repris
depuis le cache, l’interface compare aussi le kill switch déclaré par le
service au réglage affiché. S’ils diffèrent, elle le signale et propose de
reconnecter le VPN. Si un tel tunnel, sans kill switch, se coupe, le message
prévient que le trafic n’est plus protégé.

Quand Windows ne peut plus déchiffrer l’identité OpenVPN locale, ou qu’elle est
abîmée, réessayer ne sert à rien : l’interface propose « Renouveler le profil »
et les reconnexions automatiques s’arrêtent. Le renouvellement prépare une
nouvelle clé à côté de l’ancienne, qu’elle ne remplace qu’une fois le tunnel
connecté. Un échec de lecture passager laisse réessayer sans rien remplacer.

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
    Windows route aussi vers l’interface tout le sous-réseau de l’adresse VPN
    reçue du serveur : en exclusion comme en inclusion, la connexion est
    refusée si ce sous-réseau atteint des adresses publiques.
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
  l’adresse du serveur VPN.
  Tant que le tunnel est établi, les plages listées sont bloquées hors du
  tunnel avec ou sans kill switch :
  - si le serveur ne fournit pas d’IPv6, ou si Windows n’en donne pas à
    l’adaptateur OpenVPN, une plage IPv6 incluse n’a aucune route dans le
    tunnel : elle est injoignable, jamais envoyée en clair. Les deux moteurs
    joignent ces plages à leur réponse de connexion sous le code stable
    `split_tunnel_ranges_unrouted` (`SplitTunnelUnroutedPrefixes`), et
    l’interface affiche un avis après la connexion. Tant que ce tunnel est
    actif, l’état lu du service répète la liste dans
    `splitTunnelUnroutedRanges`, vide si toutes les plages ont une route :
    l’interface affiche donc l’avis juste quand elle retrouve un tunnel déjà
    actif ou quand la réponse de connexion s’est perdue. La liste n’est jamais
    transmise à un autre compte Windows. Un service plus ancien ne la donne
    pas : l’interface déduit alors l’avis du profil utilisé ou de
    l’emplacement de l’appareil. Sans certitude (par exemple un ancien profil
    IPv4 sur un emplacement qui propose l’IPv6), elle n’affiche rien ;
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
  « Domaines ») ; les réglages l’indiquent sous la liste.

  Une fois connecté en inclusion, l’interface et l’infobulle de l’icône
  affichent « Protection partielle » au lieu de « Protégé ». « Trafic bloqué »
  ne change pas : l’interface ne sait pas si le blocage est partiel, ou total
  après un plantage ou un redémarrage. Ses messages et ses notifications disent
  donc seulement que le kill switch reste actif, jamais qu’Internet ou tout le
  trafic est bloqué. Devant le tunnel d’un
  autre compte Windows, elle affiche seulement « VPN connecté » : elle n’en
  connaît pas les réglages.
- **Réseau local** (exclusion seulement) : liste fixe de plages non routables
  (RFC 1918, link-local, ULA et multidiffusion locale), jamais « le
  sous-réseau annoncé ». Un réseau hostile ne peut donc pas élargir
  l’exception (TunnelCrack LocalNet). Désactivé, l’accès est bloqué tant que
  le tunnel est établi, même sans kill switch, et aussi hors tunnel avec le
  kill switch, sauf pour une plage locale ajoutée explicitement aux
  exclusions. DHCP et la découverte de voisins IPv6 restent autorisés (0xF).
- **DNS** : les serveurs DNS du VPN restent toujours routés dans le tunnel.
  Un blocage des ports 53 et 853 hors tunnel prime sur toutes les
  exceptions, même sans kill switch ni protection DNS. Sans kill switch, il
  ne vaut que tant que le tunnel est établi. Le DNS chiffré par HTTPS utilise le
  port 443, comme tout site : là, seul le service Client DNS de Windows
  (`NT SERVICE\Dnscache`) est bloqué hors tunnel, en TCP comme en UDP (HTTP/3).
  Un serveur DNS chiffré réglé sur une carte réseau ne reçoit donc rien hors du
  VPN, sauf s’il écoute sur un autre port. Une application qui a son propre DNS
  chiffré suit les mêmes règles que son trafic.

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
- OpenVPN ne reçoit ni `block-local` ni `block-ipv6`, pour la même raison, et
  ignore dans les deux modes un `redirect-gateway` ou un `redirect-private`
  poussé, qui peut porter `block-local`. La politique du service reste alors la
  seule protection, DNS mis à part : sauf quand des applications sont exclues,
  OpenVPN pose en plus, sur le PC, son propre blocage du DNS hors du tunnel, que
  le réglage **Protection DNS** soit activé ou non.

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
  comme celles d’OpenVPN : Windows ignore alors les autres. Une stratégie peut
  arriver, être actualisée ou disparaître pendant la connexion : le résolveur
  surveille `HKLM\SOFTWARE\Policies` et remet la règle à l’endroit que Windows
  lit, reconnexion comprise.
- Les sockets du résolveur sont ouverts avec `WSA_FLAG_OVERLAPPED`. Le
  résolveur peut répondre pendant que le fil d’écoute attend la requête
  suivante. L’arrêt annule les opérations en attente afin que la déconnexion
  aboutisse. Lorsque la politique par domaine est active, l’exception au
  blocage DNS de boucle locale d’OpenVPN se limite au résolveur FuzeVPN à
  `127.65.43.21:53`.
- Le résolveur transmet la question aux serveurs DNS du VPN, par le tunnel,
  avec un identifiant aléatoire. Seules les adresses (A, AAAA et, en
  exclusion, indications des enregistrements HTTPS/SVCB) du nom demandé ou de
  sa chaîne CNAME sont retenues, 32 au plus par réponse.
- Chaque socket vers un DNS du VPN est lié à l’interface du tunnel. Le kill
  switch autorise en effet le DNS du moteur sur toutes les interfaces : sans ce
  lien, une question posée après la perte du tunnel partirait en clair par la
  carte physique. Un socket lié n’a plus de route ; l’application reçoit
  SERVFAIL. Une réponse reçue après un détachement est rejetée. OpenVPN
  détache aussi le résolveur dès que le tunnel se ferme, avant le délai de
  reconnexion.
- Avant de rendre la réponse, il installe pour chaque adresse :
  - **Exclusion** : des filtres WFP d’autorisation (poids 0xD), trafic
    transféré compris, et une route d’hôte par le chemin que Windows
    prendrait sans le tunnel : la route la plus précise parmi toutes les autres
    cartes actives, puis la meilleure métrique. C’est la passerelle physique,
    un lien direct, ou une seconde carte (autre réseau, autre VPN) qui
    a une route vers cette adresse. Les serveurs DNS du VPN restent dans le
    tunnel. Une adresse du réseau local ne reçoit ni filtre ni route quand son
    accès est désactivé, sauf dans une plage locale exclue explicitement : une
    réponse DNS n’ouvre pas un réseau que l’utilisateur a laissé fermé. Les
    réglages le signalent.
  - **Inclusion** : un blocage hors tunnel avec le kill switch (poids 0xE),
    trafic transféré compris, une route d’hôte sur l’adaptateur VPN et, pour
    WireGuard, l’adresse ajoutée aux `AllowedIPs` du pair sans remplacer les
    autres. Le serveur VPN, les adresses locales et link-local n’entrent jamais
    dans le tunnel. Sans IPv6 dans le tunnel, aucune réponse AAAA n’est donnée
    pour ces noms. L’application ne reçoit aucune adresse que le résolveur n’a
    pas dirigée vers le VPN : celles que le serveur joint à une réponse SRV, MX
    ou NS sont retirées, et les questions HTTPS et SVCB reçoivent une réponse
    vide. Elle les redemande alors par A et AAAA ; un navigateur perd seulement
    les réglages annoncés par ces enregistrements, dont ECH. Une réponse de plus
    de 32 adresses, ou qui en donne sous un autre nom que ceux retenus, est
    un échec (SERVFAIL).
- Si une adresse incluse ne peut pas être installée, la réponse est un échec
  (SERVFAIL) : l’application ne la reçoit pas. Une exclusion qui échoue
  laisse seulement l’adresse dans le VPN.
- Les adresses apprises restent jusqu’à la déconnexion explicite, y compris
  pendant les reconnexions : une connexion ouverte d’après une réponse en
  cache garde son chemin. Leurs filtres, puis leurs routes, sont réappliqués
  au nouveau tunnel, et les routes d’exclusion suivent les changements de
  passerelle ou de sous-réseau de toutes les cartes.
- Un domaine dont les adresses changent sans cesse remplirait la liste. Au-delà
  de 1 024 adresses, chaque réponse nouvelle fait oublier les plus anciennes :
  leurs filtres, leur route et, pour WireGuard, leur entrée des `AllowedIPs`.
  Seules partent celles dont la dernière réponse a expiré depuis dix minutes et
  vers lesquelles l’ordinateur n’a aucune connexion TCP. S’il n’y en a pas, la
  liste grandit jusqu’à 2 048 adresses ; ensuite, une adresse nouvelle est
  refusée : échec (SERVFAIL) en inclusion, trafic laissé dans le VPN en
  exclusion. Le journal natif note le premier remplacement
  (`addresses_replaced`) et le premier refus (`address_limit_reached`).
- Déconnexion : règle, routes et filtres sont retirés et le cache DNS vidé.
  Le port `127.65.43.21:53` est rendu en dernier. Si la règle ou une route ne
  peut pas être retirée, ou si le client DNS de Windows n’a pas encore confirmé
  le retrait de la règle, le résolveur garde le port, refuse toutes les
  questions et recommence. Un ancien nettoyage en attente n’empêche pas une
  connexion sans domaine.
- Après un crash, le port est libre mais la règle reste jusqu’au démarrage
  suivant du service, qui supprime la règle et les routes d’un propriétaire
  disparu (journal volatile ci-dessous). Entre-temps, un programme de ce PC
  peut prendre ce port et répondre pour les noms de la liste. Un redémarrage
  de Windows efface la règle.
- Si le port est déjà pris ou si le service Client DNS est arrêté, la connexion
  échoue sous un code propre, `split_tunnel_dns_port_in_use` ou
  `split_tunnel_dns_client_stopped`, et l’interface dit quoi faire, avec ou
  sans kill switch. Aucune autre adresse n’est essayée : un programme qui tient
  en exclusif le port 53 de toutes les adresses les refuse toutes. Tout autre
  échec du résolveur, une fois la protection du tunnel en place, donne
  `split_tunnel_domains_failed`, avec OpenVPN comme avec WireGuard.
  `network_protection_failed` reste réservé à la politique elle-même.

Le journal natif consigne les étapes d’attachement du résolveur, d’écriture de
la règle NRPT et d’arrêt. Le retrait de la règle après une perte du tunnel ou
un arrêt incomplet y apparaît à la demande suivante (connexion ou déconnexion).
Les noms de domaine et le contenu des requêtes DNS sont exclus du journal.

Limites :
- Le routage reste par adresse IP : un site hébergé sur la même adresse qu’un
  domaine de la liste (même hébergeur ou CDN) suit la même règle.
- Un navigateur réglé sur un DNS sécurisé personnalisé (DoH) ne passe pas par
  le client DNS de Windows : la règle ne s’applique pas à lui.
- Un programme de ce PC qui occupe le port `127.65.43.21:53` avant la connexion
  empêche toute connexion avec une liste de domaines.
- Une connexion ouverte avant l’ajout du domaine garde son chemin jusqu’à sa
  fermeture.
- Une adresse oubliée au-delà de 1 024 suit de nouveau le trafic ordinaire,
  donc hors du VPN en inclusion, même avec le kill switch. Cela ne concerne que
  les programmes qui la gardent bien au-delà de la durée annoncée par le DNS,
  un échange UDP (QUIC) ininterrompu depuis plus de dix minutes ou la connexion
  d’un invité (WSL2, machine virtuelle), que Windows ne liste pas.
- La résolution se fait par le DNS du VPN : un domaine exclu peut recevoir une
  adresse de CDN proche du serveur VPN plutôt que de l’utilisateur.
- Pendant une reconnexion, les noms de la liste reçoivent SERVFAIL. Avec le
  kill switch, cela dure jusqu’au retour du tunnel ou jusqu’à **Déconnecter**.
  Sans kill switch, si aucun tunnel ne revient, le résolveur retire sa règle
  NRPT et ses routes : 5 secondes après la perte en exclusion, 2 minutes et
  demie après la perte ou le dernier essai en inclusion. Ces noms se résolvent
  alors comme sans VPN. Il attend aussi qu’aucune politique de tunnel ne
  confine encore le trafic. Les adresses apprises sont gardées pour la
  connexion suivante, qui réécrit la règle.
- En inclusion sans kill switch, une connexion existante vers une adresse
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
  `csrss.exe`, `wininit.exe`, `winlogon.exe`, `smss.exe`, `explorer.exe`,
  les invites de commandes et terminaux (`cmd.exe`, `powershell.exe`,
  `powershell_ise.exe`, `pwsh.exe`, `windowsterminal.exe`, `wt.exe`,
  `openconsole.exe`, `conhost.exe`) et ceux de FuzeVPN. Tout ce que
  l’utilisateur lance depuis l’Explorateur ou un terminal hériterait de
  l’exclusion (voir **Programmes lancés**).
- **Résolution** : à chaque connexion, le service convertit les chemins en
  chemins de périphérique NT, liens suivis (`split_tunnel_resolve.h`). Il les
  ouvre sous l’identité du compte qui demande la connexion : un lien vers un
  partage réseau ne fait jamais présenter l’ordinateur à ce serveur. Un
  programme absent, invisible pour ce compte ou sur un partage réseau est
  ignoré. Chaque programme est résolu séparément, en dix secondes au plus :
  un volume qui ne répond pas ne fait ignorer que le sien. Tant qu’il reste
  bloqué, les connexions suivantes ne l’attendent plus.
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
  blocage du réseau local. OpenVPN ne pose alors pas son propre blocage du
  DNS : placé dans un autre sous-calque, il arrêterait aussi ces
  applications. L’interface rappelle que ce trafic n’est protégé
  ni par le VPN ni par le kill switch. Le pilote ouvre sa propre session
  WFP : il n’est jamais appelé pendant une transaction de FuzeVPN.
- **Kill switch** : avec le kill switch, les applications exclues contournent
  le blocage dès la préparation de la connexion et pendant les
  reconnexions. Une adresse de documentation (RFC 5737) tient lieu
  d’adresse du tunnel jusqu’à son arrivée, et dès que sa carte n’en a plus
  (coupure pas encore constatée). Tant que le tunnel manque, leurs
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
OpenVPN ne crée aucune autre règle : un réseau local qui annonce un suffixe
DNS ne choisit pas quels noms vont à son résolveur. Ces noms vont au DNS du
VPN, et un nom propre au réseau local ne se résout pas pendant la connexion.
Au retrait de la règle, la notification du service Client DNS et le vidage de
son cache sont facultatifs : un échec est consigné, sans bloquer
**Déconnecter** ni le démarrage du moteur.

Le client ignore toutes les options `dhcp-option` et `dns` poussées par le
serveur : proxy, domaines, suffixes de recherche, serveurs WINS et DNS. Il ne
modifie jamais le proxy du compte Windows ni la liste de suffixes de la machine
(`SearchList`), que les applications exclues suivent aussi. Un proxy annoncé
par le réseau local reste donc une limite : voir la section suivante. Les
serveurs DNS viennent de l’activation et reçoivent tous les noms. La connexion
échoue si la règle NRPT installée ne couvre pas tous les noms, car les autres
partiraient vers des résolveurs que le service bloque.

Les routes qu’OpenVPN crée hors du tunnel (serveur, exclusions) et
l’adaptateur DCO qu’il tient sont notés dans une clé volatile,
`HKLM\SOFTWARE\FuzeVPN\OpenVpnNetworkState`, par processus propriétaire. Un
redémarrage de Windows l’efface en même temps que cet état.
- Une route dont la commande a été interrompue (annulation, délai) est notée
  elle aussi, puis retirée comme les autres : elle n’existait pas juste avant.
- Au démarrage du runtime, les routes d’un propriétaire disparu sont
  supprimées, tuple exact par tuple exact.
- OpenVPN essaie d’abord l’adaptateur DCO créé par FuzeVPN, puis ceux d’un
  autre produit.
- Un adaptateur DCO qui garde des adresses ou des routes est normalement
  ignoré, car un autre VPN peut l’utiliser. Il est récupéré seulement si tous
  ceux qui l’ont tenu sont des processus FuzeVPN disparus, et pendant que nous
  détenons son handle exclusif. Sans cela, un crash du service empêchait toute
  connexion OpenVPN jusqu’au redémarrage de Windows.
- Quand OpenVPN se reconnecte de lui-même, il reprend d’abord les retraits qui
  ont échoué à la fermeture du tunnel, avec un nouveau délai de 15 secondes.
  Sinon, une adresse restée sur son adaptateur le lui ferait refuser et la
  session s’arrêterait. Ce qui échoue encore attend **Déconnecter**.
- La route vers le serveur et les plages exclues passent par la carte que
  Windows préfère, au coût le plus bas, parmi les cartes connectées.
- Quand une carte réseau tombe, Windows supprime ces routes. Toutes les cinq
  secondes, le moteur vérifie celles que la session a créées hors du tunnel.
  Il rétablit les routes manquantes dès que la route par défaut de la même
  famille d’adresses revient sur la même carte et par la même passerelle.
- **Limite connue** — Avec une autre carte ou une autre passerelle, le trafic
  peut encore attendre la reconnexion d’OpenVPN, soit environ trois minutes.
  Après une coupure de plus d’une minute, c’est la reconnexion d’OpenVPN qui
  recrée les routes. Relancer la session dès le retour du réseau bloquait le
  moteur DCO dans un appel noyau. FuzeVPN laisse donc OpenVPN se reconnecter
  de lui-même.

Le trafic exclu sort avec l’adresse IP réelle.

### Proxy annoncé par le réseau local (WPAD)

FuzeVPN ne protège pas contre un proxy que le réseau local impose à Windows,
quels que soient le protocole et le kill switch.

Avec le réglage Windows « Détecter automatiquement les paramètres » (page
**Proxy** des paramètres réseau), actif par défaut, Windows et les
navigateurs peuvent suivre un script de proxy annoncé par le réseau : option
DHCP 252, ou nom `wpad` complété par le suffixe DNS reçu en DHCP (option 15).
Un Wi-Fi hostile peut ainsi désigner un proxy à une adresse publique. Le
trafic vers ce proxy passe par le tunnel comme n’importe quel autre : aucun
filtre ne peut le reconnaître. Ce proxy voit alors les noms des sites visités
et les échanges HTTP en clair ; le contenu HTTPS reste chiffré.

- Bloquer l’option 252 ne suffirait pas : elle peut être arrivée avec le bail,
  avant la connexion, et le suffixe DNS mène au même résultat.
- FuzeVPN ne change pas ce réglage, car un poste d’entreprise peut en dépendre
  et un plantage laisserait le compte modifié. Sur un réseau qui n’est pas de
  confiance, l’utilisateur peut le désactiver lui-même.
- L’interface n’affiche pas d’avertissement : fondé sur ce seul réglage, il
  apparaîtrait sur presque tous les postes, sans risque particulier, et
  chercher un proxy réellement annoncé obligerait à interroger le réseau.
- À valider sur machine virtuelle, avec un serveur DHCP qui annonce l’option
  252, puis l’option 15 seule : comportement d’Edge, de Chrome et d’une
  application WinHTTP, VPN connecté en tunnel complet.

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
trafic transféré, refus compris. Il couvre le redémarrage de BFE pendant la vie
du moteur, une connexion sans kill switch sous le blocage d’un autre compte et
les exceptions limitées à un compte ou à un service. L’identité que Windows
donne réellement aux flux du Client DHCP, du Client DNS et du moteur (copies
installée et portable) reste à confirmer en machine virtuelle : bail DHCPv4 et
DHCPv6 et renouvellement sous kill switch, première connexion par nom, DNS
chiffré réglé sur la carte physique. La détection réelle de la suppression d’un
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
