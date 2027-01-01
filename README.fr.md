# FuzeVPN pour Windows

[English](README.md) · [Versions](https://github.com/FuzeVPN/windows-app/releases) · [Site](https://fuzevpn.com)

FuzeVPN est un client VPN pour Windows 10 et 11 sur x64 et ARM64. Les sources
actuelles prennent en charge WireGuard, AmneziaWG, OpenVPN et le mode furtif.
Les versions installée et portable proposent une interface en 70 langues.
La connexion au service FuzeVPN nécessite un compte FuzeVPN et un abonnement
éligible. La publication de ce client n'inclut pas le serveur du service.

Les paquets Windows contiennent les moteurs VPN et les pilotes nécessaires.
L'interface fonctionne avec les droits de l'utilisateur ; les opérations réseau
privilégiées passent par un service Windows distinct ou un auxiliaire portable
élevé. L'application propose notamment les protections réseau, la reconnexion
automatique, le choix des serveurs, la gestion des appareils et des rapports de
diagnostic facultatifs.

## Choisir un protocole

Dans **Réglages → Connexion → Protocole VPN**, les choix proposés sont
**Automatique** (par défaut), **WireGuard**, **OpenVPN**, **AmneziaWG**
lorsqu’un serveur le propose, et **Furtif**. Chaque choix affiche une courte
description de ce qu’il apporte. Le mode automatique essaie WireGuard direct, puis
AmneziaWG, puis Furtif. Il s’arrête à la première connexion qui fonctionne
et conserve le serveur choisi. OpenVPN se sélectionne manuellement.

Sur le même réseau et le même serveur, le mode automatique essaie en premier
le dernier protocole qui a fonctionné, pendant 24 h au maximum. Si ce
protocole ne fonctionne plus, les autres suivent dans l’ordre habituel. Il
repart de WireGuard dès que vous changez de réseau ou de serveur.
Choisir **Furtif** limite les essais à WireGuard sur TCP, en repartant
toujours de la première entrée fournie par FuzeVPN. L’application prépare
les deux profils VPN et les entrées furtives dès que l’API est joignable.
Un seul appareil est décompté du quota. Le profil AmneziaWG lie l’appareil
à son serveur : lorsque vous changez de serveur, l’application rend ce
profil d’elle-même et en rattache un nouveau sur la destination dès
qu’AmneziaWG est de nouveau utile.

## Télécharger

Les paquets signés sont disponibles dans les
[versions GitHub](https://github.com/FuzeVPN/windows-app/releases). Chaque
version propose des installateurs x64 et ARM64 (`.exe` et `.msi`) et des archives
ZIP portables. Choisissez l'architecture de votre installation Windows.
Conservez le dossier portable complet, notamment ses notices, licences et
pilotes. Vérifiez les téléchargements avec les empreintes fournies.

Mettez à jour une version installée avec le même type de paquet, `.exe` ou
`.msi`. [Les mélanger](docs/distribution.md#updates) peut laisser deux entrées
FuzeVPN dans la liste des applications installées.

> **Vous utilisez une copie portable 1.4.4 ou de version inconnue ?**
> Déconnectez le VPN et quittez le client. Sauvegardez vos fichiers personnels
> hors du dossier de l’application, puis extrayez le ZIP vérifié dans un
> nouveau dossier vide. Gardez l’ancienne copie. Son programme de mise à jour
> peut supprimer des fichiers avant le démarrage de la nouvelle version.
> Suivez la [procédure de première mise à jour](docs/distribution.md#first-upgrade-from-an-earlier-portable-helper).

## Versions Windows

[FuzeVPN 1.5.3](https://github.com/FuzeVPN/windows-app/releases/tag/v1.5.3)
ouvre sa fenêtre plus vite et corrige des défauts trouvés par une relecture
complète de la 1.5.2.
Les paquets signés sont disponibles sur la page de la
[dernière version](https://github.com/FuzeVPN/windows-app/releases/latest).
La version **1.5.4** de ce dépôt est en développement.
Consultez la [politique de prise en charge](SECURITY.md#supported-versions).

### Changements introduits en 1.4.6

Le client conserve l’emplacement choisi quand la liste des serveurs est
temporairement indisponible. Se réidentifier pour consulter son compte ne
déclenche plus de connexion VPN. Un changement de protocole annule la reprise
en attente. Les mises à jour portables lancées depuis la 1.4.6 conservent
l’intégralité du dossier précédent jusqu’à sa suppression manuelle.

### Sources 1.5.4

La prochaine version corrige le changement de serveur avec OpenVPN : le client
ne refuse plus OpenVPN sur le nouveau serveur, ni sur le serveur actuel quand le
changement n’a pas pu se terminer. AmneziaWG choisi à la main se connecte aussi
sans le service de compte, sur un serveur qui l’a proposé après l’ajout de ce PC.

### Version 1.5.3

Cette version ouvre sa fenêtre plus vite. « Déconnecter » répond dès que
l’état du VPN est lu, et « Connexion rapide » aussi dans la plupart des cas.
Cette version corrige aussi un cas où, après une coupure, la connexion au compte
était refusée jusqu’à ce que l’on quitte FuzeVPN.

### Version 1.5.2

Cette version corrige les défauts trouvés par une relecture complète de
la 1.5.1 : kill switch et reconnexion, plusieurs comptes Windows sur un même
PC, portails captifs, doubles clics, usage au clavier et au lecteur d’écran, et
installeur.

### Version 1.5.1

Les sources actuelles incluent aussi le tunnel fractionné par domaine pour
WireGuard et OpenVPN, l’exclusion d’applications choisies du VPN (version
installée, au moyen du pilote signé de tunnel fractionné de Mullvad) et le
réglage **IPv4 uniquement** pour tous les modes Windows. Sur un emplacement proposant AmneziaWG, le client peut passer
d’AmneziaWG à WireGuard et revenir sur le même appareil, en conservant sa place
dans le quota. Voir la [protection réseau](docs/network-protection-recovery.md)
et la [qualification AmneziaWG](docs/development.md#amneziawg-windows-qualification).

La version 1.0.6 constitue le premier état public des sources ; ses paquets
signés sont publiés sans modification. Toutes les versions publiées n’ont pas
de tag de sources : [LICENSING.md](LICENSING.md) en donne la liste. Les sources
correspondantes des composants tiers et leurs licences sont incluses dans
chaque paquet ou l’accompagnent. Les paquets ARM64 sont compilés et leurs
architectures et signatures vérifiées ; la CI exécute les tests natifs
sur une machine ARM64, mais aucune version ne revendique une validation sur un
appareil ARM64 physique.

## Développer

Les versions du SDK sont fixées à Flutter 3.47.9 et Dart 3.13.7. Sur un poste Windows x64,
installez Git et Visual Studio 2026 avec les outils C++ et un SDK Windows.
Ajoutez les outils C++ ARM64 pour cette architecture. Les installateurs WiX
nécessitent également .NET 10.
Les scripts compilent les paquets ARM64 depuis ce poste x64.

```powershell
.\tools\bootstrap-windows.ps1 -Architecture x64
.\tools\build-windows-multiarch.ps1 -Architecture x64 -DevTest
```

La préparation télécharge et vérifie les dépendances publiques épinglées.
Une compilation de développement locale ne nécessite pas de certificat de
signature de production. Les guides de [développement](docs/development.md)
et de [distribution](docs/distribution.md), en anglais, détaillent les deux
architectures, la réutilisation hors ligne, les tests et les règles des paquets.

## Documentation

| Guide | Contenu |
| --- | --- |
| [Architecture](docs/architecture.md) | Flutter, processus natifs, stockage et protections réseau |
| [Protection réseau](docs/network-protection-recovery.md) | Kill switch, trafic transféré, tunnel fractionné, postes partagés et récupération |
| [Autorisation des serveurs](docs/server-authorization.md) | Contrôles du service Windows et contrat de configuration signée pour le backend |
| [Développement](docs/development.md) | Prérequis, préparation, compilations et tests |
| [Distribution](docs/distribution.md) | Paquets installés et portables, signatures et mises à jour |
| [Versions signées](docs/releasing.md) | Procédure complète de compilation, signature et vérification x64/ARM64 |
| [Diagnostics](docs/diagnostics.md) | Journaux locaux, consentement et signalements sûrs |
| [Localisation](docs/localization.md) | Catalogues, génération et contrôles des traductions |
| [Licences](LICENSING.md) | Périmètre MPL-2.0, licences tierces, tags de sources et marques |

Consultez [CONTRIBUTING.md](CONTRIBUTING.md) avant de contribuer et
[SECURITY.md](SECURITY.md) pour signaler une vulnérabilité en privé.

## Licence

Le code source écrit pour FuzeVPN est disponible sous
[Mozilla Public License 2.0](LICENSE). Les sources tierces, les fichiers issus
des modèles Flutter, les polices et les binaires d'exécution conservent leurs
licences respectives : voir [LICENSING.md](LICENSING.md) et
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). En particulier, la DLL
WireGuardNT officielle reste sous la licence de binaires précompilés de son
éditeur et n'est pas relicenciée sous MPL-2.0.

Le nom et les logos FuzeVPN sont des marques. La licence des sources n'accorde
aucun droit sur ces marques et n'implique aucun soutien aux versions modifiées.
