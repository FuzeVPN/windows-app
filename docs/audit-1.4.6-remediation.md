# FuzeVPN Windows 1.4.6 · Suivi des corrections

Les numéros F01 à F74 renvoient à l’audit fonctionnel du client 1.4.4+1, révision `927decc`. Les niveaux P1 à P3 expriment la priorité d’origine. Ce registre décrit ce qui a changé dans le client et les outils. Les essais sur machine, l’API déployée et la publication sont suivis séparément.

## Première mise à jour portable

**Conserver la copie précédente et extraire la nouvelle version dans un dossier vide.** Le programme de mise à jour de la 1.4.4 remplace lui-même l’ancien dossier et peut le supprimer avant que les corrections de la 1.4.6 ne prennent effet. Sauvegarder au préalable les fichiers personnels ailleurs. Voir [la procédure de transition](distribution.md#first-upgrade-from-an-earlier-portable-helper) pour les copies déjà distribuées. L’auxiliaire corrigé conserve le dossier précédent entier. Prévoir l’espace disque pour cette sauvegarde.

## Connexion, compte et profils

| Réf. | Priorité | Changement | Contrôle ou référence |
|---|---|---|---|
| F01 | P1 | Le remplacement portable conserve le dossier précédent, y compris les ajouts, les sous-dossiers et les fichiers modifiés. Le test utilise la vraie finalisation et un processus témoin. | `portable_update` |
| F02 | P1 | Le client garde les profils AmneziaWG annoncés ou de statut inconnu. Une révocation compensatoire exige une création attestée par HTTP 201 et aucun indice de présence antérieure. | `AUDIT-P1` |
| F03 | P1 | Le client vérifie le protocole et l’état du moteur avant toute compensation. Un résultat indéterminé préserve le profil. | `AUDIT-P3` |
| F04 | P1 | Une demande d’identification mémorise son origine. La consultation du compte et les tentatives automatiques de démarrage ne rejouent aucune commande utilisateur. | `AUDIT-C01` · `AUDIT-U09` |
| F05 | P1 | L’identification termine sa propre boîte de dialogue. La confirmation de sortie possède son propre résultat. | `AUDIT-U01` |
| F06 | P1 | Un changement de protocole invalide la reprise en attente et préserve le suivi d’une migration. | `AUDIT-R1` |
| F07 | P1 | La reprise du premier catalogue respecte le choix enregistré. Un serveur retiré ou incompatible demande une nouvelle sélection. | `AUDIT-R2` · `AUDIT-C07` |
| F08 | P1 | Une sonde déjà en cours laisse le compteur des réponses négatives intact. | `AUDIT-R3` |
| F09 | P2 | L’intention de démarrage dépend du réglage lu au lancement. L’activer plus tard hors ligne ne commande aucune connexion immédiate. | `AUDIT-R5` |
| F10 | P2 | Le retrait du profil interrompt la reprise programmée avant qu’elle ne puisse rattacher le profil. | `AUDIT-P5` |
| F11 | P2 | La sélection et la confirmation du changement vérifient les contraintes de l’appareil mixte avant de couper le tunnel existant. | `AUDIT-P2` |
| F12 | P2 | Le catalogue distingue un ancien serveur sans métadonnées d’un serveur n’offrant aucun protocole compatible. | `AUDIT-P4` |
| F13 | P2 | Après un refus de capacité AmneziaWG, le serveur refusé est écarté avant la nouvelle lecture du catalogue. | `AUDIT-P6` |
| F14 | P2 | Une migration bloquée libère la prochaine demande de changement de serveur. | `AUDIT-M1` |
| F15 | P2 | La confirmation conserve le repli OpenVPN en mode automatique et respecte un protocole imposé. | `AUDIT-M2` |
| F16 | P2 | Une opération acceptée pendant l’annulation de la connexion reste suivie. L’arrêt local empêche la reconnexion automatique. | `AUDIT-M3` |
| F17 | P2 | La reprise conserve les capacités de la cible dans le marqueur de migration. Un retrait explicite de capacité est prioritaire sur les anciennes données. | `AUDIT-M4` |
| F18 | P2 | L’échec d’écriture du marqueur reste visible sur Connexion et Emplacements pendant la progression. | `AUDIT-M5` · `AUDIT-U02` · `AUDIT-U03` |
| F19 | P2 | Une lecture locale impossible conserve la dernière liste du compte et signale que le quota n’est plus confirmé. | `AUDIT-C02` |
| F20 | P2 | Un refus définitif des opérations sur les appareils ou profils appelle la réidentification. Les réponses périmées et les causes locales sont distinguées. | `AUDIT-C03a` · `AUDIT-C03b` |
| F21 | P2 | La limite de dix secondes des attentes réseau inclut les requêtes en file. Les écritures locales indispensables et la fin d’arrêt du moteur peuvent prolonger la durée totale. | `AUDIT-C04` |
| F22 | P2 | L’ouverture de la page Appareils actualise le PC manquant après son premier rattachement. | `AUDIT-C05` |
| F23 | P2 | La déconnexion du compte libère le chargement de la liste même si l’effacement local échoue. | `AUDIT-C06` |

## Interface et diagnostic

| Réf. | Priorité | Changement | Contrôle ou référence |
|---|---|---|---|
| F24 | P2 | Une découverte tardive de tunnel actif libère l’accès à la commande Déconnecter. | `AUDIT-U11` |
| F25 | P2 | La liste des emplacements tient compte du moteur disponible et du verrouillage du profil. | `AUDIT-U07` |
| F26 | P2 | Le changement de largeur conserve la recherche et la catégorie de réglages. | `AUDIT-U04` · `AUDIT-U06` |
| F27 | P3 | Ctrl+F cible le champ de recherche même après un premier passage dans la liste. | `AUDIT-U05` |
| F28 | P2 | Un échec de sauvegarde d’un favori ou d’un emplacement affiche la cause locale et conserve le choix précédent. | `AUDIT-U08` · `AUDIT-U10` |
| F29 | P3 | Un arrêt volontaire échoué possède sa propre notification, y compris si le tunnel reste actif. | `AUDIT-R4` |
| F30 | P2 | L’observation distingue les deux moteurs partageant le canal WireGuard. Le contrat v1 reçoit « unknown » pour AmneziaWG et le journal local conserve le protocole réel. | `AUDIT-D01` · `AUDIT-D08` |
| F31 | P2 | Un nouveau rapport occupé efface les résultats et les actions de la collecte précédente. | `AUDIT-D02` |
| F32 | P2 | La réparation produit un rapport manuel associé à son nouvel identifiant, envoyable explicitement par le même compte. | `AUDIT-D03` |
| F33 | P3 | Le bandeau suit le rapport, le compte courant et les annulations d’envoi. | `AUDIT-D04` · `AUDIT-D05` · `AUDIT-D06` |
| F34 | P2 | La trace complète WireGuard reste locale. Le dernier échec peut devenir un événement compatible avec le vocabulaire serveur v1. | `AUDIT-D07` |
| F35 | P2 | Une réponse HTTP atteste la connectivité même lorsque le corps reçu est invalide pour le contrôle API. | `AUDIT-D09` |
| F36 | P2 | Le mode d’installation indisponible est redemandé lors du contrôle suivant. Une offre devenue incompatible est retirée. | `AUDIT-V1` |
| F37 | P3 | Une publication égale ou antérieure à la version installée ne réapparaît plus après une erreur hors ligne. | `AUDIT-V2` |

## Moteurs, reprise et données d’assistance

| Réf. | Priorité | Changement | Contrôle ou référence |
|---|---|---|---|
| F38 | P2 | Le suivi WireGuard exige des émissions répétées sans réponse pour conclure à un blocage. Plus de 60 secondes de silence interrompent la période d’observation de 240 secondes. | `network_runtime` |
| F39 | P2 | Les bibliothèques et exports des tests restent hors du produit. Le contrôle compare les octets au reçu de compilation et les chemins à la liste prévue. | [release-inventory-test.ps1](../tools/tests/release-inventory-test.ps1) |
| F40 | P2 | Le résolveur conserve les opérations de nettoyage échouées et les réessaie lors de l’arrêt suivant. | `split_tunnel_dns` |
| F41 | P2 | Une indisponibilité temporaire SERVFAIL permet de consulter le résolveur suivant dans le délai global de huit secondes. | `split_tunnel_dns` |
| F42 | P2 | En mode IPv4 seul, la recherche privilégie les adresses A sur les différents résolveurs avant d’examiner l’éventuel cas IPv6 seul. | `api_resolver_adapters` |
| F43 | P2 | Le format historique IPv4 avec les deux routes par défaut est normalisé avant transmission au moteur. Les listes explicites incohérentes restent refusées. | [wireguard_address_validation_test.dart](../test/wireguard_address_validation_test.dart) |
| F44 | P2 | Les erreurs locales du moteur AmneziaWG sont distinguées des délais de négociation et des erreurs de sonde. | `network_runtime` |
| F45 | P2 | Une interface IPv6 absente lors de la première attente est surveillée jusqu’à son apparition ou la fin du tunnel. | [main_windows_test.go](../windows/amneziawg/main_windows_test.go) |
| F46 | P2 | La génération du registre et celle des lectures de profil empêchent une ancienne réponse d’invalider une actualisation récente. | [amneziawg_controller_test.dart](../test/amneziawg_controller_test.dart) |
| F47 | P2 | La fin différée d’une migration sans reconnexion libère la préparation IPv4 seule quand aucune autre opération n’en dépend. | [location_migration_test.dart](../test/location_migration_test.dart) |
| F48 | P2 | L’identifiant et l’âge de la collecte évitent de réutiliser une réponse native hors délai. | `diagnostics_local` |
| F49 | P3 | Les compteurs de transport OpenVPN disponibles alimentent aussi le rapport de diagnostic. | [diagnostics.md](diagnostics.md) |
| F50 | P3 | La documentation et les tests délimitent les événements du résolveur conservés localement. Le contrat serveur v1 reste inchangé. | [diagnostics.md](diagnostics.md) |

## Mise à jour, installateur et bureau

| Réf. | Priorité | Changement | Contrôle ou référence |
|---|---|---|---|
| F51 | P2 | La première fenêtre rendue confirme le démarrage portable. Une sortie avant cette confirmation déclenche la restauration. Le programme conserve les deux dossiers si le nouveau processus reste vivant sans confirmation. | `portable_update` |
| F52 | P2 | Un refus de fermeture ou un dépassement du délai libère l’état de mise à jour et autorise une nouvelle préparation. | [update_installation_flow_test.dart](../test/update_installation_flow_test.dart) |
| F53 | P2 | Un volume incompatible, notamment FAT ou exFAT, affiche la procédure d’extraction manuelle dans les langues de l’interface. | [windows_update_controller_test.dart](../test/windows_update_controller_test.dart) |
| F54 | P3 | Le nettoyage différé reprend les auxiliaires et ZIP temporaires anciens restés verrouillés au premier essai. | `portable_update` |
| F55 | P2 | Les actions de maintenance remontent le besoin de redémarrage du pilote à Windows Installer après validation de la transaction. | `installer_maintenance` |
| F56 | P2 | Une nouvelle transaction de maintenance est reconnue même si le client a été lancé pendant une ancienne opération interrompue. | `native_security` |
| F57 | P2 | La fermeture de session portable attend aussi l’arrêt ou la révocation en cours dans le délai de fin de session Windows. | [session_end_cleanup_test.dart](../test/session_end_cleanup_test.dart) |
| F58 | P3 | Le lancement avec --minimized respecte une fenêtre déjà masquée. | `single_instance` |
| F59 | P3 | Le menu conserve la première notification de reprise jusqu’à la fin de l’initialisation. | [tray_state_notifications_test.dart](../test/tray_state_notifications_test.dart) |
| F60 | P3 | La désinstallation complète retire la commande de démarrage de cette copie pour le profil Windows initiateur. | `installer_maintenance` |
| F61 | P3 | La tentative suivante retire la carte d’erreur d’enregistrement devenue obsolète. | [amneziawg_controller_test.dart](../test/amneziawg_controller_test.dart) |
| F62 | P3 | Le nom de repli commun aux chemins Dart omet la version indisponible. Le code Windows ne fournit plus de numéro fictif. | [controller_collaborators_test.dart](../test/controller_collaborators_test.dart) |

## Langues et documentation

| Réf. | Priorité | Changement | Contrôle ou référence |
|---|---|---|---|
| F63 | P3 | Une migration sans nom de cible utilise une phrase entièrement localisée. | [location_migration_test.dart](../test/location_migration_test.dart) |
| F64 | P3 | La description du service mentionne AmneziaWG dans les ressources d’installation et le code Windows. | `installer_service_config` |
| F65 | P3 | La sélection automatique accepte le code nn et utilise le même repli norvégien dans les différentes couches. | [catalog_integrity_test.dart](../test/catalog_integrity_test.dart) |
| F66 | P3 | La date d’ajout de l’appareil inclut l’année et utilise les données de langue disponibles ou une date numérique ISO. | [windows_ui_fixes_test.dart](../test/windows_ui_fixes_test.dart) |
| F67 | P3 | Le guide de reprise distingue la persistance du profil AmneziaWG et les caches en mémoire. | [network-protection-recovery.md](network-protection-recovery.md) |

## Compilation et automatisation

| Réf. | Priorité | Changement | Contrôle ou référence |
|---|---|---|---|
| F68 | P2 | La comparaison du composant tray_manager utilise une archive épinglée et préchargée, disponible pour une reconstruction hors ligne. | [build-workflow-test.ps1](../tools/tests/build-workflow-test.ps1) |
| F69 | P2 | La préparation ARM64 inclut les bibliothèques x64 nécessaires à la configuration de l’hôte. | [build-workflow-test.ps1](../tools/tests/build-workflow-test.ps1) |
| F70 | P2 | La provenance x64 se vérifie avec les outils x64. La CI appelle séparément le contrôle croisé avec -IncludeArm64. | [build-provenance-test.ps1](../tools/tests/build-provenance-test.ps1) |
| F71 | P2 | Trois tests lisent leurs sources aux chemins transmis par CTest. La CI ARM64 emploie une copie déplacée. | [ci.yml](../.github/workflows/ci.yml) |
| F72 | P2 | La CI appelle les tests Go et go vet sur x64, compile les tests ARM64 et prévoit leur exécution sur le poste ARM64. | [build-amneziawg.ps1](../tools/build-amneziawg.ps1) |
| F73 | P3 | Une publication vcpkg réussie limite la conservation à une génération précédente par architecture. | [build-workflow-test.ps1](../tools/tests/build-workflow-test.ps1) |
| F74 | P3 | Le script normalise la casse de la cible avant de former les chemins et les arguments CMake. | [build-workflow-test.ps1](../tools/tests/build-workflow-test.ps1) |

## Rejouer les scénarios

Les identifiants `AUDIT-` figurent dans les tests Flutter suivis par Git. Les mêmes scénarios peuvent servir pour les versions suivantes. Les deux cas C++ initiaux ont été intégrés à `portable_update` et à `network_runtime`. Le premier vérifie le comportement de la fonction de remplacement complète et utilise un exécutable de test pour simuler l’arrivée de la première image.

Sur un poste préparé selon [le guide de développement](development.md), depuis la racine du dépôt sous PowerShell 7, les commandes suivantes contrôlent les scénarios ajoutés et les sorties locales x64 de développement.

```powershell
$env:PUB_CACHE = Join-Path $PWD '.toolchain\pub-cache'
$flutter = Join-Path $PWD '.toolchain\flutter\bin\flutter.bat'
& $flutter test --no-pub --plain-name 'AUDIT-' --reporter expanded
.\tools\build-amneziawg.ps1 -Architecture x64 -Test
.\tools\tests\build-workflow-test.ps1
.\tools\build-windows-multiarch.ps1 -Architecture x64 -DevTest -Offline
Import-Module .\tools\BuildSupport.psm1 -Force
$vs = Get-FuzeVisualStudioTools -Architecture x64
$build = Join-Path $PWD 'build\windows\x64'
& $vs.CMake --build $build --config Release --target fuzevpn_native_tests --parallel 6
.\tools\tests\release-inventory-test.ps1 -BuildRoot $build
& $vs.CTest --test-dir $build -C Release --output-on-failure --no-tests=error
```

Effectuer la comparaison d’inventaire avant la préparation des paquets, qui modifie les ressources et le manifeste. La commande Flutter filtrée est un contrôle rapide. La suite intégrale vérifie aussi les anciens parcours et les contrats entre Dart et Windows.

## Qualification avant diffusion

- **F01 et F51 à F54** — en VM, essayer la transition depuis une ancienne copie portable puis une mise à jour signée depuis la version corrigée. Vérifier les fichiers personnels, une fermeture refusée, un démarrage interrompu, un démarrage lent et la nouvelle tentative.
- **F02 à F23 et F46 à F47** — sur comptes de qualification, confirmer les réponses de création et de réutilisation des profils, le refus définitif du compte, le quota, les changements de serveur et les migrations interrompues. En cas d’incertitude, le client préserve le profil.
- **F30 à F35 et F48 à F50** — confirmer l’acceptation d’un rapport par le serveur de qualification. Le contrat local v1 limite les données transmises. L’ajout d’un protocole ou d’événements au vocabulaire public requiert une évolution coordonnée du serveur.
- **F38 à F45 et F57** — observer sur réseau de laboratoire les moteurs, la veille, les reprises, les changements de famille d’adresses et la remise en état après arrêt ou fermeture de session.
- **F55, F56 et F60** — sur Windows 10 et 11, tester la mise à niveau, le redémarrage réclamé par le pilote, une réparation interrompue puis reprise et la suppression de l’entrée de démarrage dans le profil concerné.
- **F63 à F66** — faire relire les textes modifiés et vérifier le rendu des langues cibles sur la machine d’installation.
- **F39 et F68 à F74** — exécuter les workflows sur les hôtes prévus, en particulier le transfert vers Windows ARM64 et une reconstruction sur poste hors ligne après initialisation du cache.
