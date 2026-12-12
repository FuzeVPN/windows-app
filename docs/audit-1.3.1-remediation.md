# Corrections de l’audit de sécurité 1.3.1

Ce document suit chaque constat de l’audit du client Windows 1.3.1 (tag
`v1.3.1`, commit `8422879`, audit du 3 décembre 2026) et indique ce que la
branche de correction en a fait. Les numéros reprennent ceux de l’audit. Les
chemins sont relatifs à la racine du dépôt ; un nom de test sans chemin est un
test natif enregistré dans CTest (`fuzevpn_add_native_test`).

Statuts :

| Statut | Signification |
| --- | --- |
| Corrigé | La cause décrite par l’audit est corrigée dans le dépôt et couverte par un test exécutable, sauf mention contraire. |
| Partiellement corrigé | Une partie est corrigée ; le reste est indiqué. |
| Non corrigé | Rien n’a changé, avec la raison. |
| Réglages GitHub | Ne peut pas être changé par un fichier du dépôt ; voir la section 8. |
| Nécessite le backend | La correction complète dépend de l’API ou des serveurs FuzeVPN. |
| Observation | Constat informatif de l’audit, sans défaut à corriger. |

« À valider en VM » signifie que le code et ses tests sont en place, mais que
le comportement de Windows qu’il suppose n’a pas été observé sur une machine
réelle (section 10).

## État de la vérification

À la date de rédaction, sur cette branche, sans signature :

- `flutter analyze` sans erreur, suite Flutter complète passée (1 657 tests,
  1 ignoré), `generate_catalogs.dart --check` passé ;
- compilation x64 Release (politique de développement) de l’interface, du
  service et de l’agrégat `fuzevpn_native_tests` : les 42 tests CTest passés,
  `pe_hardening`, `build_provenance` et `tray_manager_fork` compris ;
- tests PowerShell passés : `openvpn-licensing-test`, `bootstrap-tools-test`,
  `dco-dependency-test`, `installer_machine_data_test`,
  `native-test-registry-test`.

Pas encore faits : compilation du MSI et d’ARM64, de la politique de
production en local, exécution des workflows GitHub (`ci.yml`, `codeql.yml`,
`fuzz.yml`, `installer-lifecycle.yml`), suite AddressSanitizer complète,
validations en machine virtuelle (section 10).

## Synthèse

| Constat | Statut | Correction |
| --- | --- | --- |
| GHSA-frr6-h895-5pxp (Dart `dart:io`) | Corrigé | Flutter 3.47.9 / Dart 3.13.7 |
| M1 trafic transféré | Partiellement corrigé | Filtres `IPFORWARD` (et `BOOTTIME`), DHCP/DNS de l’hôte sur ses réseaux internes ; vSwitch externe et WSL2 mirrored hors de portée |
| M2 changement de compte tunnel actif | Corrigé | Refus côté Dart et côté moteur (`tunnel_active`) |
| M3 pilote ovpn-dco | Corrigé, à valider en VM | 2.8.15, mise à niveau à l’installation et au démarrage du service, retrait à la désinstallation |
| M4 serveur choisi par l’interface | Partiellement corrigé, nécessite le backend | Contrôles du service ; attestation signée prête mais désactivée |
| M5 boucle `ERROR_NO_DATA` | Corrigé | Écoute avec recul, armée avant publication |
| M6 poste partagé | Corrigé | Libération à la fermeture de session, reprise administrateur, propriétaire durable seulement une fois le tunnel établi |
| M7 épinglage portable | Corrigé | Partage en écriture des ancêtres |
| M8 confinement IPv4 sans kill switch | Corrigé, à valider en VM | Confinement dynamique pendant le tunnel, retiré avec lui |
| M9 plage IPv6 incluse en clair | Corrigé | Plages incluses bloquées hors tunnel, avis dans l’interface |
| M10 DNS/UDP coupés sans kill switch | Corrigé | Plus rien de persistant sans kill switch |

## 3. Constats de gravité moyenne

| # | Statut | Où | Reste / validation |
| --- | --- | --- | --- |
| M1 | Partiellement corrigé | `windows/runner/network_protection.cpp` : blocage aux couches `FWPM_LAYER_IPFORWARD_V4/V6`, persistant avec le kill switch (dès la préparation, après un plantage, au redémarrage), dynamique pendant le tunnel sans kill switch ; autorisation quand l’interface de réception ou d’émission est le tunnel ; règles du tunnel fractionné reproduites. Avec le kill switch, deux filtres `BOOTTIME` bloquent aussi le trafic transféré aux couches `IPFORWARD` avant que BFE charge la politique persistante (`AddBootTimeForwardingBlocks`, transaction séparée après la validation de la politique : un refus ne prive que de cette couverture). Pendant le confinement, le serveur DHCP et le proxy DNS de l’hôte restent joignables depuis ses seules interfaces internes (commutateur Hyper-V interne ou NAT, WSL2, point d’accès mobile, partage de connexion), par `svchost.exe` seulement, dans la session dynamique (`windows/runner/network_protection_host_services.h`). Tests `network_filters` (ForwardedTraffic, HostInternalServices). Documenté dans `docs/network-protection-recovery.md` (« Trafic transféré »). | Hors de portée : commutateur Hyper-V externe et mode WSL2 *mirrored* (le trafic ne traverse pas la pile IP de l’hôte). Les couches vSwitch de WFP et le pare-feu Hyper-V ont été évalués et ne sont pas implémentés (raisons dans `docs/network-protection-recovery.md`). Pas de port aux couches `IPFORWARD` : le blocage DNS du tunnel fractionné ne s’applique pas au trafic transféré. Les interfaces internes sont relues à chaque installation de la politique : un commutateur créé ensuite n’est couvert qu’à la suivante ; DHCPv6 serveur non ouvert. À valider en VM : passage effectif de WinNAT/ICS par `IPFORWARD`, acceptation et application des filtres `BOOTTIME` à ces couches, services DHCP et DNS de l’hôte. |
| M2 | Corrigé | `lib/app_controller.dart` et `lib/controller/session_flow.dart` (`_signInBlockedByVpn` : refus avant l’authentification et juste avant `prepareIdentityForAccount` ; aucune commande VPN sauf un arrêt pendant la connexion au compte ; relecture de l’état natif ; `tunnel_active` inexpliqué → erreur avec **Déconnecter**). `windows/runner/wireguard_tunnel.cpp` (`IsWireGuardSessionActive` : refus si le service n’est pas arrêté, si une politique WireGuard est active ou si l’état est illisible). Tests `wireguard_local_identity` (TestActiveSessionRefusesIdentityReset), `test/audit_v131_controller_test.dart`, `test/subscription_enrollment_failure_test.dart`. | À valider en VM (§10.2). |
| M3 | Corrigé, à valider en VM | ovpn-dco 2.8.15 dans `third_party/openvpn-dco/2.8.15` (signatures Microsoft WHCP et empreintes vérifiées), plancher `kMinimumSafeOpenVpnDriverVersion` = 2.8.14 (`windows/runner/openvpn_driver_version.h`). `windows/runner/openvpn_dco_package.h` (`PlanUpgrade`, `UpgradeOutdatedDevices`, `RemoveForUninstall`) : toute liaison plus ancienne de même ABI majeure est mise à niveau, périphérique par périphérique si une autre liaison plus récente existe. Appelé au démarrage du service (`privileged_broker.cpp`, sans attendre une connexion OpenVPN) et par l’action MSI différée `UpgradeDcoDriver` ; à la désinstallation complète, `RemoveMachineData` retire les adaptateurs FuzeVPN et les paquets inutilisés (3010 si redémarrage). Tests `openvpn_maintenance`, `openvpn_safety`, `tools/tests/dco-dependency-test.ps1`, `installer/tests/installer_machine_data_test.ps1`. | Rien n’a été exécuté contre un vrai périphérique ovpn-dco (§10.3, y compris le chemin par périphérique). Par conception, un adaptateur 1.x d’un autre produit OpenVPN n’est pas relié au pilote 2.x (journalisé `openvpn_dco_foreign_abi_kept`). L’INF du fournisseur accorde lecture/écriture à Everyone sur le périphérique ; il est couvert par la signature du catalogue et ne peut pas être modifié ici. |
| M4 | Partiellement corrigé, nécessite le backend | `windows/runner/server_authorization.h`, appliqué dans `privileged_broker.cpp` avant `wireguard.connect` et `openvpn.importAndConnect` : tunnel complet seulement, résolveurs transportés par le tunnel (les autres sont retirés), endpoint ni local ni lien local ; refus `invalid_configuration` / `stage = server_authorization`. Vérification d’une attestation ECDSA P-256 signée par l’API implémentée, transmise par l’interface (`lib/core/models.dart`), désactivée (`kPinnedApiKeys` vide, `kRequireApiAttestation = false`). Durcissement de l’interface dans `windows/runner/main.cpp` (défense en profondeur). Tests `broker_service` (TestServerAuthorizationPolicy), `native_security`. Contrat : `docs/server-authorization.md`. | Le backend doit signer chaque configuration WireGuard et activation OpenVPN selon ce contrat ; ensuite épingler la clé et exiger l’attestation. D’ici là, du code injecté dans l’interface signée peut encore choisir un serveur en tunnel complet avec ses propres clés. OpenVPN 3 tourne toujours dans le processus SYSTEM. |
| M5 | Corrigé | `windows/runner/broker_pipe_listener.h` : tout échec de `ConnectNamedPipe` autre que `ERROR_IO_PENDING` / `ERROR_PIPE_CONNECTED` déconnecte l’instance et recule de 25 ms à 1 s ; écoute armée avant la publication du nom et avant `SERVICE_RUNNING`, pour le service et le broker par interface. Tests `broker_service` (TestListenerNeverSpins, TestListenerRealPipe), `native_security`. | À valider en VM (§10.4). |
| M6 | Corrigé | `windows/runner/service_session_policy.h`, `privileged_broker.cpp` : `SERVICE_CONTROL_SESSIONCHANGE` et `POWEREVENT` ; libération 30 s après la dernière fermeture de session du propriétaire (jamais à l’arrêt, au redémarrage, en veille, en hibernation ou au démarrage rapide), environ 5 s après l’ouverture de session d’un autre compte quand le propriétaire n’a aucune session. Reprise administrateur : bouton de l’interface (`lib/connection_page.dart`) → `releaseRuntimeAsAdministrator` → `--fuzevpn-release-runtime` élevé → `broker.releaseRuntime`, seule méthode qui accorde la branche administrateur. Troisième remède de l’audit : `windows/runner/network_protection_persistence.h` distingue l’intention en attente d’une tentative de connexion (préparée avec le kill switch, persistée sans aucun compte) de l’intention établie, qui n’inscrit son propriétaire qu’une fois le tunnel établi, après la validation de ses exceptions (`PromoteNetworkProtection`, seconde réécriture de la partie persistante ; un échec garde l’intention en attente). Après un redémarrage, un plantage ou une relance du service, une intention en attente garde son blocage sans propriétaire : tout compte peut la retirer par **Déconnecter** ou la remplacer (`IsRetainedNetworkProtectionUnowned`). Documenté dans `docs/network-protection-recovery.md` (« Poste partagé »). Tests `native_security` (TestOwnerLogoffRelease, TestAdministratorRelease, TestUnownedRetainedBlock), `network_filters` (PendingOwnership), `broker_service` (TestSessionPolicy), `test/audit_dart_ui_widgets_test.dart`. | La politique préparée reste persistée avec le kill switch, puisque c’est la protection voulue pendant la connexion ; seul son propriétaire ne l’est plus. Tant que le propriétaire d’un tunnel établi garde une session ouverte, son blocage reste en place (reprise administrateur possible). Une version 1.3.1 ou antérieure lit une intention en attente comme endommagée (retour arrière pendant une tentative : blocage conservé jusqu’à la récupération administrateur). À valider en VM : notifications d’alimentation, ouverture de session, invite UAC. |
| M7 | Corrigé | `windows/runner/update_security.cpp` (`PinDirectory`) : ancêtres ouverts avec `FILE_SHARE_READ \| FILE_SHARE_WRITE`, toujours sans `FILE_SHARE_DELETE`. Test `update_security` (renommage du dossier épinglé refusé ; renommage voisin, déplacement et lien dur acceptés). | — |
| M8 | Corrigé, à valider en VM | `network_protection_lifecycle.h` (`confine = kill_switch \|\| !prepared`) et `network_protection.cpp` : pendant le tunnel, IPv4, IPv6 et trafic transféré confinés au tunnel, kill switch ou non, dans la session dynamique ; une surveillance d’une seconde retire cette politique quand l’interface du tunnel disparaît ou que son lien reste coupé trois vérifications de suite. OpenVPN reçoit `redirect-gateway def1 block-local` hors tunnel fractionné (`openvpn_core_module.cpp`). Tests `network_filters` (KillSwitchOffConfinement, TunnelLifetime), `test/openvpn_contract_test.dart`. | Effet voulu et documenté : sans tunnel fractionné, le réseau local est injoignable pendant la connexion. À valider en VM : DHCP option 121, détection de la suppression d’un adaptateur WireGuardNT et du lien coupé ovpn-dco. |
| M9 | Corrigé | `network_protection.cpp`, `split_tunnel_policy.h` : en inclusion, les plages listées sont bloquées hors tunnel avec ou sans kill switch (poids 0xE, couches ALE et `IPFORWARD`). Les deux moteurs renvoient les plages non routées sous `split_tunnel_ranges_unrouted` (`wireguard_tunnel.cpp`, `openvpn_tunnel.cpp`) ; l’interface affiche un avis et l’aide de l’inclusion le dit. Tests `split_tunnel_policy` (UnroutedInclusions), `network_filters`, `test/audit_integration_contracts_test.dart`. | L’avis après connexion n’a pas de test de widget dédié. |
| M10 | Corrigé | `network_protection.cpp` : sans kill switch, aucun filtre persistant ; au démarrage, `RestoreNetworkProtection` retire une ancienne politique 1.3.1 sans kill switch avant toute requête (un échec conserve le blocage et empêche le démarrage). Messages de l’interface corrigés. Test `network_filters`. | À valider en VM (§10.7). |

## 4. Constats de gravité faible

### Chaîne d’approvisionnement et compilation

| Constat | Statut | Où | Reste |
| --- | --- | --- | --- |
| DLL WireGuard sans empreinte vérifiée ; `tunnel.dll` signée au nom de l’éditeur | Corrigé | `tools/BuildSupport.psm1` (`Assert-FuzeWireGuardDependency`, au bootstrap et en CI), éditeur WireGuard LLC épinglé dans `tools/dependency-pins.json`, `installer/InstallerTools.psm1` (seul un `tunnel.dll` à l’empreinte épinglée est signé ; `wireguard.dll` jamais), `tools/BuildProvenance.psm1`. Tests `bootstrap-tools-test.ps1`, `build-provenance-test.ps1`. | Pas testé avec un vrai `tunnel.dll` signé FuzeVPN. |
| Éditeur de mise à jour comparé par le seul nom ; manifeste protégé par TLS seulement | Partiellement corrigé, nécessite le backend | `windows/runner/update_security.cpp` : identité d’éditeur versionnée (nom, empreinte de la clé publique de la racine machine, EKU d’identité Artifact Signing). Test `update_security`. | La signature du manifeste de mise à jour dépend du backend. Si Microsoft change de racine Artifact Signing, les mises à jour automatiques seront refusées jusqu’à une installation manuelle (fail-closed). |
| Ni CFG ni CET ; `/W3 /WX-` ; `_HAS_EXCEPTIONS` mélangé | Partiellement corrigé | `windows/CMakeLists.txt`, `windows/runner/CMakeLists.txt`, `installer/CMakeLists.txt` : `/guard:cf` partout, `/guard:ehcont` sur x64 et ARM64 (arbre `windows/` et DLL d’actions personnalisées), `/CETCOMPAT` sur x64 ; OpenVPN 3 et miniz en `/W4 /WX` (suppressions ciblées, pragma limité autour des en-têtes amont) ; `_HAS_EXCEPTIONS=1` partout, harnais de fuzzing compris. Triplets vcpkg durcis (`tools/vcpkg-triplets/`). `tunnel.dll` (Go, non compatible CET) n’est plus chargée par le service : elle tourne uniquement dans `fuzevpn-tunnel.exe` (`windows/runner/tunnel_host_main.cpp`, `wireguard_tunnel_host.h`), image du service `WireGuardTunnel$FuzeVPN`, toujours liée en `/CETCOMPAT:NO`, qui n’importe que KERNEL32. `fuzevpn-service.exe` est désormais lié en `/CETCOMPAT` et refuse une connexion si le runtime Go est chargé dans son processus. Tests `pe_hardening` (`--cet`/`--no-cet`, `--ehcont`, `--no-go-tunnel`, `--kernel32-only`), `installer_pe_hardening`, `wireguard_tunnel_host`, `wireguard_local_identity`. | `fuzevpn_windows.exe` reste lié en `/CETCOMPAT:NO` (`FUZEVPN_CETCOMPAT_FOREIGN_RUNTIME_HOSTS`, qui ne concerne plus que l’interface) : aucune `flutter_windows.dll` du moteur Flutter épinglé n’est compatible CET. Les DLL OpenSSL, lz4 et fmt présentes ne sont pas marquées CET : elles doivent être reconstruites avec le triplet durci. Non vérifié sur machine réelle : connexion WireGuard via `fuzevpn-tunnel.exe`, service sous CET appliqué, ARM64, MSI et signature de production. |
| OpenSSL sans `no-autoload-config` | Corrigé | `third_party/openvpn3-core/fuzevpn-vcpkg-overlays/openssl/` : OpenSSL 3.5.10 LTS, `no-autoload-config` inconditionnel. `test/dependency_lock_test.dart` vérifie la version et l’empreinte de l’archive. | Aucun test ne vérifie la présence de `no-autoload-config` dans le port. |
| Révocation Authenticode des mises à jour depuis le cache | Corrigé | `update_security.cpp` (mode strict : statut de révocation connu exigé, sinon `CERT_E_REVOCATION_FAILURE`), appliqué aux paquets d’installation et aux exécutables du ZIP portable ; message dédié dans l’interface. Test `update_security`. | Chemin hors ligne non exercé sur un vrai réseau. |
| Moteur Flutter x64, NuGet WiX et `vcpkg.exe` non épinglés | Corrigé | `tools/dependency-pins.json` (`vcpkg_tool`, `flutter_host_artifacts`, `flutter_artifact_trees`, `wix_nuget_packages`), `tools/BuildSupport.psm1` (`Initialize-FuzePinnedDartSdk`, `Sync-FuzeFlutterArtifacts`), flux NuGet verrouillé dans `installer/build-wix-architectures.ps1`. Test `bootstrap-tools-test.ps1`. | — |
| Modifications locales d’OpenVPN 3 non inventoriées | Corrigé | `third_party/openvpn3-core/fuzevpn-patches/` : base amont `566cd3a5` + série de 6 correctifs, `FUZEVPN-LOCAL-CHANGES.md`, `verify.ps1` appelé par `tools/tests/openvpn-licensing-test.ps1` en CI. | — |

### Frontière de privilèges et déni de service local

| Constat | Statut | Où | Reste |
| --- | --- | --- | --- |
| Assistant portable élevé relisant son manifeste sur disque | Corrigé | `windows/runner/portable_runtime.cpp`, `portable_runtime_main.cpp` : manifeste lu dans l’image en mémoire, `IsRunningImage` vérifie que le fichier épinglé est l’image en cours. Test `portable_runtime`. | Non exercé dans un vrai démarrage portable élevé, ni sur FAT, exFAT ou un volume réseau (fail-closed). |
| `ProgramData\FuzeVPN` et `FuzeVPN-Updates` créables à l’avance | Corrigé | `windows/runner/installation_security.h` (`RepairPrecreatedDirectory` : un dossier non protégé est renommé à l’écart par handle puis recréé, jamais modifié sur place), `installer/custom_actions.cpp` + `installer/protected_data_directories.h` (création par handle au mieux, plus de `CreateFolder`/`PermissionEx` MSI par chemin). Tests `update_security` (TestDirectoryRepair), `installer_machine_data`, `installer_machine_data_test.ps1`. | La branche élevée de TestDirectoryRepair n’a été exécutée qu’en session non élevée (elle s’exécute en CI élevée). Un compte qui garde un handle ouvert peut encore empêcher le moteur d’utiliser ce dossier (fail-closed), plus l’installation. |
| Mutex `Global\` créables par un autre compte | Corrigé | `windows/runner/runtime_namespace.h`, `service_handoff_mutex.h`, `portable_runtime.cpp`, `diagnostics_store.cpp` : espaces de noms privés (administrateurs ; compte courant pour les diagnostics). Tests `windows/runner/tests/runtime_namespace_test.h`, `windows/runner/tests/portable_service_lease_test_support.cpp`. | — |
| Canal à instance unique bloqué 75 s par un client muet | Corrigé | `windows/runner/broker_pipe_server.h`, `privileged_broker.cpp` : le canal de requêtes du service a 4 instances (`kServiceRequestPipeInstances`), chacune servie par son propre thread, armées avant la publication du nom et gardées toute la vie du service ; au plus 2 instances par compte Windows (`kMaxConnectionsPerAccount`, compte lu sur le jeton du client avant l’authentification) ; 5 s pour lire la requête, 10 s pour la réponse et l’accusé. Test `native_security` (TestConcurrentServiceInstances). | Le travail privilégié reste sérialisé par une porte commune ; un canal d’annulation séparé couvre l’opération en cours. Plusieurs comptes ensemble peuvent encore occuper toutes les instances, chaque connexion restant bornée par ces délais. |
| `InstalledServiceLease::Restore` sans fin | Corrigé | `windows/runner/portable_service_lease.cpp` : attente bornée, service relancé considéré comme restauré, enregistrement obsolète effacé. Test `windows/runner/tests/portable_service_lease_test_support.cpp`. | — |
| Règle NRPT orpheline si le PID est réattribué | Corrigé | `windows/runner/openvpn_nrpt_owner.h`, `openvpn_core_module.cpp` : heure de création comparée sans ouvrir le processus ; même sonde pour les routes journalisées. Test `openvpn_maintenance`. | `ReclaimOrphanedDcoAdapter` (arbre OpenVPN 3) garde l’ancienne sonde ; elle refuse seulement de réutiliser un adaptateur (fail-closed). |
| Tunnel WireGuard orphelin après `START_PENDING` | Corrigé | `windows/runner/wireguard_service_control.h` : arrêt renvoyé jusqu’à son acceptation, attente bornée de `STOPPED` ; réserve de nettoyage avant l’échéance. Test `wireguard_local_identity` (TestStartPendingStop). | Non validé avec les délais réels du SCM. |

### Réseau

| Constat | Statut | Où | Reste |
| --- | --- | --- | --- |
| Résolution de l’API repartant en clair si le DNS du tunnel est lent | Corrigé | `windows/runner/api_bootstrap_resolver.cpp` : seule la carte du tunnel est interrogée quand elle existe et est active. Test `api_resolver_adapters`. | — |
| Endpoint résolu par le DNS local retiré des routes (TunnelCrack ServerIP) | Corrigé | `split_tunnel_policy.h`, `network_protection.cpp` : les plages incluses sont bloquées hors tunnel ; seul le moteur joint l’endpoint en clair. Une réponse DNS falsifiée provoque un échec, pas une fuite. Test `network_filters`. | Atténuation différente de la proposition littérale de l’audit (ne pas soustraire), qui aurait créé une boucle de poignée de main. |
| Permis WFP par application sans destination ni port | Corrigé | `network_protection.cpp` : le transport UDP du moteur et de l’hôte du tunnel WireGuard (`fuzevpn-tunnel.exe`) n’admet, en sortie comme en entrée, que les points de terminaison de la connexion en cours, dans la session dynamique. Le service les déclare pour chaque demande de connexion autorisée (`DeclareNetworkProtectionEngineEndpoints`, `privileged_broker.cpp` ; OpenVPN avec le port fixe 1194 du profil généré) ; pour un nom d’hôte WireGuard, `ConnectTunnel` (`wireguard_tunnel.cpp`) les remplace par les adresses résolues avant le premier candidat (`ApplyNetworkProtectionEngineEndpoints`) ; un échec fait échouer la connexion en `network_protection_failure` et garde la politique préparée. Résolution d’amorçage du moteur limitée au port 53 (UDP, repli TCP). Interface limitée à TCP 443 en phase préparée, vers les adresses de l’API renvoyées par le résolveur (`RecordNetworkProtectionApiAddresses`). Tests `network_filters` (ApplicationExceptions, WireGuardTunnelHost, EngineTransport), `wireguard_local_identity` (TestEngineEndpointsNarrowed). | Le DNS d’amorçage reste permis vers tout résolveur (ils suivent les cartes réseau). Tant qu’aucune demande de connexion d’un protocole n’a atteint sa préparation dans le processus du service (par exemple la préparation de l’interface avant sa première demande), son transport admet encore tout UDP. À valider en VM. |
| `AllowedIPs` WireGuard de la forme historique non imposés | Corrigé | `wireguard_tunnel.cpp` (`IsValidConfiguration` : exactement `0.0.0.0/0`, ou `0.0.0.0/0, ::/0`), `lib/core/models.dart` (refus à l’analyse). Test `wireguard_local_identity` (TestAllowedIpsFullTunnel). | — |
| Descripteur WFP lisible par tous sur tous les objets | Corrigé | `network_protection.cpp`, `network_protection_persistence.h` : deux descripteurs, lecture pour tous sur le seul filtre d’intention ; DACL réappliquée au fournisseur et au sous-calque hérités de 1.3.1. Test `network_filters` (DescriptorScope). | À valider en VM : BFE accepte la DACL sur des objets existants. |

### Secrets et compte

| Constat | Statut | Où | Reste |
| --- | --- | --- | --- |
| Déconnexion du compte sans oubli de l’appareil | Corrigé | `lib/app_controller.dart` (`signOutAndForgetDevice`), `lib/controller/device_flow.dart`, `lib/app_shell.dart` (« Se déconnecter et oublier cet appareil »). Tests `test/audit_v131_controller_test.dart`, `test/audit_dart_ui_widgets_test.dart`. | — |
| Session classique jamais révoquée ; erreurs non rejouées | Corrigé | `lib/core/session_renewal.dart` : révocation des deux types de session, enregistrée avant envoi, rejouée au démarrage, après connexion et sur appel authentifié ; renouvellement en attente rejoué avant la révocation. Clé `pending_session_revocations` autorisée dans `windows/runner/secure_store_channel.cpp`. Tests `test/session_renewal_test.dart`, `native_security`. | Le rejeu d’un renouvellement suppose que le serveur répond de façon idempotente au même identifiant de requête. |
| Configuration WireGuard en clair ; copies de clés non effacées | Corrigé | `wireguard_tunnel.cpp` (configuration écrasée puis supprimée dès `RUNNING`, avec reprises et événement `config_removal_failed`), `wireguard_config_storage.h`, `openvpn_core_module.cpp` et `openvpn_identity_record.h` (tampons effacés sur toute leur capacité). Tests `wireguard_local_identity` (TestConfigurationScrub), `wireguard_config_storage`, `test/openvpn_contract_test.dart`. | Le fichier existe encore quelques secondes, entre l’écriture et `RUNNING` (ACL SYSTEM/administrateurs). Un effacement sur SSD n’est pas garanti physiquement. Les copies internes d’OpenVPN 3 dépendent du code tiers. |
| Fichiers temporaires DPAPI jamais purgés | Corrigé | `secure_store_channel.cpp`, `protected_store.h` : purge au démarrage et dans `DeleteSecret`. Test `windows/runner/tests/native_store_test_support.cpp`. | — |
| Liaison d’appareil effacée sur échec de la liste | Corrigé | `lib/controller/device_flow.dart` (`refreshDevices`). Test `test/audit_v131_controller_test.dart`. | — |

### Application : robustesse et ergonomie

| Constat | Statut | Où (tests) |
| --- | --- | --- |
| Migration d’emplacement sans suivi (120 s, annulation, jeton illisible) | Corrigé | `lib/controller/location_migration_flow.dart`, `lib/controller/location_migration_tracker.dart` ; `test/location_selection_recovery_test.dart` |
| Migration : Connecter perdu ; 404 laissant « la préparation continue » | Corrigé | idem |
| Échec de suspension ou de préparation lors d’un changement d’emplacement | Corrigé | idem |
| Protection « inconnue » traitée comme « absente » | Corrigé | `test/audit_v131_controller_test.dart` |
| Échec de préparation WFP sur tunnel sain affiché « bloqué » | Corrigé | `lib/core/connection_state_machine.dart` (transition préparation → connecté) ; `test/connection_state_machine_test.dart`, `test/audit_v131_controller_test.dart` |
| Repli WireGuard → OpenVPN sans contrôle d’emplacement | Corrigé | `test/location_selection_recovery_test.dart` |
| Reconnexion juste après un Déconnecter explicite ou « Terminer la déconnexion » | Corrigé | `lib/diagnostic_integration.dart` ; `test/audit_v131_controller_test.dart`, `test/diagnostics_integration_test.dart` |
| Reconnexion automatique non rétablie après une mise à jour abandonnée | Corrigé | `test/audit_v131_controller_test.dart` |
| Connexion automatique au lancement perdue | Corrigé | `test/audit_v131_controller_test.dart` |
| `revokeDevice` renvoyant le résultat d’un autre appareil ; état orphelin | Corrigé | `test/audit_v131_controller_test.dart` |
| Fausse alerte « interruption inattendue » | Corrigé | `lib/core/vpn_notification_policy.dart`, `lib/core/tray_controller.dart` ; `test/vpn_notification_policy_test.dart`, `test/tray_state_notifications_test.dart` |
| Pas de notification d’échec sous kill switch ; icône sans état | Corrigé | badge par état dans `third_party/tray_manager/` ; mêmes tests, `tray_icon_recovery` |
| Icône de notification jamais rétablie | Corrigé | `third_party/tray_manager/windows/tray_manager_plugin.cpp` (reprises, `TaskbarCreated`) ; `tray_icon_recovery` |
| Quitter en portable après un arrêt échoué ; `WM_ENDSESSION` non traité | Corrigé, à valider sur Windows réel | `lib/app_exit.dart`, `windows/runner/flutter_window.cpp` (nettoyage à `WM_ENDSESSION(TRUE)` seulement) ; `test/audit_dart_ui_fixes_test.dart`, `test/app_exit_test.dart` |
| Annulation non interruptive ; reconnexion d’un tunnel sain sur indice réseau | Corrigé, non exercé sur un vrai tunnel | `windows/runner/connect_cancellation.h`, `privileged_broker.cpp` (canal d’annulation), `wireguard_tunnel.cpp`, `openvpn_core_module.cpp` (attentes interruptibles, `connection_cancelled`), routage `cancelConnect` ; `broker_service`, `wireguard_local_identity`, `test/connectivity_recovery_test.dart` |
| Pas de gestionnaire d’erreurs Dart global ; réveil perdu du canal de mise à jour | Corrigé | `lib/main.dart` ; `windows/runner/update_channel.cpp` (sans test exécutable, lié au canal Flutter) ; `test/audit_dart_ui_fixes_test.dart` |
| File de renouvellement bloquante ~120 s ; `HTTPS_PROXY` | Corrigé | `lib/core/session_renewal.dart` (budget de 10 s), `lib/core/api_client.dart` (connexion directe à l’API épinglée) ; `test/session_renewal_test.dart` |
| Flèches doublement inversées en RTL | Corrigé | `lib/locations_page.dart` ; `test/location_hierarchy_ui_test.dart` |
| Désinstallation incomplète (pilote, dossiers, sauvegardes portables) | Corrigé, à valider en VM | `installer/custom_actions.cpp` (`RemoveMachineData`, `ReportUninstallRestart`), `windows/runner/update_main.cpp` (suppression de `.FuzeVPN-backup-<nonce>` après une mise à jour portable réussie) ; `installer_machine_data`, `installer_machine_data_test.ps1` |

### Documentation et licences

| Constat | Statut | Où |
| --- | --- | --- |
| La mise à jour intégrée lève le kill switch sans le dire | Corrigé | Dialogue de confirmation (`lib/windows_update_panel.dart`, tous les catalogues), `docs/network-protection-recovery.md` (« Mise à jour intégrée »), `docs/distribution.md` |
| `LICENSING.md` promet un tag par version | Corrigé | `LICENSING.md` (« Source tags of published releases ») : liste exacte des versions taggées et non taggées, aucun tag créé après coup, engagement de tag pour chaque version publiée après 1.3.1 ; étape ajoutée à `docs/releasing.md`. Les sources de 1.0.9 à 1.0.15 restent absentes de l’historique. |

## 5. Observations

| Observation | Statut | Commentaire |
| --- | --- | --- |
| Téléchargement des mises à jour sans proxy ; Burn en intégrité élevée | Observation | Inchangé, choix assumé. L’API ignore désormais aussi les variables de proxy (voir section 4). |
| Diagnostic automatique envoyant le rapport complet étiqueté `manual` ; libellé sans compteurs | Corrigé | `lib/diagnostic_integration.dart` : le rapport complet n’est envoyé que sur **Envoyer** ; libellé mentionnant compteurs et journaux (`lib/diagnostics_panel.dart`, catalogues). `docs/diagnostics.md` mis à jour. |
| Secrets protégés par DPAPI au niveau utilisateur | Non corrigé | Limite de conception : tout code du même compte peut les lire. Documenté dans `docs/architecture.md`. |
| Pas d’épinglage de certificat pour l’API | Non corrigé | Inchangé ; la confiance repose sur le magasin Windows et la récupération stricte de la chaîne (`docs/diagnostics.md`). |
| Chemin « broker de développement » évalué à l’exécution ; `CanSkipProtectedInstallation` sans appelant | Corrigé | `windows/runner/broker_development_policy.h` : le broker élevé non signé et le commutateur `--fuzevpn-privileged-broker` ne sont compilés que sous `#if FUZEVPN_DEVELOPMENT_BROKER` (option CMake `FUZEVPN_ALLOW_PORTABLE_DEV`, activée seulement par `-DevTest`) : un binaire de la politique de production ne les contient pas. `CanSkipProtectedInstallation` est supprimée. Test `native_security_production` (même suite compilée avec `FUZEVPN_ALLOW_PORTABLE_DEV=0`) ; job `native-production` de `ci.yml`. |
| `SECURITY.md` conditionnel, sans version supportée | Corrigé | `SECURITY.md` : signalement privé activé, versions 1.3.x supportées. |
| Documentation figée à 1.0.6-1.0.8 | Corrigé | `README.md`, `README.fr.md`, `CONTRIBUTING.md`, `docs/*.md` mis à jour ; `docs/windows-qa-fixes.md` marqué historique. |
| Notice BSD-3 des modèles Flutter absente des paquets | Corrigé | `licenses/Flutter-BSD-3-Clause.txt` est copié dans le dossier `licenses` de la compilation (`tools/package-native-notices.cmake`) et exigé par `tools/build-windows-installer.ps1` et `tools/build-windows-portable.ps1` ; contrôlé par `tools/tests/openvpn-licensing-test.ps1` et, après installation, par `tools/tests/installer-lifecycle-test.ps1`. `THIRD_PARTY_NOTICES.md` le situe encore « in the source repository ». |
| En-têtes de licence manquants dans les ajouts à OpenVPN 3 | Corrigé | En-têtes SPDX dans les 13 fichiers via le correctif 0001, contrôlés par `verify.ps1`. |
| Langue MSI `mg` perdue | Corrigé | `installer/language_selection.h` ; test `installer_localization`. |
| Trois constats réfutés | Observation | Aucune action. |

## 6. Tests et intégration continue

| Lacune | Statut | Où / reste |
| --- | --- | --- |
| Autorisation de l’appelant vérifiée par recherche de texte | Corrigé | `native_security` exécute `IsAuthorizedUiImage`, `ServiceClientToken` sur un vrai canal et `IsElevatedAdministratorToken` sur de vrais jetons. |
| Comportement fail-closed des moteurs vérifié sur le texte source | Partiellement corrigé | `wireguard_local_identity` exécute le vrai `wireguard_tunnel.cpp` (`ConnectTunnel`) contre des doubles du SCM, du magasin et de WFP, restriction du transport aux adresses résolues comprise. L’ordre fail-closed d’OpenVPN est extrait dans `windows/runner/openvpn_connect_sequence.h`, exécuté avec des doubles par `openvpn_safety` (`windows/tests/openvpn_connect_sequence_test.h`) ; `openvpn_core_connect` (`windows/tests/openvpn_core_connect_test.cpp`) exécute le vrai `openvpn_core_module.cpp` (`ConnectLocked`, `CoreProtectionMachine`, `Client`, arrêt) contre des doubles de la protection réseau, du magasin et du pilote DCO, la boucle d’OpenVPN 3 étant remplacée par une boucle scriptée. Reste : aucun test n’exécute la vraie boucle d’OpenVPN 3 ni le vrai moteur de filtrage (VM). |
| Branches « paquet signé » des mises à jour jamais exécutées | Corrigé | Test `update_signed_package` (`windows/tests/update_signed_package_test.cpp`, pilote `update_signed_package_test.ps1`), exécuté par CTest dans `ci.yml` : des copies signées Authenticode pendant le test, par des certificats jetables créés dans `Cert:\CurrentUser\My` puis supprimés, passent par les vrais `TrustedPublisher`, `VerifyBundle` et `SamePublisher` ; seule la confiance dans la racine de test est simulée, sans toucher à un magasin de racines. Pas encore exécuté avec un certificat Artifact Signing réel. |
| Ni fuzzing, ni sanitizer, ni analyse statique C++ | Corrigé (workflows pas encore exécutés sur GitHub) | `windows/fuzz/` : 10 harnais libFuzzer + ASan sur le code de production (protocole et codec du canal, DNS, ZIP, PEM, manifeste portable, certificats TLS, enregistrements persistés, textes réseau, instantané de diagnostic). `.github/workflows/fuzz.yml` : rejeu des graines et 60 s par harnais à chaque push et pull request ; fuzzing prolongé et suite native complète sous ASan (`windows/fuzz/run-asan-native-tests.ps1`, job `asan-native-tests`) chaque nuit et à la demande. `.github/workflows/codeql.yml` (C/C++ en mode `none`, moins précis qu’une analyse avec compilation). |
| CI limitée à `DevTest` | Corrigé | Job `native-production` de `ci.yml`. |
| Actions MSI et parcours d’installation jamais exécutés | Partiellement corrigé (workflow pas encore exécuté sur GitHub) | `.github/workflows/installer-lifecycle.yml` et `tools/tests/installer-lifecycle-test.ps1`, sur un runner GitHub jetable seulement : installation, mise à niveau, réparation et désinstallation de vrais MSI (politique de développement, non signés) avec `msiexec /l*v`, contrôle du service et de sa DACL, des ACL du dossier d’installation et de ProgramData, et de l’absence de service, dossier, paquet de pilote ou adaptateur après désinstallation ; mise à niveau depuis la dernière version publiée en mode consultatif. Déclenché sur `main` et sur les pull requests qui touchent l’installation ou la compilation. Les fonctions par handle (`protected_data_directories.h`) sont aussi exécutées par `installer_machine_data`, l’ordonnancement MSI vérifié statiquement (`installer_machine_data_test.ps1`). Reste : aucun rollback n’est exercé, ni un MSI signé en production. |
| ARM64 jamais exécuté | Corrigé (pas encore exécuté sur GitHub) | Job `native-arm64-tests` sur `windows-11-arm`. |
| Test natif orphelin ; `dependency_lock_test` ignoré | Corrigé | `maintenance_process_wait` enregistré ; `test/dependency_lock_test.dart` exécuté et exigé dans le job natif. |
| Contrat Dart / natif jamais vérifié de bout en bout | Partiellement corrigé | `test/native_channel_contract_test.dart` : une seule source, `test/fixtures/native_channel_contract.json` (canaux, méthodes, appels natif → Dart, codes d’erreur, vocabulaire de trace), vérifiée contre les ponts Dart et contre les sources du runner qui enregistrent et servent chaque canal ; toute dérive d’un côté échoue. Autres contrôles : `test/audit_integration_contracts_test.dart`, `test/windows_service_contract_test.dart`, tests natifs. Le contrat est vérifié sur le texte source : aucun test ne relie l’interface en exécution au service réel. |

## 7. Maintenabilité

`AppController` est découpé : `lib/app_controller.dart` compte 6 117 lignes
(7 671 en 1.3.1). L’état propre à chaque domaine vit dans des classes de
`lib/controller/` (`account_session.dart`, `app_preferences.dart`,
`controller_trace.dart`, `device_registry.dart`,
`location_migration_tracker.dart`), et les étapes qui doivent partager la
machine d’état des connexions dans des extensions de la même bibliothèque
(`session_flow.dart`, `device_flow.dart`, `location_migration_flow.dart`,
fichiers `part`). Test `test/controller_collaborators_test.dart`.

Les règles d’analyse Dart sont durcies au-delà de `flutter_lints`
(`analysis_options.yaml` : `unawaited_futures`, `discarded_futures`,
`avoid_dynamic_calls`, `cancel_subscriptions`, `close_sinks`, etc.). Reste :
`AppController` garde l’orchestration des commandes VPN et reste le plus gros
fichier de l’interface.

## 8. Dépôt GitHub et publication

Ces réglages ne se changent pas par un fichier du dépôt. Un administrateur du
dépôt `FuzeVPN/windows-app` doit les appliquer ; leur état actuel n’a pas été
revérifié depuis l’audit.

| Élément | Statut | Réglage exact |
| --- | --- | --- |
| Signalement privé de vulnérabilités | Déjà activé | Settings → Advanced Security → *Private vulnerability reporting* : laisser activé. `SECURITY.md` le dit désormais. |
| Analyse des secrets et protection au push | Réglages GitHub | Settings → Advanced Security → *Secret Protection* : activer *Secret scanning*, puis *Push protection*. |
| Mises à jour de sécurité Dependabot | Réglages GitHub | Settings → Advanced Security → *Dependabot* : laisser *Dependabot alerts* activé, activer *Dependabot security updates* (et, au choix, *Grouped security updates*). vcpkg et les binaires commités ne sont pas couverts par Dependabot ; ils le sont par `tools/dependency-pins.json` et les contrôles du bootstrap, et leurs avis restent à suivre à la main. `.github/dependabot.yml` est ajouté au dépôt : actions GitHub (mises à jour de version groupées, délai de 7 jours) et paquets `pub` (mises à jour de sécurité seulement). Il ne remplace pas l’activation des réglages ci-dessus. |
| Analyse de code | Corrigé dans le dépôt | `.github/workflows/codeql.yml` (configuration avancée). Ne pas activer la *Default setup* de CodeQL en parallèle : GitHub refuse les résultats d’une configuration avancée quand la configuration par défaut est active. |
| Protection de `main` | Réglages GitHub | Settings → Rules → Rulesets → nouveau *branch ruleset* ciblant `main` (ou règle de branche classique équivalente) : liste de contournement vide (les administrateurs ne sont plus exemptés ; en règle classique, *Do not allow bypassing the above settings*) ; *Restrict deletions* et *Block force pushes* ; *Require a pull request before merging* avec 1 approbation, *Dismiss stale pull request approvals when new commits are pushed*, *Require approval of the most recent reviewable push*, *Require conversation resolution before merging* ; *Require status checks to pass* et *Require branches to be up to date*, avec les contrôles « Flutter, analysis and translations », « Native development build (x64) », « Native development build (arm64) », « Native tests on ARM64 », « Native production-policy build (x64, unsigned) », « CodeQL (c-cpp) », « CodeQL (actions) » et « Fuzz harnesses (seed replay + 60 s each) » ; *Require code scanning results* (CodeQL, seuil d’alerte de sécurité *High or higher*). Une approbation obligatoire suppose un second mainteneur : l’auteur d’une pull request ne peut pas l’approuver lui-même. |
| Signature des commits | Réglages GitHub | Dans le même ruleset : *Require signed commits*. Chaque mainteneur configure une clé de signature GPG ou SSH (Settings du compte → SSH and GPG keys, *Vigilant mode* conseillé). |
| Tags de version | Réglages GitHub | Nouveau *tag ruleset* ciblant `refs/tags/v*` : *Restrict updates* et *Restrict deletions*, et *Restrict creations* avec les seuls responsables de publication en contournement. Il garantit l’engagement de `LICENSING.md` (tags jamais déplacés ni supprimés). |
| Actions épinglées par SHA sans obligation | Réglages GitHub | Settings → Actions → General : activer *Require actions to be pinned to a full-length commit SHA* ; dans *Actions permissions*, n’autoriser que les actions de GitHub (`actions/*`, `github/codeql-action/*`) ; garder *Workflow permissions* en lecture seule et désactiver *Allow GitHub Actions to create and approve pull requests*. |
| Publications : empreintes non signées, pas d’attestation de provenance, construction sur un poste | Réglages GitHub, non corrigé | Settings → General → *Releases* : activer *Enable release immutability* (publications immuables). Une attestation de provenance GitHub (`actions/attest-build-provenance`) exige que la construction tourne dans GitHub Actions ; la construction actuelle sur poste, signée par Artifact Signing, ne peut pas en produire. Deux voies, non réalisées : déplacer la construction de publication dans un workflow avec identité fédérée vers Azure Artifact Signing et y attester les six paquets, ou, à défaut, publier avec `SHA256SUMS.txt` un catalogue signé (`New-FileCatalog` puis signature Artifact Signing). |

## 9. Composants tiers

| Composant | 1.3.1 | Maintenant | Statut |
| --- | --- | --- | --- |
| Flutter / Dart | 3.44.9 / 3.12.2 | 3.47.9 / 3.13.7 | Corrigé (GHSA-frr6-h895-5pxp). Le test de récupération TLS suit le nouveau comportement du rappel de Dart 3.13. |
| OpenVPN 3 Core | instantané master du 5 août 2026 | `566cd3a5` (fusion de la `release/3.11.8` signée) + 6 correctifs FuzeVPN | Corrigé (CVE-2026-106017) ; test de régression `openvpn_remote_cert`. Les certificats des serveurs OpenVPN doivent porter l’usage de clé et l’EKU `serverAuth` ; test de bout en bout requis avant publication (`docs/releasing.md`). |
| ovpn-dco-win | 2.8.13 | 2.8.15 | Corrigé (CVE-2026-115402) ; voir M3. 2.8.7 reste dans le dépôt comme témoin négatif de test. |
| OpenSSL | 3.6.5 | 3.5.10 LTS | Corrigé, avec `no-autoload-config`. |
| Go (`tunnel.dll`) | 1.27.1 | 1.27.4 | Corrigé ; construction reproductible vérifiée. |
| miniz | 3.1.0 | 3.1.2 | Corrigé ; test `miniz_inflate` (échoue avec 3.1.0). |
| WireGuardNT / wireguard-windows | 1.1 / 1.1.1 | inchangés | Rien à faire ; suivre la prochaine version (correctif de course du handshake). |
| WiX / .NET SDK | 7.0.0 / 9.0.319 | 7.0.1 / 10.0.404 LTS | Corrigé ; archive de sources WiX régénérée. |
| lz4, asio, fmt, jsoncpp, xxhash, paquets Dart | — | inchangés | Aucun avis applicable. Asio 1.36.0 est construit sans la série de correctifs Asio d’OpenVPN (écart suivi). |
| `tray_manager` | fork de 0.5.3 | fork de 0.5.3, correctifs inventoriés | Partiellement corrigé : `third_party/tray_manager/FUZEVPN-PATCHES.md` liste chaque écart et passe en revue les changements amont jusqu’à 0.8.3 (correctif des processus élevés, #110, rétroporté sous une forme plus étroite) ; `fuzevpn-verify-upstream.ps1` vérifie que le fork n’est que l’archive pub.dev épinglée de 0.5.3 plus ces écarts (test CTest `tray_manager_fork` et `ci.yml`, accès réseau à pub.dev requis). Pas de passage à 0.8.3 : depuis 0.7.0, l’amont est une réécriture sur `cnativeapi` sans code Windows à rebaser (raisons dans `FUZEVPN-PATCHES.md`). |

## 10. Validations restant à faire en machine virtuelle

1. M1 : WSL2 en NAT, Hyper-V (Default Switch) et partage de connexion, kill
   switch armé sans tunnel ; capture sur la carte physique ; filtres
   `BOOTTIME` des couches `IPFORWARD` acceptés au redémarrage ; bail DHCP et
   DNS de l’hôte pour un invité démarré pendant le tunnel.
2. M2 : session expirée tunnel monté, puis connexion à un autre compte :
   refus, filtres intacts (`netsh wfp show filters`).
3. M3 : VM passée de 1.0.8 (OpenVPN utilisé) à la nouvelle version :
   `pnputil` doit montrer 2.8.15 lié sans connexion OpenVPN ; second
   adaptateur lié à une autre version ; désinstallation avec et sans autre
   produit OpenVPN ; code 3010.
4. M5 : ouverture et fermeture du canal avant l’écoute en compte standard.
5. M6 et M4 : deux comptes (fermeture de session, redémarrage, veille,
   démarrage rapide, reprise administrateur) ; injection dans l’interface
   signée.
6. M7 : version portable connectée, renommage dans Téléchargements.
7. M8, M9, M10 : DHCP pirate (option 121), plage IPv6 incluse sur un
   emplacement IPv4, redémarrage VPN connecté, suppression de l’adaptateur
   WireGuardNT et lien coupé ovpn-dco sans kill switch.
8. Continuité du filtrage au démarrage de Windows ; acceptation par BFE de la
   DACL réappliquée ; lecture de l’intention par un compte standard.
9. Annulation d’une connexion en cours (WireGuard et OpenVPN), fin de session
   Windows avec une copie portable connectée, arrêt annulé.
10. Binaires publiés : drapeaux PE (CFG, CET), signatures, horodatages ;
    connexion réelle avec les DLL OpenSSL, lz4 et fmt durcies ; ARM64 sur
    matériel réel.
