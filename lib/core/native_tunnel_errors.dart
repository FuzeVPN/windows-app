// SPDX-License-Identifier: MPL-2.0

/// User-facing (French source, catalogued) messages for the stable error
/// codes the Windows runner returns on the WireGuard and OpenVPN channels.
///
/// The codes come from `windows/runner` (wireguard_tunnel.cpp PublicFailure,
/// openvpn_core_module.cpp failures, privileged_broker.cpp forwarding) and
/// are listed per channel in test/fixtures/native_channel_contract.json,
/// which test/native_channel_contract_test.dart checks against both sides.
library;

import 'dart:io';

import 'package:flutter/foundation.dart' show visibleForTesting;

/// The user interrupted the native connect or dismissed Windows elevation.
const connectionCancelledCode = 'connection_cancelled';

/// Native code of an identity change refused because a tunnel or a
/// protection of the current identity is still active.
const tunnelActiveCode = 'tunnel_active';

/// A portable copy found the installed service holding the VPN or a kill
/// switch it does not hand over: only the installed application stops it.
const installedCopyActiveCode = 'installed_copy_active';

/// The refusals of a portable copy's elevated helper that no other try alone
/// settles, whatever the protocol: each says what to do.
const portableRefusalCodes = <String>{
  installedCopyActiveCode,
  portableFileUnavailableCode,
  portableFolderUnsupportedCode,
};

/// Shown in place of a failure when a cancelled connect leaves nothing
/// running; a retained kill switch uses [connectionCancelledBlockedMessage].
const connectionCancelledMessage = 'La connexion VPN a été annulée.';
const connectionCancelledBlockedMessage =
    'La connexion VPN a été annulée. Le kill switch bloque toujours le trafic réseau.';

/// Shown as a failure would be while work goes on: the connection page knows
/// by these texts that nothing failed.
const openVpnPreparationMessage =
    'La préparation OpenVPN continue. Le kill switch bloque le trafic jusqu’à la connexion ou une déconnexion explicite.';
const locationChangeBlockedMessage =
    'Le changement de serveur continue. Le kill switch bloque le trafic jusqu’à la reconnexion ou une déconnexion explicite.';
const locationChangeMessage = 'Changement de serveur en cours…';

/// The portable copy runs from a network drive, a SUBST drive or a folder
/// reached through a link: its engine never starts from there.
const portableFolderUnsupportedCode = 'portable_folder_unsupported';
const portableFolderUnsupportedMessage =
    'Le VPN ne peut pas démarrer depuis ce dossier. Quittez FuzeVPN, déplacez son dossier sur un disque de cet ordinateur, puis rouvrez-le.';

/// The file this program was opened from.
@visibleForTesting
String applicationPath = Platform.resolvedExecutable;

/// Opened from a `\\server\share` path, the portable copy can neither be
/// recognized nor start its engine. The native side then only answers with
/// `runtime_detection_failed` or `broker_unavailable`, whose usual advice, to
/// install FuzeVPN again, never helps there.
bool get _openedFromNetworkShare {
  final path = applicationPath.toUpperCase();
  return path.startsWith(r'\\?\UNC\') ||
      path.startsWith(r'\\') && !path.startsWith(RegExp(r'\\\\[?.]\\'));
}

/// The two answers that a copy opened from a network share gets instead of
/// [portableFolderUnsupportedCode].
bool isNetworkShareRefusal(String? code) =>
    (code == 'broker_unavailable' || code == 'runtime_detection_failed') &&
    _openedFromNetworkShare;

/// A file of the portable copy is missing, held by another program or not the
/// published one: its engine never starts without it.
const portableFileUnavailableCode = 'portable_file_unavailable';
const portableFileUnavailableMessage =
    'Un fichier de cette copie portable manque, est bloqué ou a été modifié. Vérifiez la quarantaine de votre antivirus et réessayez, ou téléchargez de nouveau FuzeVPN depuis son site.';

const otherSessionMessage =
    'Le VPN est utilisé par une autre session Windows. Fermez-le depuis cette session pour continuer.';
const installedCopyActiveMessage =
    'La version installée de FuzeVPN utilise déjà le VPN ou garde sa protection. Quittez cette copie portable, ouvrez la version installée, puis choisissez Déconnecter.';
const localIdentityUnavailableMessage =
    'L’identité VPN enregistrée sur ce PC est illisible. Créez-en une nouvelle pour cet appareil uniquement.';

/// Included IPv6 ranges in a tunnel without IPv6, because of the location, the
/// IPv4-only setting or this computer: the service blocks them outside the
/// tunnel instead of letting them out in clear.
const splitTunnelRangesUnroutedMessage =
    'Cette connexion VPN ne transporte pas l’IPv6 : les plages IPv6 de la liste restent bloquées tant que le VPN est connecté.';

/// The tunnel was up, but the service could not send the DNS questions of
/// the PC through it, for example because Windows refused the rule. A cause
/// the user can name has its own code (see [splitTunnelResolverErrorCodes]).
const splitTunnelDomainsFailedCode = 'split_tunnel_domains_failed';
const splitTunnelDomainsFailedMessage =
    'Les domaines du tunnel fractionné n’ont pas pu être appliqués. Fermez les autres programmes qui gèrent le DNS ou retirez ces domaines de la liste, puis réessayez.';

/// The local resolver of the split tunnel's domains could not start: every
/// attempt fails until the user acts, with the kill switch or without it.
const splitTunnelResolverErrorCodes = {
  splitTunnelDomainsFailedCode,
  'split_tunnel_dns_port_in_use',
  'split_tunnel_dns_client_stopped',
};

/// Exclusions may be partial. Never assert how every listed app is routed.
const splitTunnelAppsUnavailableMessage =
    'Impossible de confirmer toutes les exclusions d’applications.';

const _installationRequiredMessage =
    'Installez FuzeVPN dans un dossier protégé pour activer le VPN.';
const _storageErrorMessage =
    'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.';

/// The same codes cover a service that is late and one that is disabled,
/// removed or quarantined, which only the installer repairs.
const localServiceUnavailableMessage =
    'Le service VPN local est indisponible. Fermez puis rouvrez FuzeVPN. Si le problème persiste, réinstallez FuzeVPN.';

/// The service found one of its own files missing: trying again never helps.
const installedFileMissingMessage =
    'Un fichier de FuzeVPN manque sur cet ordinateur. Vérifiez la quarantaine de votre antivirus, puis réinstallez FuzeVPN depuis son site.';
const _windowsComponentUnavailableMessage =
    'Le composant Windows de FuzeVPN n’est pas disponible. Réessayez.';
const _runtimeDetectionFailedMessage =
    'Windows n’a pas permis de vérifier l’installation de FuzeVPN.';
const _protectionUnconfirmedMessage =
    'L’état de la protection réseau ne peut pas être confirmé. Déconnectez-vous avant de réessayer.';

/// The fallback for a code no mapping names: never shown for a code listed
/// in the channel contract (test/native_channel_contract_test.dart).
const wireGuardUnidentifiedErrorMessage =
    'Une erreur WireGuard non identifiée est survenue. Consultez le journal de diagnostic local.';
const openVpnUnidentifiedErrorMessage =
    'Une erreur OpenVPN non identifiée est survenue. Consultez le journal de diagnostic local.';

/// Windows was still creating the adapter, as on the first connection of a
/// slow machine that installs the driver.
const adapterPendingMessage =
    'Windows prépare encore le composant réseau du VPN. Patientez quelques minutes, puis réessayez.';

/// The server did not answer, and the tunnel of another VPN leads to it: the
/// two block each other.
const otherVpnActiveMessage =
    'Un autre VPN semble actif sur cet ordinateur. Déconnectez-le, puis réessayez.';

const _tunnelStartCauses = {
  'adapter_pending': adapterPendingMessage,
  'other_vpn_active': otherVpnActiveMessage,
  'service_deleting': 'Windows n’a pas fini de supprimer l’ancien tunnel VPN. Fermez la fenêtre « Services » de Windows si elle est ouverte ou redémarrez l’ordinateur, puis réessayez.',
  'service_name_in_use': 'Un autre programme utilise déjà un tunnel WireGuard nommé « FuzeVPN ». Renommez ce tunnel, puis réessayez.',
};

/// Why a connection failed, when the service names a cause the user can act
/// on (`stage` of the error details).
String? tunnelStartCauseMessage(Object? details) =>
    _tunnelStartCauses[details is Map ? details['stage'] : null];

/// Whether [message] names such a cause: it then stays on screen while the
/// kill switch blocks the traffic.
bool isTunnelStartCause(String? message) =>
    message == splitTunnelDomainsFailedMessage ||
    _tunnelStartCauses.containsValue(message);

const _openVpnUserActionCodes = {
  'openvpn_adapter_failed',
  'openvpn_certificate_expired',
  'openvpn_client_certificate_rejected',
  'openvpn_driver_restart_required',
};

/// Whether [message] names what the user has to do before a connection can
/// succeed: an automatic attempt that fails says it, instead of only saying
/// that it failed.
bool asksForUserAction(String? message) =>
    message != null &&
    (isTunnelStartCause(message) ||
        message == installedFileMissingMessage ||
        message == localServiceUnavailableMessage ||
        message == installedCopyActiveMessage ||
        message == portableFileUnavailableMessage ||
        message == portableFolderUnsupportedMessage ||
        _openVpnUserActionCodes.any(
          (code) => message == openVpnPlatformErrorMessage(code),
        ));

/// Codes both channels share: the runtime, the privileged broker that
/// forwards every command and the identity of this PC, whatever the protocol.
String? _sharedRuntimeErrorMessage(String code) => switch (code) {
  connectionCancelledCode => connectionCancelledMessage,
  portableFolderUnsupportedCode => portableFolderUnsupportedMessage,
  portableFileUnavailableCode => portableFileUnavailableMessage,
  tunnelActiveCode => _protectionUnconfirmedMessage,
  'split_tunnel_ranges_unrouted' => splitTunnelRangesUnroutedMessage,
  splitTunnelDomainsFailedCode => splitTunnelDomainsFailedMessage,
  'split_tunnel_dns_port_in_use' => 'Un autre programme utilise le port DNS de ce PC. Fermez-le ou retirez les domaines du tunnel fractionné, puis réessayez.',
  'split_tunnel_dns_client_stopped' => 'Le service Windows « Client DNS » est arrêté. Réactivez-le ou retirez les domaines du tunnel fractionné, puis réessayez.',
  'installation_required' => _installationRequiredMessage,
  'key_unavailable' => localIdentityUnavailableMessage,
  'runtime_owned_by_another_user' => otherSessionMessage,
  installedCopyActiveCode => installedCopyActiveMessage,
  'storage_error' => _storageErrorMessage,
  _ when isNetworkShareRefusal(code) => portableFolderUnsupportedMessage,
  'broker_unavailable' ||
  'service_configuration_mismatch' ||
  'service_install_failed' => localServiceUnavailableMessage,
  'runtime_detection_failed' => _runtimeDetectionFailedMessage,
  'runtime_unavailable' => installedFileMissingMessage,
  'runtime_status_unavailable' ||
  'broker_busy' ||
  'maintenance_in_progress' => _windowsComponentUnavailableMessage,
  _ => null,
};

String wireGuardPlatformErrorMessage(String code, [Object? details]) =>
    _sharedRuntimeErrorMessage(code) ??
    (code == 'tunnel_failure' || code == 'tunnel_handshake_timeout'
        ? tunnelStartCauseMessage(details)
        : null) ??
    switch (code) {
      'storage_failure' =>
        'Windows n’a pas pu ouvrir le stockage protégé de WireGuard.',
      'permission_denied' =>
        'Windows n’a pas autorisé l’opération WireGuard demandée.',
      'broker_write_failed' =>
        'La commande WireGuard n’a pas pu être transmise au service VPN local.',
      'broker_response_timeout' => 'Le service WireGuard local n’a pas confirmé l’opération dans le délai prévu.',
      'broker_protocol_error' =>
        'La réponse du service WireGuard local était invalide.',
      'invalid_configuration' =>
        'La configuration WireGuard reçue de l’API est invalide.',
      'endpoint_resolution_failed' => 'Le nom du serveur WireGuard n’a pas pu être résolu. Réessayez lorsque le réseau est disponible.',
      'wireguard_ipv4_unavailable' =>
        'WireGuard : serveur ou DNS IPv4 indisponible.',
      'network_protection_failed' => 'Windows n’a pas pu préparer ou finaliser la protection réseau WireGuard.',
      'tunnel_handshake_timeout' =>
        'Le serveur WireGuard n’a pas confirmé la connexion sécurisée.',
      'tunnel_failure' || 'wireguard_start_failed' =>
        'Le service de tunnel WireGuard n’a pas atteint l’état actif.',
      _ => wireGuardUnidentifiedErrorMessage,
    };

String openVpnPlatformErrorMessage(String code, [Object? details]) =>
    _sharedRuntimeErrorMessage(code) ??
    (code == 'openvpn_no_server_response' ||
            code == 'openvpn_connection_timeout'
        ? tunnelStartCauseMessage(details)
        : null) ??
    switch (code) {
      'openvpn_dns_configuration_failed' =>
        'Windows n’a pas pu configurer le DNS du tunnel OpenVPN.',
      'openvpn_network_configuration_failed' => 'Windows n’a pas pu finaliser la configuration réseau du tunnel OpenVPN.',
      'openvpn_cleanup_failed' => 'Le nettoyage du tunnel OpenVPN n’a pas pu être confirmé. Réessayez la déconnexion.',
      'openvpn_stop_timeout' => 'L’arrêt du tunnel OpenVPN n’a pas pu être confirmé. La protection reste active. Réessayez la déconnexion.',
      'openvpn_driver_restart_required' => 'La mise à niveau du pilote OpenVPN nécessite un redémarrage de Windows. Redémarrez lorsque vous serez prêt.',
      'openvpn_profile_rejected' || 'invalid_configuration' =>
        'Le profil OpenVPN reçu est invalide sur cet ordinateur.',
      'openvpn_certificate_validation_failed' =>
        'Le certificat du serveur OpenVPN n’a pas pu être vérifié.',
      // Both concern this device's certificate, never the server's: no
      // renewal has been tried yet, and the next attempt, which this message
      // asks for, renews it.
      'openvpn_certificate_expired' || 'openvpn_client_certificate_rejected' => 'Le certificat VPN n’est pas confirmé. Réessayez la connexion VPN, puis contactez l’assistance si le problème persiste.',
      'openvpn_tls_handshake_failed' =>
        'La négociation sécurisée avec le serveur OpenVPN a échoué.',
      'openvpn_no_server_response' =>
        'Le transport OpenVPN a démarré, mais le serveur n’a pas répondu.',
      'openvpn_dco_peer_failed' => 'L’adaptateur DCO est ouvert, mais le serveur n’a pas pu être configuré dans le pilote.',
      'openvpn_core_stalled' =>
        'OpenVPN Core s’est arrêté avant l’ouverture de la connexion réseau.',
      'openvpn_connection_timeout' =>
        'Le serveur OpenVPN n’a pas répondu à temps.',
      'openvpn_adapter_failed' => 'L’adaptateur OpenVPN n’a pas pu être utilisé. Si un autre logiciel OpenVPN est installé, désinstallez-le, ou choisissez un autre protocole.',
      'openvpn_dco_profile_incompatible' =>
        'Le profil reçu n’est pas compatible avec OpenVPN DCO.',
      'openvpn_client_config_failed' =>
        'OpenVPN Core a refusé la configuration du client.',
      'openvpn_profile_crypto_failed' =>
        'Le matériel de protection du profil OpenVPN est invalide.',
      'openvpn_local_identity_mismatch' => 'Le certificat OpenVPN ne correspond pas à l’identité locale de cet appareil.',
      'openvpn_transport_failed' =>
        'OpenVPN n’a pas pu préparer le transport UDP sur cet ordinateur.',
      'openvpn_local_identity_failed' =>
        'L’identité OpenVPN locale n’a pas pu être lue.',
      'openvpn_signer_unavailable' =>
        'Le composant OpenVPN sécurisé n’est pas disponible.',
      // The WireGuard channel answers these two when it reads or creates the
      // identity OpenVPN enrolls this PC with.
      'storage_failure' => _storageErrorMessage,
      'tunnel_failure' ||
      // A worker failure with no more specific Core event.
      'openvpn_connection_failed' =>
        'Le tunnel OpenVPN n’a pas pu être démarré.',
      'network_protection_failed' => 'Windows n’a pas pu préparer ou finaliser la protection réseau OpenVPN.',
      'permission_denied' =>
        'Windows n’a pas autorisé l’opération OpenVPN demandée.',
      'broker_write_failed' =>
        'La commande OpenVPN n’a pas pu être transmise au service VPN local.',
      'broker_response_timeout' => 'Le service OpenVPN local n’a pas confirmé l’opération dans le délai prévu.',
      'broker_protocol_error' =>
        'La réponse du service OpenVPN local était invalide.',
      _ => openVpnUnidentifiedErrorMessage,
    };
