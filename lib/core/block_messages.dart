// SPDX-License-Identifier: MPL-2.0
import 'native_tunnel_errors.dart';

/// All that is certain of a kill switch that may let some traffic out.
const partialBlockMessage =
    'Le kill switch reste actif. Déconnecter lève le blocage.';

/// Without the kill switch, for a tunnel that is lost.
const partialProtectionMessage =
    'Le VPN est interrompu. Des protections partielles restent actives, mais le trafic réseau n’est pas entièrement bloqué.';

final _wholeBlock = RegExp(
  'kill switch bloque|Internet (est|reste) bloqué|bloque Internet|'
  'Trafic bloqué par',
);
final _lostTunnel = RegExp('trafic (réseau )?reste bloqué');

// What each of these messages says besides the block.
const _causes = {
  'La connexion VPN s’est interrompue. Le kill switch bloque toujours le trafic réseau.':
      'La connexion VPN s’est interrompue.',
  'La connexion VPN a échoué. Le kill switch bloque toujours le trafic réseau.':
      'FuzeVPN n’a pas pu établir ou rétablir la protection.',
  'La reconnexion automatique a échoué. Le kill switch bloque toujours le trafic réseau.':
      'La reconnexion automatique n’a pas pu être terminée. Réessayez.',
  'Le nom du serveur WireGuard n’a pas pu être résolu. Le kill switch bloque toujours le trafic réseau. Réessayez lorsque le réseau est disponible.':
      'Le nom du serveur WireGuard n’a pas pu être résolu. Réessayez lorsque le réseau est disponible.',
  'Le renouvellement OpenVPN a échoué. Le kill switch bloque toujours le trafic réseau.':
      'Le profil OpenVPN n’a pas pu être renouvelé.',
  'La préparation OpenVPN continue. Le kill switch bloque le trafic jusqu’à la connexion ou une déconnexion explicite.':
      'Nous préparons votre connexion sécurisée.',
  'Le changement de serveur continue. Le kill switch bloque le trafic jusqu’à la reconnexion ou une déconnexion explicite.':
      'Le changement de serveur est en cours.',
  'Le kill switch bloque toujours le trafic réseau. Réessayez la déconnexion.':
      'La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.',
  connectionCancelledBlockedMessage: connectionCancelledMessage,
};

/// [message] without the claim that nothing goes out: its cause, then what is
/// certain of the kill switch, on a line each.
String asPartialBlock(String message) => _lostTunnel.hasMatch(message)
    ? partialProtectionMessage
    : !_wholeBlock.hasMatch(message)
    ? message
    : [?_causes[message], partialBlockMessage].join('\n');
