// SPDX-License-Identifier: MPL-2.0
import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/vpn_notification_policy.dart';

void main() {
  test(
    'AUDIT-R4 a failed voluntary stop is not a new successful connection',
    () {
      final notification = vpnNotificationEventFor(
        previous: VpnStatus.disconnecting,
        current: VpnStatus.connected,
        initialized: true,
        enabled: true,
        intentional: true,
      );
      expect(notification, isNot(VpnNotificationEvent.connected));
    },
  );

  test('AUDIT8516-602 notifie une fois un VPN libéré, quel que soit l’état', () {
    for (final previous in VpnStatus.values) {
      for (final intentional in [true, false]) {
        expect(
          vpnNotificationEventFor(
            previous: previous,
            current: VpnStatus.disconnected,
            initialized: true,
            enabled: true,
            intentional: intentional,
            released: true,
          ),
          intentional || previous == VpnStatus.disconnected
              ? isNull
              : VpnNotificationEvent.unexpectedDisconnection,
          reason: '${previous.name}, $intentional',
        );
      }
    }
  });

  test('a VPN released while a connection is awaited is told, whatever is '
      'shown before', () {
    for (final previous in VpnStatus.values) {
      for (final intentional in [true, false]) {
        expect(
          vpnNotificationEventFor(
            previous: previous,
            current: VpnStatus.disconnected,
            initialized: true,
            enabled: true,
            intentional: intentional,
            released: true,
            awaited: true,
          ),
          intentional ? isNull : VpnNotificationEvent.unexpectedDisconnection,
          reason: '${previous.name}, $intentional',
        );
      }
    }
  });

  // Several states may have come since the one the person knows of, whatever
  // the last of them.
  test('AUDIT8516-609 a loss is told from the last state the person knows', () {
    const settled = [
      VpnStatus.connected,
      VpnStatus.blocked,
      VpnStatus.error,
      VpnStatus.disconnected,
    ];
    for (final previous in VpnStatus.values) {
      for (final current in settled) {
        VpnNotificationEvent? told({
          VpnStatus? known,
          bool awaited = false,
          bool intentional = false,
          bool waitingForLocationChange = false,
        }) => vpnNotificationEventFor(
          previous: previous,
          current: current,
          initialized: true,
          enabled: true,
          known: known,
          awaited: awaited,
          intentional: intentional,
          waitingForLocationChange: waitingForLocationChange,
        );
        final reason = '${previous.name}, then ${current.name}';
        final alone = told();
        expect(told(known: current), alone, reason: reason);
        if (current != VpnStatus.connected) {
          expect(
            told(known: VpnStatus.connected),
            alone ?? VpnNotificationEvent.unexpectedDisconnection,
            reason: reason,
          );
        }
        if (current == VpnStatus.disconnected || current == VpnStatus.error) {
          expect(told(known: VpnStatus.blocked), isNotNull, reason: reason);
        }
        if (current == VpnStatus.blocked) {
          expect(
            told(known: VpnStatus.error),
            alone ?? VpnNotificationEvent.failedWhileBlocked,
            reason: reason,
          );
        }
        if (current == VpnStatus.blocked || current == VpnStatus.error) {
          expect(told(awaited: true), isNotNull, reason: reason);
        }
        // Neither a stop on purpose nor a server change that goes on is one.
        for (final known in settled) {
          expect(
            told(known: known, awaited: true, intentional: true),
            told(intentional: true),
            reason: reason,
          );
          expect(
            told(known: known, awaited: true, waitingForLocationChange: true),
            told(waitingForLocationChange: true),
            reason: reason,
          );
        }
      }
    }
  });

  test('notifie uniquement une connexion confirmée', () {
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.connecting,
        current: VpnStatus.connected,
        initialized: true,
        enabled: true,
      ),
      VpnNotificationEvent.connected,
    );
  });

  test('une déconnexion volontaire ne produit aucune notification', () {
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.connected,
        current: VpnStatus.disconnecting,
        initialized: true,
        enabled: true,
      ),
      isNull,
    );
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.disconnecting,
        current: VpnStatus.disconnected,
        initialized: true,
        enabled: true,
      ),
      isNull,
    );
  });

  test('notifie une interruption directe et une erreur importante', () {
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.connected,
        current: VpnStatus.blocked,
        initialized: true,
        enabled: true,
      ),
      VpnNotificationEvent.unexpectedDisconnection,
    );
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.connected,
        current: VpnStatus.disconnected,
        initialized: true,
        enabled: true,
      ),
      VpnNotificationEvent.unexpectedDisconnection,
    );
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.connecting,
        current: VpnStatus.error,
        initialized: true,
        enabled: true,
      ),
      VpnNotificationEvent.importantError,
    );
  });

  test('un arrêt volontaire n’est jamais une interruption inattendue', () {
    for (final current in [VpnStatus.disconnected, VpnStatus.blocked]) {
      expect(
        vpnNotificationEventFor(
          previous: VpnStatus.connected,
          current: current,
          initialized: true,
          enabled: true,
          intentional: true,
        ),
        isNull,
      );
    }
  });

  test('AUDIT8516-388 l’échec de la connexion qu’un arrêt volontaire remplace '
      'n’est pas notifié, celui de l’arrêt si', () {
    VpnNotificationEvent? ended(VpnStatus previous, {bool intentional = true}) =>
        vpnNotificationEventFor(
          previous: previous,
          current: VpnStatus.error,
          initialized: true,
          enabled: true,
          intentional: intentional,
        );
    for (final previous in [VpnStatus.preparing, VpnStatus.connecting]) {
      expect(ended(previous), isNull);
      expect(
        ended(previous, intentional: false),
        VpnNotificationEvent.importantError,
      );
    }
    expect(ended(VpnStatus.disconnecting), VpnNotificationEvent.stopFailed);
    expect(ended(VpnStatus.disconnected), VpnNotificationEvent.importantError);
  });

  test('AUDIT8516-391 la fin de la session du compte ne tait pas l’échec de la '
      'connexion qu’elle arrête', () {
    for (final previous in [VpnStatus.preparing, VpnStatus.connecting]) {
      for (final current in [VpnStatus.error, VpnStatus.disconnected]) {
        for (final sessionEnded in [true, false]) {
          expect(
            vpnNotificationEventFor(
              previous: previous,
              current: current,
              initialized: true,
              enabled: true,
              intentional: true,
              sessionEnded: sessionEnded,
            ),
            sessionEnded ? VpnNotificationEvent.importantError : null,
          );
        }
      }
    }
  });

  test('un arrêt volontaire qui échoue et laisse Internet bloqué est notifié', () {
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.disconnecting,
        current: VpnStatus.blocked,
        initialized: true,
        enabled: true,
        intentional: true,
      ),
      VpnNotificationEvent.stopFailedWhileBlocked,
    );
    // A stop that succeeds stays silent.
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.disconnecting,
        current: VpnStatus.disconnected,
        initialized: true,
        enabled: true,
        intentional: true,
      ),
      isNull,
    );
  });

  test('un échec de connexion qui laisse Internet bloqué est notifié', () {
    for (final previous in [VpnStatus.connecting, VpnStatus.preparing]) {
      expect(
        vpnNotificationEventFor(
          previous: previous,
          current: VpnStatus.blocked,
          initialized: true,
          enabled: true,
        ),
        VpnNotificationEvent.failedWhileBlocked,
      );
    }
    // A protection found at startup is not a failed attempt.
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.disconnected,
        current: VpnStatus.blocked,
        initialized: true,
        enabled: true,
      ),
      isNull,
    );
  });

  test('l’icône de notification reflète chaque état', () {
    TrayIconBadge badge(VpnStatus status) => trayIconBadgeFor(
      status: status,
      verificationPending: false,
      initialized: true,
    );
    expect(badge(VpnStatus.connected), TrayIconBadge.protected);
    expect(badge(VpnStatus.connecting), TrayIconBadge.pending);
    expect(badge(VpnStatus.preparing), TrayIconBadge.pending);
    expect(badge(VpnStatus.disconnecting), TrayIconBadge.pending);
    expect(badge(VpnStatus.blocked), TrayIconBadge.blocked);
    expect(badge(VpnStatus.error), TrayIconBadge.alert);
    expect(badge(VpnStatus.disconnected), TrayIconBadge.none);
    expect(
      trayIconBadgeFor(
        status: VpnStatus.connected,
        verificationPending: true,
        initialized: true,
      ),
      TrayIconBadge.pending,
    );
    expect(
      TrayIconBadge.values.map((value) => value.channelValue),
      ['none', 'protected', 'pending', 'blocked', 'alert'],
    );
  });

  test('respecte le démarrage et la préférence utilisateur', () {
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.disconnected,
        current: VpnStatus.connected,
        initialized: false,
        enabled: true,
      ),
      isNull,
    );
    expect(
      vpnNotificationEventFor(
        previous: VpnStatus.disconnected,
        current: VpnStatus.connected,
        initialized: true,
        enabled: false,
      ),
      isNull,
    );
  });
}
