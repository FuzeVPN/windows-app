// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/native_tunnel_errors.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';

import 'support/connection_sequences.dart';
import 'support/connection_world.dart';

/// What the person can choose with no tunnel and no protection left.
enum _Choice { server, openVpn, otherProtocol, noSplitTunnel }

/// The choices that settle a card: those that it asks for, and the ones that
/// make its failed attempt meaningless. The others belong to the account or
/// to this PC, and stay.
Set<_Choice> _settles(DeviceEnrollmentIssueKind kind) => switch (kind) {
  DeviceEnrollmentIssueKind.nodeUnavailable ||
  DeviceEnrollmentIssueKind.serverFull ||
  DeviceEnrollmentIssueKind.capacityUnavailable => const {_Choice.server},
  DeviceEnrollmentIssueKind.openVpnIdentityUnreadable ||
  DeviceEnrollmentIssueKind.openVpnProfileExists ||
  DeviceEnrollmentIssueKind.openVpnProfileRevoked ||
  DeviceEnrollmentIssueKind.openVpnOperationPending ||
  DeviceEnrollmentIssueKind.openVpnSignerUnavailable => const {
    _Choice.otherProtocol,
  },
  DeviceEnrollmentIssueKind.unknown => const {
    _Choice.openVpn,
    _Choice.otherProtocol,
  },
  DeviceEnrollmentIssueKind.sessionExpired ||
  DeviceEnrollmentIssueKind.subscriptionRequired ||
  DeviceEnrollmentIssueKind.emailVerificationRequired ||
  DeviceEnrollmentIssueKind.deviceLimit ||
  DeviceEnrollmentIssueKind.deviceExists ||
  DeviceEnrollmentIssueKind.deviceIdentityRevoked ||
  DeviceEnrollmentIssueKind.deviceRemoved ||
  DeviceEnrollmentIssueKind.localIdentityUnavailable ||
  DeviceEnrollmentIssueKind.rateLimited => const {},
};

const _protocols = {_Choice.openVpn, _Choice.otherProtocol};

/// The texts without a card that ask for something, and what settles them.
/// Every other text is about an attempt with the former protocol.
final _texts = <String, Set<_Choice>>{
  for (final text in const [
    'Cet emplacement n’est pas compatible avec le protocole choisi. Sélectionnez un autre emplacement.',
    'Choisissez un emplacement avant de vous connecter.',
    'Le serveur choisi n’est plus disponible. Sélectionnez un autre emplacement.',
    'Aucun protocole compatible n’est disponible sur cet emplacement.',
    'OpenVPN n’est pas encore disponible sur cet emplacement.',
    'Ce protocole n’est pas disponible sur cet emplacement.',
    'L’heure de ce PC a reculé depuis la dernière connexion : le serveur peut refuser le VPN. Vérifiez la date et l’heure de Windows. Si elles sont exactes, choisissez un autre emplacement.',
  ])
    text: const {_Choice.server, ..._protocols},
  for (final text in [
    'Désactivez le tunnel fractionné pour utiliser AmneziaWG.',
    for (final code in splitTunnelResolverErrorCodes)
      wireGuardPlatformErrorMessage(code),
  ])
    text: const {_Choice.noSplitTunnel, ..._protocols},
  'Une connexion VPN n’a pas pu être établie. Réessayez plus tard.': _protocols,
};

/// Plays [course] in an open window with no tunnel and no protection.
void _open(
  void Function(SequenceRun run) course, {
  VpnProtocolPreference protocol = VpnProtocolPreference.automatic,
}) {
  final run = SequenceRun(
    Settings(
      protocol,
      start: Start.fresh,
      killSwitch: false,
      automaticReconnect: false,
      seed: 611,
    ),
    const [],
    course: course,
  );
  expect(run.play(), isEmpty);
}

/// Plays [course] once this PC slept without a kill switch, [refused] keeping
/// every attempt from bringing its VPN back: no tunnel and no protection left.
void _afterFailedAttempts(
  VpnProtocolPreference protocol,
  String refused,
  void Function(SequenceRun run) course,
) {
  final run = SequenceRun(
    Settings(protocol, killSwitch: false, seed: 21),
    const [],
    course: (run) {
      moves[refused]!(run);
      run
        ..sleep(const Duration(hours: 2), networkBackIn: 60)
        ..advance(7200);
      expect(run.world.up, isFalse);
      expect(run.app.requiresExplicitDisconnect, isFalse);
      course(run);
    },
  );
  expect(run.play(), isEmpty, reason: '${protocol.name}, $refused');
}

/// The session ends, and the person signs in again.
void _signInAgain(SequenceRun run) {
  moves['session refused']!(run);
  moves['refresh devices']!(run);
  run.advance(100);
  expect(run.app.profile, isNull);
  run.world.sessionValid = true;
  run
    ..setting(
      (app) =>
          app.signIn(email: 'audit@example.invalid', password: 'synthetic'),
    )
    ..advance(100);
  expect(run.app.profile, isNotNull, reason: run.app.errorMessage);
}

/// An administrator releases the VPN from another account while the service is
/// stopped, just before the PC wakes up. The service that starts again does not
/// answer at first: the attempt made then cannot know, or only [late].
void _releaseUnseen(SequenceRun run, String fault, {bool late = false}) {
  expect(run.world.up, isTrue);
  run.advance(150);
  run.world.stopService(4);
  run.advance(1);
  moves['released by an administrator']!(run);
  run.world.faults['prepare'] = fault;
  if (!late) run.world.unansweredReads = (1, 4);
  run.advance(1);
  moves['PC resumed']!(run);
  if (late) {
    run
      ..advance(19)
      ..world.slowReads = true;
  }
}

/// The same with a service that left the checks without an answer. Between the
/// wake-up and its attempt, the third one makes the state unknown.
void _releaseUnconfirmed(SequenceRun run) {
  expect(run.world.up, isTrue);
  run.world.unreadableUntil =
      run.world.elapsed() + const Duration(milliseconds: 10700);
  run.advance(104);
  run.world.stopService(1);
  moves['released by an administrator']!(run);
  run.world.startService();
  moves['PC resumed']!(run);
  expect(run.app.vpnStatus, VpnStatus.connected);
  run.advance(19);
  expect(run.app.vpnStatus, VpnStatus.error);
  run.world.slowReads = true;
}

void _choose(SequenceRun run, _Choice choice) {
  switch (choice) {
    case _Choice.server:
      run.chooseServer(
        run.app.selectedLocation?.id == targetServer.id
            ? sourceServer
            : targetServer,
      );
    case _Choice.openVpn:
      run.chooseProtocol(VpnProtocolPreference.openVpn);
    case _Choice.otherProtocol:
      run.chooseProtocol(
        run.app.protocolPreference == VpnProtocolPreference.wireGuard
            ? VpnProtocolPreference.amneziaWg
            : VpnProtocolPreference.wireGuard,
      );
    case _Choice.noSplitTunnel:
      run.setting((app) => app.setSplitTunnel(SplitTunnelSettings.disabled));
  }
  run.advance(20);
}

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('AUDIT8516-611 a card leaves with the choice that it asks for', () {
    for (final kind in DeviceEnrollmentIssueKind.values) {
      for (final choice in _Choice.values) {
        _open((run) {
          run.advance(100);
          run.app
            ..vpnStatus = VpnStatus.error
            ..deviceEnrollmentIssue = DeviceEnrollmentIssue(
              kind: kind,
              title: 'Titre',
              message: 'Texte',
            );
          _choose(run, choice);
          final settled = _settles(kind).contains(choice);
          final reason = '${kind.name}, then ${choice.name}';
          expect(
            run.app.deviceEnrollmentIssue,
            settled ? isNull : isNotNull,
            reason: reason,
          );
          expect(
            run.app.vpnStatus,
            settled ? VpnStatus.disconnected : VpnStatus.error,
            reason: reason,
          );
        });
      }
    }
  });

  test('AUDIT8516-702 a text leaves with the choice that it asks for', () {
    for (final MapEntry(key: text, value: settles) in _texts.entries) {
      for (final choice in _Choice.values) {
        _open((run) {
          run.advance(100);
          run.app
            ..vpnStatus = VpnStatus.error
            ..errorMessage = text;
          _choose(run, choice);
          final settled = settles.contains(choice);
          final reason = '$text\nthen ${choice.name}';
          expect(run.app.errorMessage, settled ? isNull : text, reason: reason);
          expect(
            run.app.vpnStatus,
            settled ? VpnStatus.disconnected : VpnStatus.error,
            reason: reason,
          );
        });
      }
    }
  });

  test('AUDIT8516-611 every refusal of a connection, then a choice', () {
    final seen = <DeviceEnrollmentIssueKind>{};
    for (final (request, status, code, seconds) in const [
      ...apiRefusals,
      ('registerDevice', 409, 'server_full', null),
      ('registerDevice', 409, 'device_exists', null),
      ('registerDevice', 409, 'device_location_locked', null),
      ('registerDevice', 403, 'email_verification_required', null),
      ('createOpenVpn', 409, 'openvpn_profile_exists', null),
      ('createOpenVpn', 409, 'openvpn_profile_revoked', null),
      ('createOpenVpn', 503, 'node_unavailable', null),
      ('createOpenVpn', 503, 'capacity_unavailable', null),
    ]) {
      final enrolls = request == 'registerDevice';
      for (final protocol in VpnProtocolPreference.values) {
        for (final choice in _Choice.values) {
          _open(protocol: protocol, (run) {
            // The window enrolled this PC as it opened.
            if (enrolls) {
              moves['PC removed from the account']!(run);
              moves['refresh devices']!(run);
            }
            // It asks again by itself after some refusals.
            for (var tenth = 0; tenth < 400; tenth++) {
              run.world.refusals[request] = ApiException(
                statusCode: status,
                observedHttpStatus: status,
                errorCode: code,
                retryAfterSeconds: seconds,
              );
              if (tenth == 100) run.pressMain();
              run.advance(1);
            }
            final card = run.app.deviceEnrollmentIssue;
            if (card == null || !run.app.canChangeNetworkProtection) return;
            seen.add(card.kind);
            _choose(run, choice);
            final asksForServer =
                card.message ==
                'Sélectionnez le serveur actuel de cet appareil.';
            expect(
              run.app.deviceEnrollmentIssue,
              _settles(card.kind).contains(choice) ||
                      asksForServer && choice == _Choice.server
                  ? isNull
                  : isNotNull,
              reason:
                  '$request $code, ${protocol.name}, then ${choice.name}: '
                  '${card.kind.name}',
            );
          });
        }
      }
    }
    expect(
      seen,
      containsAll(const [
        DeviceEnrollmentIssueKind.nodeUnavailable,
        DeviceEnrollmentIssueKind.serverFull,
        DeviceEnrollmentIssueKind.capacityUnavailable,
        DeviceEnrollmentIssueKind.openVpnProfileExists,
        DeviceEnrollmentIssueKind.openVpnProfileRevoked,
        DeviceEnrollmentIssueKind.openVpnOperationPending,
        DeviceEnrollmentIssueKind.openVpnSignerUnavailable,
        DeviceEnrollmentIssueKind.unknown,
        DeviceEnrollmentIssueKind.rateLimited,
        DeviceEnrollmentIssueKind.deviceLimit,
        DeviceEnrollmentIssueKind.deviceExists,
        DeviceEnrollmentIssueKind.emailVerificationRequired,
      ]),
    );
  });

  test('attempts that all failed do not keep anyone from signing in', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final refused in const [
        'subscription ended',
        'PC removed from the account',
        'server retired',
      ]) {
        _afterFailedAttempts(protocol, refused, _signInAgain);
      }
    }
  });

  test('nor the card of a removed PC from adding it again', () {
    for (final protocol in VpnProtocolPreference.values) {
      _afterFailedAttempts(protocol, 'PC removed from the account', (run) {
        expect(run.pressCard(), isTrue);
        run.settle(120);
        expect(run.world.up, isTrue, reason: run.app.errorMessage);
      });
    }
  });

  test('nor does a protection that could not be prepared any more', () {
    for (final protocol in VpnProtocolPreference.values) {
      final run = SequenceRun(
        Settings(protocol, killSwitch: false, seed: 5),
        const [],
        course: (run) {
          // Only then is a protection prepared without a kill switch.
          run
            ..pressStop()
            ..settle(30)
            ..setting((app) => app.setIpv4Only(true), protection: true)
            ..advance(20)
            ..pressMain()
            ..settle(60);
          expect(run.world.up, isTrue);
          // The service restarts while the PC sleeps, then refuses each time.
          run.world
            ..stopService(1)
            ..startService();
          run.sleep(const Duration(hours: 2), networkBackIn: 60);
          for (var second = 0; second < 120; second++) {
            run.world.faults['prepare'] = 'network_protection_failed';
            run.advance(10);
          }
          run.world.faults.clear();
          expect(run.app.requiresExplicitDisconnect, isFalse);
          _signInAgain(run);
        },
      );
      expect(run.play(), isEmpty, reason: protocol.name);
    }
  });

  test('attempts that all failed after the service stopped answering leave '
      'nothing to disconnect', () {
    for (final ipv4Only in [false, true]) {
      for (final protocol in VpnProtocolPreference.values) {
        // The third unanswered check comes between the end of the sleep and the
        // attempt that follows it.
        for (var silence = 90; silence <= 125; silence += 5) {
          final run = SequenceRun(
            Settings(protocol, killSwitch: false, seed: 7 + silence),
            const [],
            course: (run) {
              if (ipv4Only) {
                run
                  ..pressStop()
                  ..settle(30)
                  ..setting((app) => app.setIpv4Only(true), protection: true)
                  ..advance(20)
                  ..pressMain()
                  ..settle(60);
              }
              expect(run.world.up, isTrue);
              moves['all servers silent']!(run);
              run.world.unreadableUntil =
                  run.world.elapsed() +
                  Duration(milliseconds: silence * 100 + 300);
              run.advance(silence);
              run.world
                ..stopService(1)
                ..startService();
              moves['PC resumed']!(run);
              for (var second = 0; second < 600; second++) {
                run.world.faults['prepare'] = 'network_protection_failed';
                run.advance(10);
              }
              expect(run.world.tunnel, isNull);
              expect(run.world.policyActive, isFalse);
              expect(run.app.requiresExplicitDisconnect, isFalse);
              expect(run.app.canRetryConnection, isTrue);
            },
          );
          expect(
            run.play(),
            isEmpty,
            reason: '${protocol.name}, IPv4 only $ipv4Only, silence $silence',
          );
        }
      }
    }
  });

  test('an attempt that failed does not bring back a VPN that an administrator '
      'released, nor keep anyone from signing in', () {
    for (final protocol in VpnProtocolPreference.values) {
      for (final fault in const [
        'broker_unavailable',
        'network_protection_failed',
      ]) {
        for (final followed in [true, false]) {
          (bool, VpnStatus)? ended;
          final run = SequenceRun(
            Settings(protocol, seed: 9),
            const [],
            course: (run) {
              _releaseUnseen(run, fault);
              run.advance(50);
              if (!followed) {
                run.setting((app) => app.setAutomaticReconnect(false));
              }
              run.advance(1200);
              _signInAgain(run);
              ended = (run.world.up, run.app.vpnStatus);
            },
          );
          run.play();
          expect(ended, (
            false,
            VpnStatus.disconnected,
          ), reason: '${protocol.name}, $fault, followed: $followed');
        }
      }
    }
  });

  test('nor does it when this PC was being removed from the account', () {
    final releases = <String, void Function(SequenceRun)>{
      'unseen': (run) => _releaseUnseen(run, 'broker_unavailable'),
      'late': (run) => _releaseUnseen(run, 'broker_unavailable', late: true),
      'unconfirmed': _releaseUnconfirmed,
    };
    for (final protocol in VpnProtocolPreference.values) {
      for (final MapEntry(key: how, value: release) in releases.entries) {
        bool? signedIn;
        final run = SequenceRun(
          Settings(protocol, seed: 9),
          const [],
          course: (run) {
            release(run);
            for (var tenth = 0; tenth < 50; tenth++) {
              if (run.app.isConnectionBusy) break;
              run.advance(1);
            }
            expect(run.app.isConnectionBusy, isTrue);
            // The session is over, which the API only says once the attempt has
            // failed: nothing is removed.
            run.world
              ..api = ApiMode.slow
              ..sessionValid = false;
            unawaited(
              run.app.revokeDevice(
                run.app.devices.firstWhere(run.app.isCurrentDevice),
              ),
            );
            run.advance(3);
            run.world.slowReads = false;
            run.advance(300);
            run.world
              ..api = ApiMode.ok
              ..sessionValid = true;
            unawaited(
              run.app
                  .signIn(email: 'audit@example.invalid', password: 'synthetic')
                  .then((value) => signedIn = value),
            );
            run.advance(100);
          },
        );
        run.play();
        expect(signedIn, isTrue, reason: '${protocol.name}, $how');
      }
    }
  });

  test('a session refused once the attempt no longer waits for the answer is '
      'told to the window', () {
    for (var seed = 1; seed <= 12; seed++) {
      final run = SequenceRun(
        Settings(
          VpnProtocolPreference.automatic,
          killSwitch: false,
          seed: seed,
        ),
        const [],
        course: (run) {
          // Opened again, the window does not know the account yet.
          run
            ..pressStop()
            ..settle(60);
          run.world.api = ApiMode.silent;
          run
            ..reopen(10)
            ..advance(450);
          run.world
            ..silentServers.addAll([sourceServer.id, targetServer.id])
            ..sessionValid = false
            ..api = ApiMode.slow;
          var shown = true;
          void show() => shown = run.app.savedSessionVerificationPending;
          run.app.addListener(show);
          run
            ..pressMain()
            ..settle(180)
            ..advance(300);
          run.app.removeListener(show);
          expect(run.app.savedSessionVerificationPending, isFalse);
          expect(shown, isFalse, reason: 'seed $seed');
        },
      );
      expect(run.play(), isEmpty, reason: 'seed $seed');
    }
  });
}
