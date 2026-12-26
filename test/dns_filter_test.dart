// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:fuzevpn_windows/app_controller.dart';
import 'package:fuzevpn_windows/core/api_client.dart';
import 'package:fuzevpn_windows/core/dns_filter.dart';
import 'package:fuzevpn_windows/core/models.dart';
import 'package:fuzevpn_windows/core/secure_store.dart';
import 'package:fuzevpn_windows/core/split_tunnel.dart';
import 'package:fuzevpn_windows/core/windows_update_controller.dart';

import 'support/audit_fixtures.dart' as fixtures;

const _on = DnsFilterSettings(adBlocking: true, available: true);
const _off = DnsFilterSettings(adBlocking: false, available: true);

class _Api extends fixtures.ProbeApi {
  final reads = <String>[];
  final writes = <bool>[];
  final replies = <Future<DnsFilterSettings>>[];
  Object? nextError;

  // What the server holds, and the failure of the next change's answer once
  // the server applied it.
  DnsFilterSettings stored = _off;
  Object? lostAnswer;

  Future<DnsFilterSettings> _next(DnsFilterSettings fallback) {
    final error = nextError;
    nextError = null;
    if (error != null) return Future.error(error);
    return replies.isEmpty ? Future.value(fallback) : replies.removeAt(0);
  }

  @override
  Future<DnsFilterSettings> dnsFilter(String token) {
    reads.add(token);
    return _next(stored);
  }

  @override
  Future<DnsFilterSettings> setAdBlocking({
    required String token,
    required bool enabled,
  }) {
    writes.add(enabled);
    final changed = DnsFilterSettings(adBlocking: enabled, available: true);
    if (lostAnswer case final error?) {
      lostAnswer = null;
      stored = changed;
      return Future.error(error);
    }
    if (nextError == null) stored = changed;
    return _next(changed);
  }
}

class _Store extends fixtures.ProbeStore {
  String? savedToken = 'synthetic-token';

  @override
  Future<SecuritySettings> securitySettings() async =>
      SecuritySettings.secureDefaults;
  @override
  Future<SplitTunnelSettings> splitTunnelSettings() async =>
      SplitTunnelSettings.disabled;
  @override
  Future<String?> token() async => savedToken;
  @override
  Future<void> clearToken() async => savedToken = null;
}

class _NoUpdates extends WindowsUpdateController {
  @override
  Future<void> checkForUpdates() async {}
}

AppController _controller(_Api api, [_Store? store]) => AppController(
  api: api,
  store: store ?? _Store(),
  wireguard: fixtures.ProbeWireGuard(),
  openVpn: fixtures.ProbeOpenVpn(),
  window: fixtures.ProbeWindow(),
  updates: _NoUpdates(),
)..profile = fixtures.account;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  group('DnsFilterSettings.fromJson', () {
    test('lit le choix et la disponibilité', () {
      expect(
        DnsFilterSettings.fromJson({
          'ad_blocking': true,
          'available': false,
          'updated_at': '2026-11-25T13:09:00Z',
        }),
        const DnsFilterSettings(adBlocking: true, available: false),
      );
    });

    test('refuse une réponse incomplète ou mal typée', () {
      for (final json in <Map<String, dynamic>>[
        {},
        {'ad_blocking': true},
        {'available': true},
        {'ad_blocking': 'true', 'available': true},
        {'ad_blocking': true, 'available': 1},
      ]) {
        expect(
          () => DnsFilterSettings.fromJson(json),
          throwsFormatException,
          reason: '$json',
        );
      }
    });
  });

  group('AppController', () {
    test('aucune requête sans compte ni au démarrage', () async {
      final api = _Api();
      final app = _controller(api);
      addTearDown(app.dispose);
      await app.initialize();
      expect(api.reads, isEmpty);
      app.profile = null;
      await app.refreshDnsFilter();
      expect(api.reads, isEmpty);
      expect(app.dnsFilter, isNull);
    });

    test('regroupe les lectures simultanées', () async {
      final api = _Api();
      final app = _controller(api);
      addTearDown(app.dispose);
      final reply = Completer<DnsFilterSettings>();
      api.replies.add(reply.future);
      final first = app.refreshDnsFilter();
      final second = app.refreshDnsFilter();
      expect(app.isLoadingDnsFilter, isTrue);
      await Future<void>.delayed(Duration.zero);
      expect(api.reads, ['synthetic-token']);
      reply.complete(_on);
      await Future.wait([first, second]);
      expect(app.dnsFilter, _on);
      expect(app.adBlockingShown, isTrue);
      expect(app.isLoadingDnsFilter, isFalse);
    });

    test('affiche la valeur demandée pendant l’enregistrement', () async {
      final api = _Api();
      final app = _controller(api);
      addTearDown(app.dispose);
      await app.setAdBlocking(true);
      expect(api.writes, isEmpty, reason: 'valeur actuelle encore inconnue');

      await app.refreshDnsFilter();
      final reply = Completer<DnsFilterSettings>();
      api.replies.add(reply.future);
      final saving = app.setAdBlocking(true);
      expect(app.isSavingDnsFilter, isTrue);
      expect(app.adBlockingShown, isTrue);
      expect(app.dnsFilter, _off);
      reply.complete(_on);
      await saving;
      expect(api.writes, [true]);
      expect(app.isSavingDnsFilter, isFalse);
      expect(app.dnsFilter, _on);
    });

    test('un échec garde le choix connu et l’explique', () async {
      final api = _Api();
      final app = _controller(api);
      addTearDown(app.dispose);
      await app.refreshDnsFilter();
      api.nextError = const ApiException(
        statusCode: 429,
        errorCode: 'rate_limited',
      );
      await app.setAdBlocking(true);
      expect(app.dnsFilter, _off);
      expect(app.adBlockingShown, isFalse);
      expect(
        app.dnsFilterErrorMessage,
        'Le bloqueur de pub n’a pas pu être modifié. Réessayez.',
      );

      api.nextError = const FormatException('invalid');
      await app.refreshDnsFilter();
      expect(app.dnsFilter, _off);
      expect(
        app.dnsFilterErrorMessage,
        'Le réglage du bloqueur de pub ne peut pas être chargé pour le moment. Réessayez.',
      );
      await app.refreshDnsFilter();
      expect(app.dnsFilterErrorMessage, isNull);
    });

    const notChanged = 'Le bloqueur de pub n’a pas pu être modifié. Réessayez.';
    const notLoaded =
        'Le réglage du bloqueur de pub ne peut pas être chargé pour le moment. Réessayez.';
    for (final (name, failure) in const <(String, Object)>[
      ('connexion coupée', HttpException('closed')),
      (
        'délai dépassé',
        ApiException(statusCode: 408, errorCode: 'request_timeout'),
      ),
      ('réponse illisible', FormatException('invalid')),
    ]) {
      test('AUDIT8516-242 réponse perdue ($name) : le choix appliqué par le '
          'serveur est relu', () async {
        final api = _Api();
        final app = _controller(api);
        addTearDown(app.dispose);
        await app.refreshDnsFilter();
        api.lostAnswer = failure;

        await app.setAdBlocking(true);

        expect(api.writes, [true]);
        expect(api.reads, hasLength(2));
        expect(app.dnsFilter, _on);
        expect(app.adBlockingShown, isTrue);
        expect(app.dnsFilterErrorMessage, isNull);
        expect(app.isSavingDnsFilter, isFalse);
      });
    }

    test('AUDIT8516-242 réponse perdue et relecture impossible : rien n’est '
        'affirmé et Réessayer renvoie le choix', () async {
      final api = _Api();
      final app = _controller(api);
      addTearDown(app.dispose);
      await app.refreshDnsFilter();
      api
        ..lostAnswer = const HttpException('closed')
        ..nextError = const SocketException('offline');

      await app.setAdBlocking(true);

      expect(app.dnsFilterErrorMessage, notLoaded);
      expect(app.isSavingDnsFilter, isFalse);

      await app.retryDnsFilter();
      expect(api.writes, [true, true]);
      expect(app.dnsFilter, _on);
      expect(app.dnsFilterErrorMessage, isNull);
    });

    test('AUDIT8516-242 Réessayer refait la modification refusée', () async {
      final api = _Api();
      final app = _controller(api);
      addTearDown(app.dispose);
      await app.refreshDnsFilter();
      api.nextError = const ApiException(
        statusCode: 429,
        errorCode: 'rate_limited',
      );
      await app.setAdBlocking(true);
      expect(app.dnsFilterErrorMessage, notChanged);
      expect(app.adBlockingShown, isFalse);
      // The server refused: nothing to read again.
      expect(api.reads, hasLength(1));

      await app.retryDnsFilter();

      expect(api.writes, [true, true]);
      expect(api.reads, hasLength(1));
      expect(app.dnsFilter, _on);
      expect(app.dnsFilterErrorMessage, isNull);
    });

    test('AUDIT8516-242 Réessayer relit seulement après une lecture', () async {
      final api = _Api();
      final app = _controller(api);
      addTearDown(app.dispose);
      await app.refreshDnsFilter();
      api.nextError = const ApiException(
        statusCode: 429,
        errorCode: 'rate_limited',
      );
      await app.setAdBlocking(true);
      // The panel is opened again: the abandoned change is forgotten.
      api.nextError = const SocketException('offline');
      await app.refreshDnsFilter();
      expect(app.dnsFilterErrorMessage, notLoaded);

      await app.retryDnsFilter();

      expect(api.writes, [true]);
      expect(api.reads, hasLength(3));
      expect(app.dnsFilter, _off);
      expect(app.dnsFilterErrorMessage, isNull);
    });

    test('un autre compte ne voit jamais le choix du précédent', () async {
      final api = _Api();
      final app = _controller(api);
      addTearDown(app.dispose);
      final reply = Completer<DnsFilterSettings>();
      api.replies.add(reply.future);
      final loading = app.refreshDnsFilter();
      await Future<void>.delayed(Duration.zero);
      app.profile = const UserProfile(
        userId: 'other-account',
        email: 'other@example.com',
        firstName: 'Other',
        emailVerified: true,
      );
      reply.complete(_on);
      await loading;
      expect(app.dnsFilter, isNull);
      expect(app.adBlockingShown, isFalse);
    });
  });
}
