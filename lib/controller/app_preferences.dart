// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../core/answers.dart';
import '../core/models.dart';
import '../core/openvpn_bridge.dart';
import '../core/secure_store.dart';
import '../core/split_tunnel.dart';
import '../core/window_bridge.dart';
import '../core/wireguard_bridge.dart';
import '../l10n/app_localizations.dart';
import 'controller_trace.dart';

/// A setting shown with its default value when it cannot be read.
enum ShownSetting {
  theme,
  protocol,
  language,
  autoConnect,
  notifications,
  selectedLocation(onLocationsPage: true),
  favorites(onLocationsPage: true);

  const ShownSetting({this.onLocationsPage = false});

  final bool onLocationsPage;
}

/// The user's preferences: appearance and language, protocol, network
/// protections, split tunneling, Windows integration and the favorite and
/// recent locations. Owns their values, their startup load and their
/// serialized, durable writes; [AppController] decides when a change is
/// allowed (for example only while disconnected) and what it triggers.
class AppPreferences {
  AppPreferences({
    required this._store,
    required this._window,
    required this._answers,
    required this._notify,
    required this._isDisposed,
  });

  final SecureStore _store;
  final WindowBridge _window;
  final Answers _answers;
  final void Function() _notify;
  final bool Function() _isDisposed;

  ThemeMode themeMode = ThemeMode.light;
  AppLanguage language = AppLanguage.system;
  VpnProtocolPreference protocolPreference = VpnProtocolPreference.automatic;
  VpnProtocol vpnProtocol = VpnProtocol.wireGuard;
  bool killSwitchEnabled = true;
  bool dnsProtectionEnabled = true;
  bool webRtcProtectionEnabled = true;
  bool ipv4OnlyEnabled = false;
  bool automaticReconnectEnabled = true;
  SplitTunnelSettings splitTunnel = SplitTunnelSettings.disabled;
  bool launchWithWindows = false;

  /// [launchWithWindows] is on, but Windows was told not to start the app.
  bool launchBlockedByWindows = false;

  /// [launchWithWindows] is off, and another copy of FuzeVPN is started.
  bool otherCopyLaunchesWithWindows = false;
  int _launchWithWindowsChanges = 0;
  bool autoConnectOnLaunch = false;
  bool windowsNotificationsEnabled = true;
  Set<String> favoriteLocationIds = <String>{};
  List<String> recentLocationIds = <String>[];

  /// The service may resume another server than the first recent one. Saved
  /// with them, as their first entry, for the next window.
  bool lastServerInDoubt = false;

  /// The saved list does not say yet which server the service resumes, or
  /// that it is in doubt.
  bool _lastServerUnsaved = false;

  /// The server that the saved list says the service resumes. Empty when it
  /// says none, null when it could not be read.
  String? _savedLastServer = '';
  static const _doubtMark = '?';
  String? _lastSecurityError;

  /// The saved protections could not be read: the default ones are applied,
  /// and said so, until those are saved.
  bool _securityUnread = false;
  String? get securitySettingsError =>
      _lastSecurityError ??
      (_securityUnread
          ? 'Les réglages de sécurité enregistrés sont illisibles. Les protections par défaut restent activées.'
          : null);
  set securitySettingsError(String? value) {
    _lastSecurityError = value;
    if (value != null) _answers.add(Asked.security);
  }

  String? ipv4OnlySettingsError;
  String? splitTunnelSettingsError;

  /// The saved split tunnel could not be read and may still be intact: a
  /// change reads it again instead of replacing it unseen.
  bool _splitTunnelUnread = false;

  /// So do these lists, shown empty meanwhile.
  bool _favoritesUnread = false;
  bool _recentLocationsUnread = false;

  /// The settings that could not be read at launch: another change does not
  /// end that notice, only their own.
  final _unread = <ShownSetting>{};

  /// What the last change failed with, on the page where it was made.
  String? _lastSettingsError;
  String? _lastLocationError;
  String? get settingsPageError =>
      _lastSettingsError ?? _unreadNotice(onLocationsPage: false);
  String? get locationSettingsError =>
      _lastLocationError ?? _unreadNotice(onLocationsPage: true);
  String? get experienceSettingsError =>
      _lastLocationError ??
      _lastSettingsError ??
      locationSettingsError ??
      settingsPageError;
  set experienceSettingsError(String? value) {
    _lastSettingsError = value;
    _lastLocationError = null;
    if (value != null) _answers.add(Asked.settings);
  }

  String? _unreadNotice({required bool onLocationsPage}) =>
      _unread.any((setting) => setting.onLocationsPage == onLocationsPage)
      ? _storageUnavailable
      : null;

  /// The value shown for [setting] is now the saved one.
  void markRead(ShownSetting setting) {
    if (_unread.remove(setting) && !_isDisposed()) _notify();
  }

  /// Writes reserved and not yet durable: no connection starts meanwhile.
  int experienceWritesPending = 0;
  int securityWritesPending = 0;

  /// Each family of preferences is written strictly in order.
  Future<void> experienceWriteQueue = Future.value();
  Future<void> securityWriteQueue = Future.value();

  SecuritySettings get securitySettings => SecuritySettings(
    killSwitch: killSwitchEnabled,
    dnsProtection: dnsProtectionEnabled,
    webRtcProtection: webRtcProtectionEnabled,
    automaticReconnect: automaticReconnectEnabled,
  );

  void applySecuritySettings(SecuritySettings value) {
    killSwitchEnabled = value.killSwitch;
    dnsProtectionEnabled = value.dnsProtection;
    webRtcProtectionEnabled = value.webRtcProtection;
    automaticReconnectEnabled = value.automaticReconnect;
  }

  /// Gives both engines the protections and split tunnel of the next
  /// connection.
  void configureNative(WireGuardBridge wireguard, OpenVpnBridge openVpn) {
    wireguard.configureNetworkProtection(
      killSwitch: killSwitchEnabled,
      dnsProtection: dnsProtectionEnabled,
      webRtcProtection: webRtcProtectionEnabled,
      ipv4Only: ipv4OnlyEnabled,
    );
    openVpn.configureNetworkProtection(
      killSwitch: killSwitchEnabled,
      dnsProtection: dnsProtectionEnabled,
      webRtcProtection: webRtcProtectionEnabled,
      ipv4Only: ipv4OnlyEnabled,
    );
    wireguard.configureSplitTunnel(splitTunnel);
    openVpn.configureSplitTunnel(splitTunnel);
  }

  /// Reads every saved preference at startup. An unreadable value keeps its
  /// default, and the page that shows it says so; unreadable security settings
  /// keep the secure defaults, and unreadable split-tunnel settings leave it
  /// off.
  Future<void> load() async {
    final savedTheme = await _loadSetting(
      _store.themeMode(),
      stage: 'preferences_theme',
      setting: ShownSetting.theme,
    );
    themeMode = switch (savedTheme) {
      'dark' => ThemeMode.dark,
      'system' => ThemeMode.system,
      _ => ThemeMode.light,
    };
    final savedProtocol = await _loadSetting(
      _store.vpnProtocol(),
      stage: 'preferences_protocol',
      setting: ShownSetting.protocol,
    );
    protocolPreference = switch (savedProtocol) {
      'auto' => VpnProtocolPreference.automatic,
      'wireguard' => VpnProtocolPreference.wireGuard,
      'openvpn' => VpnProtocolPreference.openVpn,
      'amneziawg' => VpnProtocolPreference.amneziaWg,
      'stealth' => VpnProtocolPreference.stealth,
      _ => VpnProtocolPreference.automatic,
    };
    vpnProtocol = switch (protocolPreference) {
      VpnProtocolPreference.openVpn => VpnProtocol.openVpn,
      VpnProtocolPreference.amneziaWg => VpnProtocol.amneziaWg,
      VpnProtocolPreference.stealth => VpnProtocol.stealth,
      VpnProtocolPreference.automatic ||
      VpnProtocolPreference.wireGuard => VpnProtocol.wireGuard,
    };
    final securityClock = Stopwatch()..start();
    traceControllerPhase('startup', 'preferences_security', 'begin');
    try {
      applySecuritySettings(await _store.securitySettings());
      traceControllerPhase(
        'startup',
        'preferences_security',
        'completed',
        durationMs: securityClock.elapsedMilliseconds,
      );
    } catch (error) {
      traceControllerFailure(
        'startup',
        'preferences_security',
        error,
        durationMs: securityClock.elapsedMilliseconds,
      );
      applySecuritySettings(SecuritySettings.secureDefaults);
      traceControllerPhase(
        'startup',
        'preferences_security',
        'fallback',
        code: 'secure_defaults',
      );
      _securityUnread = true;
    }
    try {
      ipv4OnlyEnabled = await _store.ipv4Only();
    } catch (error) {
      traceControllerFailure('startup', 'preferences_ipv4_only', error);
      if (error is FormatException ||
          error is PlatformException && error.code.startsWith('storage_')) {
        ipv4OnlyEnabled = true;
        ipv4OnlySettingsError = 'Réglage IPv4 illisible.';
      }
    }
    // Split tunneling fails safe: any unreadable record leaves it off, so
    // every destination keeps using the VPN.
    try {
      splitTunnel = await _store.splitTunnelSettings();
    } catch (error) {
      traceControllerFailure('startup', 'preferences_split_tunnel', error);
      splitTunnel = SplitTunnelSettings.disabled;
      _splitTunnelUnread = SecureStore.mayBeReadLater(error);
      if (error is FormatException ||
          error is PlatformException && error.code.startsWith('storage_')) {
        splitTunnelSettingsError = 'Les réglages du tunnel fractionné enregistrés sont illisibles. Il reste désactivé.';
      }
    }
    launchWithWindows =
        await traceOptionalLoad<bool>(
          _window.isLaunchAtStartupEnabled(),
          stage: 'windows_startup_preference',
        ) ??
        false;
    launchBlockedByWindows = await _readLaunchBlocked();
    autoConnectOnLaunch =
        await _loadSetting(
          _store.autoConnectOnLaunch(),
          stage: 'preferences_auto_connect',
          setting: ShownSetting.autoConnect,
        ) ==
        'true';
    windowsNotificationsEnabled =
        await _loadSetting(
          _store.windowsNotifications(),
          stage: 'preferences_notifications',
          setting: ShownSetting.notifications,
        ) !=
        'false';
    favoriteLocationIds = {
      ...?await _loadOptional(
        _store.favoriteLocationIds(),
        stage: 'preferences_favorites',
        onStorageFailure: (error) {
          _unread.add(ShownSetting.favorites);
          _favoritesUnread = SecureStore.mayBeReadLater(error);
        },
      ),
    };
    final recent = await _loadOptional(
      _store.recentLocationIds(),
      stage: 'preferences_recent_locations',
      onStorageFailure: (error) =>
          _recentLocationsUnread = SecureStore.mayBeReadLater(error),
    );
    // Unread, the list may hold that doubt.
    lastServerInDoubt = recent == null || recent.contains(_doubtMark);
    _savedLastServer = recent == null
        ? null
        : lastServerInDoubt
        ? ''
        : recent.firstOrNull ?? '';
    recentLocationIds = [...?recent?.where((item) => item != _doubtMark)];
  }

  static const _storageUnavailable =
      'L’accès au stockage protégé a échoué. Relancez l’application, puis contactez l’assistance si le problème persiste.';

  Future<String?> _loadSetting(
    Future<String?> read, {
    required String stage,
    required ShownSetting setting,
  }) => _loadOptional<String?>(
    read,
    stage: stage,
    onStorageFailure: (_) => _unread.add(setting),
  );

  Future<T?> _loadOptional<T>(
    Future<T> read, {
    required String stage,
    required void Function(PlatformException error) onStorageFailure,
  }) => traceOptionalLoad(
    read.onError<PlatformException>((error, stackTrace) {
      if (error.code.startsWith('storage_')) onStorageFailure(error);
      Error.throwWithStackTrace(error, stackTrace);
    }),
    stage: stage,
  );

  /// The interface language, read once the connectivity listener runs.
  Future<void> loadLanguage() async {
    language = AppLanguageLocale.fromStorage(
      await _loadSetting(
        _store.appLanguage(),
        stage: 'preferences_language',
        setting: ShownSetting.language,
      ),
    );
  }

  /// The location chosen last. Unreadable, another one can be used instead:
  /// the page where it is chosen says so.
  Future<String?> loadSelectedLocation() => _loadSetting(
    _store.selectedLocation(),
    stage: 'preferences_selected_location',
    setting: ShownSetting.selectedLocation,
  );

  /// Writes one appearance or selection preference, [setting], after those
  /// already queued; [commit] applies it only once it is durable.
  Future<bool> persistExperience(
    Future<void> Function() write,
    void Function() commit,
    String failureMessage, {
    ShownSetting? setting,
    bool locationPreference = false,
  }) async {
    experienceWritesPending++;
    _notify();
    var saved = false;
    final operation = experienceWriteQueue.then((_) async {
      try {
        await write();
        if (_isDisposed()) return;
        commit();
        _unread.remove(setting);
        experienceSettingsError = null;
        saved = true;
      } catch (_) {
        if (_isDisposed()) return;
        if (locationPreference) {
          _lastLocationError = failureMessage;
          _answers.add(Asked.locationSettings);
        } else {
          experienceSettingsError = failureMessage;
        }
      }
      _notify();
    });
    experienceWriteQueue = operation;
    try {
      await operation;
      return saved;
    } finally {
      experienceWritesPending--;
      if (!_isDisposed()) _notify();
    }
  }

  /// Saves a change of the network protections after the writes already
  /// queued. [mayStart] is checked when the write starts and [mayCommit]
  /// before and after it; [onApplied] runs once the new values are applied.
  Future<void> persistSecurity({
    bool? killSwitch,
    bool? dnsProtection,
    bool? webRtcProtection,
    bool? ipv4Only,
    bool? automaticReconnect,
    required bool Function() mayStart,
    required bool Function() mayCommit,
    required void Function() onApplied,
  }) {
    // Reserve before the queue's first microtask: neither a tray action nor a
    // connection button can capture preferences that are not durable yet.
    securityWritesPending++;
    final operation = securityWriteQueue.then((_) async {
      try {
        if (!mayStart() || !mayCommit()) return;
        final current = securitySettings;
        final next = SecuritySettings(
          killSwitch: killSwitch ?? current.killSwitch,
          dnsProtection: dnsProtection ?? current.dnsProtection,
          webRtcProtection: webRtcProtection ?? current.webRtcProtection,
          automaticReconnect: automaticReconnect ?? current.automaticReconnect,
        );
        securitySettingsError = null;
        _notify();
        if (ipv4Only != null) {
          await _store.saveIpv4Only(ipv4Only);
        } else {
          await _store.saveSecuritySettings(next);
          _securityUnread = false;
        }
        if (_isDisposed() || !mayCommit()) return;
        applySecuritySettings(next);
        if (ipv4Only != null) {
          ipv4OnlyEnabled = ipv4Only;
          ipv4OnlySettingsError = null;
        }
        onApplied();
      } catch (_) {
        if (_isDisposed()) return;
        securitySettingsError =
            'Les réglages de sécurité n’ont pas pu être enregistrés.';
      } finally {
        securityWritesPending--;
        if (!_isDisposed()) _notify();
      }
    });
    securityWriteQueue = operation;
    _notify();
    return operation;
  }

  /// Saves the split-tunnel preferences in the security queue: a connection
  /// never starts with split preferences that are not durable yet.
  Future<void> persistSplitTunnel(
    SplitTunnelSettings value, {
    required bool Function() mayStart,
    required bool Function() mayCommit,
    required void Function() onApplied,
  }) {
    securityWritesPending++;
    final operation = securityWriteQueue.then((_) async {
      try {
        if (!mayStart() || !mayCommit()) return;
        splitTunnelSettingsError = null;
        _notify();
        var next = value;
        if (_splitTunnelUnread) {
          try {
            // The change was made on an empty list that was only shown off.
            next = (await _store.splitTunnelSettings()).copyWith(
              enabled: value.enabled,
            );
          } catch (error) {
            traceControllerFailure(
              'storage',
              'preferences_split_tunnel',
              error,
            );
            if (SecureStore.mayBeReadLater(error)) {
              splitTunnelSettingsError = 'Le stockage protégé de FuzeVPN ne peut pas être utilisé. Réessayez.';
              _answers.add(Asked.splitTunnel);
              return;
            }
          }
          if (_isDisposed() || !mayCommit()) return;
        }
        await _store.saveSplitTunnelSettings(next);
        if (_isDisposed() || !mayCommit()) return;
        _splitTunnelUnread = false;
        splitTunnel = next;
        onApplied();
      } catch (_) {
        if (_isDisposed()) return;
        splitTunnelSettingsError =
            'Le tunnel fractionné n’a pas pu être enregistré.';
        _answers.add(Asked.splitTunnel);
      } finally {
        securityWritesPending--;
        if (!_isDisposed()) _notify();
      }
    });
    securityWriteQueue = operation;
    _notify();
    return operation;
  }

  bool isFavorite(Location location) =>
      favoriteLocationIds.contains(location.id);

  bool isRecent(Location location) => recentLocationIds.contains(location.id);

  /// Favorites first, then recent locations, then by name.
  List<Location> order(List<Location> locations) {
    final result = [...locations];
    result.sort((first, second) {
      final firstFavorite = favoriteLocationIds.contains(first.id);
      final secondFavorite = favoriteLocationIds.contains(second.id);
      if (firstFavorite != secondFavorite) return firstFavorite ? -1 : 1;
      final firstRecent = recentLocationIds.indexOf(first.id);
      final secondRecent = recentLocationIds.indexOf(second.id);
      if (firstRecent != secondRecent) {
        if (firstRecent < 0) return 1;
        if (secondRecent < 0) return -1;
        return firstRecent.compareTo(secondRecent);
      }
      return first.displayName.compareTo(second.displayName);
    });
    return result;
  }

  Future<void> toggleFavorite(Location location) async {
    // Apply each click to the last durable set. An older failed write must
    // never roll a later successful change back in the directory.
    late final Set<String> next;
    await persistExperience(
      () async {
        if (_favoritesUnread) {
          // Shown empty, the list only offered to add.
          next = {
            ...await _readAgain(_store.favoriteLocationIds()),
            location.id,
          };
        } else {
          next = {...favoriteLocationIds};
          if (!next.add(location.id)) next.remove(location.id);
        }
        await _store.saveFavoriteLocationIds(next);
        _favoritesUnread = false;
      },
      () => favoriteLocationIds = next,
      'Ce favori n’a pas pu être enregistré sur cet ordinateur.',
      setting: ShownSetting.favorites,
      locationPreference: true,
    );
  }

  /// Keeps the five most recent locations, best effort. [attested] tells that
  /// the service now resumes [locationId]: the same write ends the doubt.
  void recordRecent(String? locationId, {bool attested = false}) {
    if (locationId == null || locationId.isEmpty) return;
    if (attested &&
        (lastServerInDoubt || recentLocationIds.firstOrNull != locationId)) {
      lastServerInDoubt = false;
      _lastServerUnsaved = true;
    }
    recentLocationIds = [
      locationId,
      ...recentLocationIds.where((item) => item != locationId),
    ].take(5).toList(growable: false);
    unawaited(_saveRecent());
  }

  /// The saved list behind one that was not read at launch, empty once it is
  /// lost. Throws while it is held: writing would then replace it unseen.
  Future<List<String>> _readAgain(Future<List<String>> read) async {
    try {
      return await read;
    } catch (error) {
      if (SecureStore.mayBeReadLater(error)) rethrow;
      return const [];
    }
  }

  /// Before an attempt that may leave another server in the service.
  void doubtLastServer() {
    lastServerInDoubt = _lastServerUnsaved = true;
    unawaited(_saveRecent());
  }

  /// The next window resumes what the service holds when the choice saved is
  /// the server that the saved list names. When that list is out of date, it is
  /// saved again before [locationId] is chosen, or refuses that choice.
  Future<void> saveLastServer(String locationId) async {
    final saved = _savedLastServer;
    if (_lastServerUnsaved && (saved == null || saved == locationId)) {
      await _writeRecent();
    }
  }

  Future<void> _writeRecent() async {
    if (_recentLocationsUnread) {
      final saved = await _readAgain(_store.recentLocationIds());
      if (_recentLocationsUnread) {
        _recentLocationsUnread = false;
        // A doubt it holds is older than what this window knows, which began
        // in doubt.
        recentLocationIds = {
          ...recentLocationIds,
          ...saved.where((item) => item != _doubtMark),
        }.take(5).toList(growable: false);
      }
    }
    final doubt = lastServerInDoubt;
    final recent = recentLocationIds;
    await _store.saveRecentLocationIds([if (doubt) _doubtMark, ...recent]);
    _savedLastServer = doubt ? '' : recent.firstOrNull ?? '';
    // What was noted meanwhile has a write of its own.
    if (doubt == lastServerInDoubt && identical(recent, recentLocationIds)) {
      _lastServerUnsaved = false;
    }
  }

  Future<void> _saveRecent() async {
    try {
      await _writeRecent();
    } catch (_) {
      // Recent locations are a convenience: an unsaved list stays in memory.
    }
  }

  Future<bool> _readLaunchBlocked() async {
    if (!launchWithWindows) return false;
    try {
      return await _window.isLaunchAtStartupBlocked();
    } catch (_) {
      // Only a warning depends on it: an unreadable choice shows none.
      return false;
    }
  }

  Future<bool> _readOtherCopyLaunched() async {
    if (launchWithWindows) return false;
    try {
      return await _window.isOtherCopyLaunchedAtStartup();
    } catch (_) {
      return false;
    }
  }

  /// Reads the launch setting again: it can also be changed in Windows, or by
  /// another copy of FuzeVPN.
  Future<void> refreshLaunchWithWindows() async {
    final change = _launchWithWindowsChanges;
    try {
      final enabled = await _window.isLaunchAtStartupEnabled();
      final blocked = enabled && await _window.isLaunchAtStartupBlocked();
      final otherCopy =
          !enabled && await _window.isOtherCopyLaunchedAtStartup();
      if (_isDisposed() ||
          change != _launchWithWindowsChanges ||
          (enabled == launchWithWindows &&
              blocked == launchBlockedByWindows &&
              otherCopy == otherCopyLaunchesWithWindows)) {
        return;
      }
      launchWithWindows = enabled;
      launchBlockedByWindows = blocked;
      otherCopyLaunchesWithWindows = otherCopy;
      _notify();
    } catch (_) {
      // The last known state stays displayed.
    }
  }

  Future<void> setLaunchWithWindows(bool value) async {
    final change = ++_launchWithWindowsChanges;
    final previous = launchWithWindows;
    final previouslyBlocked = launchBlockedByWindows;
    final previousOtherCopy = otherCopyLaunchesWithWindows;
    launchWithWindows = value;
    if (!value) launchBlockedByWindows = false;
    if (value) otherCopyLaunchesWithWindows = false;
    experienceSettingsError = null;
    _notify();
    try {
      await _window.setLaunchAtStartup(value);
      final blocked = await _readLaunchBlocked();
      final otherCopy = await _readOtherCopyLaunched();
      if (_isDisposed() ||
          change != _launchWithWindowsChanges ||
          (blocked == launchBlockedByWindows &&
              otherCopy == otherCopyLaunchesWithWindows)) {
        return;
      }
      launchBlockedByWindows = blocked;
      otherCopyLaunchesWithWindows = otherCopy;
      _notify();
    } catch (_) {
      if (change != _launchWithWindowsChanges) return;
      launchWithWindows = previous;
      launchBlockedByWindows = previouslyBlocked;
      otherCopyLaunchesWithWindows = previousOtherCopy;
      experienceSettingsError =
          'Le lancement avec Windows n’a pas pu être modifié.';
      _notify();
      // The change before may have been refused too.
      await refreshLaunchWithWindows();
    }
  }

  /// Returns whether the new value was saved.
  Future<bool> setAutoConnectOnLaunch(bool value) async {
    final previous = autoConnectOnLaunch;
    autoConnectOnLaunch = value;
    experienceSettingsError = null;
    _notify();
    try {
      await _store.saveAutoConnectOnLaunch(value);
      markRead(ShownSetting.autoConnect);
      return true;
    } catch (_) {
      autoConnectOnLaunch = previous;
      experienceSettingsError =
          'La connexion automatique n’a pas pu être enregistrée.';
      _notify();
      return false;
    }
  }

  Future<void> setWindowsNotifications(bool value) async {
    final previous = windowsNotificationsEnabled;
    windowsNotificationsEnabled = value;
    experienceSettingsError = null;
    _notify();
    try {
      await _store.saveWindowsNotifications(value);
      markRead(ShownSetting.notifications);
    } catch (_) {
      windowsNotificationsEnabled = previous;
      experienceSettingsError =
          'La préférence de notification n’a pas pu être enregistrée.';
      _notify();
    }
  }
}
