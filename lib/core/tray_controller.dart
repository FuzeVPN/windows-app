// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:io';

import 'package:flutter/widgets.dart';

import 'package:tray_manager/tray_manager.dart' as tray;

import '../app_controller.dart';
import '../l10n/app_localizations.dart';
import 'models.dart';
import 'native_tunnel_errors.dart'
    show connectionCancelledBlockedMessage, otherSessionMessage;
import 'vpn_notification_policy.dart';
import 'window_bridge.dart';

/// What the menu's connection item does, as decided when that menu was built.
enum _ConnectionItemIntent { connect, stop, retryVerification, retrySession }

/// What a notification of the controller changed for the VPN of this account.
typedef _StatusChange = ({
  VpnStatus previous,
  VpnStatus current,
  bool anothersTunnelLost,
  bool intentional,
  bool sessionEnded,
  bool sessionExpired,
  bool settled,
  // The connection that the person asked for runs, or ends with it.
  bool answersPress,
  bool released,
  bool needsAttention,
  bool locationChangeFailed,
});

class TrayController with tray.TrayListener, WidgetsBindingObserver {
  TrayController(
    this._controller, {
    WindowBridge? window,
    this._onQuitRequested,
  }) : _window = window ?? const WindowBridge();

  final AppController _controller;
  final WindowBridge _window;
  final Future<void> Function()? _onQuitRequested;
  bool _isReady = false;
  bool _listening = false;
  int _generation = 0;
  Future<void> _menuRefreshQueue = Future<void>.value();
  // What the VPN of this account did last (see [_ownStatus]).
  VpnStatus _previousStatus = VpnStatus.disconnected;
  // A real resume began while reading the startup state. Remember it until
  // initialization finishes, even if the command has already settled.
  VpnStatus? _startupAttempt;
  // The last settled state that the person knows of: a notification told it, it
  // answered their own press, or the startup met a tunnel. Null until then. The
  // state just before a loss is not enough: an attempt that began by itself, or
  // a state that nobody could read, may have come in between without a word.
  VpnStatus? _knownStatus;
  // The last state shown, and whether it comes from the VPN of another Windows
  // account. Once that account is done, it is still on screen for a moment.
  VpnStatus _shownStatus = VpnStatus.disconnected;
  bool _showsAnothersVpn = false;
  // The person asked for a connection, and nothing has told its outcome.
  bool _awaitsOutcome = false;
  // A stop on purpose was observed and the state has not settled since.
  bool _intentionalStop = false;
  // It was asked for: more than the end of the account session.
  bool _requestedStop = false;
  // Whether the controller had an account profile at its last notification.
  bool _hadProfile = false;
  // The failures already reported for the current incident. Every automatic
  // attempt fails again while the network is away: one report is enough until
  // a tunnel comes up, or the user connects or stops.
  final _reportedFailures = <VpnNotificationEvent>{};
  bool _userConnectRunning = false;
  // Whether the end of a failed server change was already observed.
  bool _locationChangeFailed = false;
  // The badge the plugin last accepted; null to send it again.
  TrayIconBadge? _appliedBadge;
  // The intent of the connection item in the menu Windows currently holds.
  // A click acts on it, never on a toggle evaluated at click time: a menu
  // that went stale can then neither start nor stop the VPN the wrong way.
  _ConnectionItemIntent _connectionItemIntent = _ConnectionItemIntent.connect;
  // What that menu shows; null to send it again.
  String? _appliedMenu;
  // Windows rebuilds the menu in place, even while it is open: a newer one
  // waits for it to close, so that no line changes under the pointer.
  int _openMenus = 0;
  int _closedMenus = 0;
  bool _menuHeld = false;

  Future<void> initialize() async {
    if (!Platform.isWindows) return;
    dispose();
    final generation = _generation;
    _appliedBadge = null;
    _appliedMenu = null;
    _listening = true;
    WidgetsBinding.instance.addObserver(this);
    tray.trayManager.addListener(this);
    _controller.addListener(_onControllerChanged);
    _shownStatus = _controller.vpnStatus;
    _showsAnothersVpn = false;
    _previousStatus = _ownStatus();
    _startupAttempt = null;
    _intentionalStop = false;
    _requestedStop = false;
    _hadProfile = _controller.profile != null;
    _reportedFailures.clear();
    _userConnectRunning = _controller.isUserConnectRunning;
    _knownStatus = _controller.isInitialized ? _previousStatus : null;
    _awaitsOutcome = _userConnectRunning;
    _locationChangeFailed = _controller.locationChangeFailedWhileBlocked;
    try {
      await tray.trayManager.setIcon(_iconPath());
      if (generation != _generation) return;
      await tray.trayManager.setToolTip('FuzeVPN');
      if (generation != _generation) return;
      _isReady = true;
      await _refreshMenu();
      if (generation != _generation || !_isReady) return;
      await _window.setTrayAvailable(true);
    } catch (_) {
      // A missing notification-area icon must never prevent the VPN app from
      // starting. No account or tunnel data is logged here.
      if (generation != _generation) return;
      _generation++;
      _isReady = false;
      await _window.setTrayAvailable(false);
    }
  }

  void dispose() {
    _generation++;
    _isReady = false;
    if (!_listening) return;
    _listening = false;
    WidgetsBinding.instance.removeObserver(this);
    _controller.removeListener(_onControllerChanged);
    tray.trayManager.removeListener(this);
  }

  String _iconPath() =>
      '${File(Platform.resolvedExecutable).parent.path}${Platform.pathSeparator}fuzevpn_tray.ico';

  void _onControllerChanged() {
    _notifyForImportantStatusChange();
    unawaited(_refreshMenuSafely());
  }

  @override
  void didChangeLocales(List<Locale>? locales) {
    if (_controller.language == AppLanguage.system) {
      unawaited(_refreshMenuSafely());
    }
  }

  Future<void> _refreshMenuSafely() async {
    final generation = _generation;
    try {
      await _refreshMenu();
    } catch (_) {
      if (generation != _generation) return;
      _generation++;
      _isReady = false;
      await _window.setTrayAvailable(false);
    }
  }

  /// What the VPN of this account does. That of another one is nothing that
  /// this person connected, or could lose.
  VpnStatus _ownStatus() {
    final shown = _controller.vpnStatus;
    if (shown != _shownStatus) _showsAnothersVpn = false;
    _shownStatus = shown;
    // An attempt or a stop is always one of this window.
    if (_controller.runtimeOwnedByAnotherUser &&
        const {
          VpnStatus.connected,
          VpnStatus.blocked,
          VpnStatus.error,
          VpnStatus.disconnected,
        }.contains(shown)) {
      _showsAnothersVpn = true;
    }
    return _showsAnothersVpn ? VpnStatus.disconnected : shown;
  }

  void _notifyForImportantStatusChange() {
    // The error shown until then says neither why nor that Internet is blocked.
    if (_controller.isSettlingExpiredConnection) return;
    final change = _observeStatusChange();
    if (!_tells(change)) {
      _rememberStartupAttempt(change);
      return;
    }
    final startupAttempt = _startupAttempt;
    _startupAttempt = null;
    if (!_isReady) return;
    if (_controller.runtimeVerificationPending) return;
    // A connection that just failed still reads whether the kill switch
    // blocks: only then is it known what to tell.
    if (_shownStatus == VpnStatus.error &&
        !change.intentional &&
        _controller.isConnectionCommandRunning) {
      _previousStatus = change.previous;
      return;
    }
    final event = _eventToTell(change, startupAttempt);
    if (event == null) return;
    final (:title, :message) = _notificationFor(
      event,
      change,
      AppStrings.forLanguage(_shownLanguage),
    );
    unawaited(_window.showNotification(title: title, message: message));
  }

  /// Compares the state shown now with the last one, and remembers it.
  _StatusChange _observeStatusChange() {
    final previous = _previousStatus;
    final anothersTunnel =
        _showsAnothersVpn && _shownStatus == VpnStatus.connected;
    final current = _ownStatus();
    _previousStatus = current;
    // A stop on purpose may change the state without any notification while
    // its flag is set (a sign-out clears its flag before its last
    // notification): it is remembered until the state settles.
    //
    // A missing profile alone is not a stop on purpose: automatic
    // reconnection deliberately runs without one while a protection is
    // retained (a saved session not verified yet), and its failures must be
    // reported. Only the end of the account session is: the profile that
    // goes away. A session that expires while the kill switch waits for a
    // server change, or for a connection, is not: nothing connects any more,
    // and the user must act. Nor is the connection that such an end stops
    // without any block a connection replaced on purpose, nor the server
    // change that it ends.
    final hasProfile = _controller.profile != null;
    final sessionExpired = _controller.sessionExpiredWhileBlocked;
    final profileLost =
        _hadProfile &&
        !hasProfile &&
        !sessionExpired &&
        !(_awaitsOutcome && _controller.locationChangeLostTunnel);
    _hadProfile = hasProfile;
    // An update or the removal of this device first waits for an answer, and
    // stops nothing without it: until then, a loss is still one.
    final stopRequested =
        _controller.isStoppingVpn ||
        _controller.isSigningOut ||
        (_controller.isInstallingUpdate ||
                _controller.isRevokingCurrentDevice) &&
            (_requestedStop || current == VpnStatus.disconnecting);
    final stoppingOnPurpose = stopRequested || profileLost;
    if (stoppingOnPurpose) _intentionalStop = true;
    if (stopRequested) _requestedStop = true;
    final intentional = _intentionalStop;
    final sessionEnded = intentional && !_requestedStop;
    final settled =
        !stopRequested &&
        !_controller.isConnectionCommandRunning &&
        const {
          VpnStatus.connected,
          VpnStatus.blocked,
          VpnStatus.error,
          VpnStatus.disconnected,
        }.contains(current);
    // The end of the account session stops nothing by itself: a tunnel that
    // it leaves can still be lost, hours later.
    if (settled || !stoppingOnPurpose && current != VpnStatus.disconnecting) {
      _intentionalStop = false;
      _requestedStop = false;
    }
    final userConnect = _controller.isUserConnectRunning;
    final connectBegins = userConnect && !_userConnectRunning;
    final answersPress = userConnect || _userConnectRunning;
    if (stoppingOnPurpose || current == VpnStatus.connected || connectBegins) {
      _reportedFailures.clear();
    }
    _userConnectRunning = userConnect;
    // The person ends the state they knew. Nothing else stops a tunnel first.
    if (stopRequested || connectBegins || current == VpnStatus.disconnecting) {
      _knownStatus = null;
    }
    if (stopRequested || connectBegins) _awaitsOutcome = connectBegins;
    final locationChangeFailedBefore = _locationChangeFailed;
    _locationChangeFailed = _controller.locationChangeFailedWhileBlocked;
    final released = _controller.releasedByAdministrator;
    return (
      previous: previous,
      current: current,
      anothersTunnelLost: anothersTunnel && _shownStatus == VpnStatus.blocked,
      intentional: intentional,
      sessionEnded: sessionEnded,
      sessionExpired: sessionExpired,
      settled: settled,
      answersPress: answersPress,
      released: released,
      needsAttention:
          current == VpnStatus.blocked ||
          current == VpnStatus.error ||
          current == VpnStatus.disconnected && released,
      locationChangeFailed:
          _locationChangeFailed && !locationChangeFailedBefore,
    );
  }

  /// Before the end of the startup, nothing is told (see [_startupAttempt]),
  /// except what becomes of a tunnel, and how a connection that the person
  /// asked for ends. That of a press made before the VPN was read means nothing:
  /// the end of the startup answers it.
  bool _tells(_StatusChange change) =>
      _controller.isInitialized ||
      _isReady &&
          (_knownStatus != null || _showsLiveState && change.answersPress);

  void _rememberStartupAttempt(_StatusChange change) {
    if (change.settled && change.current == VpnStatus.connected) {
      _knownStatus = VpnStatus.connected;
    }
    if (change.intentional ||
        !_controller.windowsNotificationsEnabled ||
        _controller.runtimeVerificationPending) {
      _startupAttempt = null;
    } else if (_controller.isConnectionCommandRunning &&
        (change.current == VpnStatus.preparing ||
            change.current == VpnStatus.connecting)) {
      _startupAttempt = change.current;
    } else if (!change.needsAttention) {
      _startupAttempt = null;
    }
  }

  /// The event that this change calls for, null when there is nothing to tell
  /// or when it was already told.
  VpnNotificationEvent? _eventToTell(
    _StatusChange change,
    VpnStatus? startupAttempt,
  ) {
    final settled = change.settled;
    final event = vpnNotificationEventFor(
      previous: change.needsAttention && !change.intentional
          ? startupAttempt ?? change.previous
          : change.previous,
      current: change.current,
      initialized: _tells(change),
      enabled: _controller.windowsNotificationsEnabled,
      intentional: change.intentional,
      sessionEnded: change.sessionEnded,
      cancelled: _controller.connectCancelledWhileBlocked,
      locationChangeFailed: change.locationChangeFailed,
      locationChangeLostTunnel: _controller.locationChangeLostTunnel,
      waitingForLocationChange: _controller.isWaitingForLocationChange,
      released: change.released,
      anothers: _showsAnothersVpn,
      anothersTunnelLost: change.anothersTunnelLost,
      known: settled ? _knownStatus : null,
      awaited: settled && _awaitsOutcome,
    );
    if (event != null || settled && !_controller.isWaitingForLocationChange) {
      _knownStatus = change.current;
      _awaitsOutcome = false;
    }
    if (event == null) return null;
    if ((event == VpnNotificationEvent.failedWhileBlocked ||
            event == VpnNotificationEvent.importantError) &&
        !_reportedFailures.add(event) &&
        !change.sessionExpired) {
      return null;
    }
    return event;
  }

  /// The language of the notifications and of the menu.
  AppLanguage get _shownLanguage => _controller.language.shownFor(
    WidgetsBinding.instance.platformDispatcher.locales,
  );

  ({String title, String message}) _notificationFor(
    VpnNotificationEvent event,
    _StatusChange change,
    AppStrings strings,
  ) {
    switch (event) {
      case VpnNotificationEvent.connected:
        final location = _controller.tunnelLocation?.displayName;
        return (
          title: strings.text('VPN connecté'),
          message: location == null
              ? strings.text(
                  _controller.splitTunnel.effectiveMode == 'include'
                      ? 'Seules les adresses de votre liste passent par le VPN.'
                      : 'Votre connexion VPN est maintenant protégée.',
                )
              : strings
                    .text('Connexion établie sur {location}.')
                    .replaceAll('{location}', location),
        );
      case VpnNotificationEvent.heldByAnotherAccount:
        return (
          title: strings.text(switch (_shownStatus) {
            VpnStatus.connected => 'VPN connecté',
            VpnStatus.blocked => 'VPN : trafic bloqué',
            _ => 'Connexion VPN impossible',
          }),
          message: strings.text(otherSessionMessage),
        );
      case VpnNotificationEvent.unexpectedDisconnection:
        return (
          title: strings.text('VPN déconnecté'),
          message: [
            strings.text(
              'La connexion VPN s’est interrompue de manière inattendue.',
            ),
            if (_showsAnothersVpn)
              strings.text(otherSessionMessage)
            else if (change.current == VpnStatus.blocked)
              strings.text(_controller.trafficBlockMessage),
          ].join('\n'),
        );
      case VpnNotificationEvent.failedWhileBlocked:
        return (
          title: strings.text('Connexion VPN impossible'),
          message: [
            if (change.sessionExpired)
              strings.text(
                'Votre session a expiré. Connectez-vous de nouveau.',
              ),
            strings.text(_controller.trafficBlockMessage),
          ].join('\n'),
        );
      case VpnNotificationEvent.cancelledWhileBlocked:
        // Calm: the connect was cancelled at the user's request; only the
        // kill switch it leaves in place needs the user's attention.
        return (
          title: strings.text('VPN : trafic bloqué'),
          message: strings.text(
            _controller.blockNotice(connectionCancelledBlockedMessage),
          ),
        );
      case VpnNotificationEvent.stopFailed:
        return (
          title: 'FuzeVPN',
          message: change.current == VpnStatus.connected
              ? strings.text(
                  'Le tunnel VPN est toujours actif. Réessayez la déconnexion.',
                )
              : strings.text(
                  'La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.',
                ),
        );
      case VpnNotificationEvent.stopFailedWhileBlocked:
        return (
          title: strings.text('VPN : trafic bloqué'),
          message: strings.text(
            _controller.blockNotice(
              'Le kill switch bloque toujours le trafic réseau. Réessayez la déconnexion.',
            ),
          ),
        );
      case VpnNotificationEvent.importantError:
        return (
          title: strings.text('Connexion VPN impossible'),
          message: strings.text(
            'FuzeVPN n’a pas pu établir ou rétablir la protection.',
          ),
        );
    }
  }

  Future<void> _refreshMenu() {
    if (!_isReady) return Future<void>.value();
    final generation = _generation;
    // A native tooltip call may finish after a newer controller notification.
    // Keep tooltip/menu pairs ordered and read the latest state at execution.
    final refresh = _menuRefreshQueue.then(
      (_) => _applyMenuRefresh(generation),
    );
    // Preserve each caller's error while allowing recovery to enqueue again.
    _menuRefreshQueue = refresh.then<void>(
      (_) {},
      onError: (Object error, StackTrace stackTrace) {},
    );
    return refresh;
  }

  Future<void> _applyMenuRefresh(int generation) async {
    if (!_isReady || generation != _generation) return;
    final closedMenus = _closedMenus;
    final verificationPending = _controller.runtimeVerificationPending;
    // A running connection, reconnection or renewal can be stopped from
    // here too; any other busy cause keeps the item off.
    final canCancel = _controller.canCancelConnection;
    // Nothing runs, but a server change will connect once it ends.
    final cancelsPlanned = _controller.canCancelPlannedConnection;
    final intent = _connectionIntent();
    // The unknown state keeps its passive retry and adds the explicit stop.
    final offersForcedStop =
        verificationPending && _controller.canDisconnectVpn;
    final isBusy = _controller.isConnectionBusy;
    final canQuickConnect =
        _controller.profile != null || _controller.canResumeOffline;
    final trayLanguage = _shownLanguage;
    final strings = AppStrings.forLanguage(trayLanguage);
    final status = _statusLabel(strings);
    final connectionLabel = strings.text(switch (intent) {
      _ConnectionItemIntent.retryVerification ||
      _ConnectionItemIntent.retrySession => 'Réessayer',
      _ConnectionItemIntent.stop => cancelsPlanned ? 'Annuler' : 'Déconnecter',
      _ConnectionItemIntent.connect =>
        canQuickConnect ? 'Connexion rapide' : 'Se connecter',
    });

    await tray.trayManager.setToolTip('FuzeVPN — $status');
    if (!_isReady || generation != _generation) return;

    // The icon itself shows the state, not only its tooltip.
    final badge = trayIconBadgeFor(
      status: _controller.vpnStatus,
      verificationPending: verificationPending,
      initialized: _showsLiveState,
    );
    if (badge != _appliedBadge) {
      try {
        await tray.trayManager.setIconBadge(badge.channelValue);
        _appliedBadge = badge;
      } catch (_) {
        // The plugin keeps and retries the icon itself; the badge is sent
        // again with the next refresh. Never a reason to drop the tray.
        _appliedBadge = null;
      }
      if (!_isReady || generation != _generation) return;
    }

    if (_openMenus > 0) {
      _menuHeld = true;
      return;
    }
    // The click comes just before the menu's closing answer. Only the answer
    // to a call made after that comes after the click: replaced earlier, the
    // menu would no longer know the line that was clicked.
    if (closedMenus != _closedMenus) return _applyMenuRefresh(generation);
    final menu = _buildMenu(
      strings,
      status: status,
      connectionLabel: connectionLabel,
      connectionDisabled:
          (isBusy && !canCancel) ||
          _controller.runtimeOwnedByAnotherUser ||
          // As in the window: the launch may have a server change to resume,
          // or be about to connect by itself.
          (intent == _ConnectionItemIntent.connect &&
              canQuickConnect &&
              !_controller.isInitialized &&
              !_controller.canConnectDuringLaunch) ||
          // The controller ignores both during a sign-in.
          ((intent == _ConnectionItemIntent.connect ||
                  intent == _ConnectionItemIntent.retrySession) &&
              _controller.isSigningIn),
      offersForcedStop: offersForcedStop,
    );
    // Without the identifiers, which are new for every menu.
    final content = [
      intent.name,
      for (final item in menu.items!)
        '${item.key}/${item.disabled}/${item.label}',
    ].join('\n');
    if (content == _appliedMenu) return;
    // Recorded in the same turn as the menu it describes replaces the
    // previous one: clicks are resolved against that menu.
    _connectionItemIntent = intent;
    _appliedMenu = null;
    await tray.trayManager.setContextMenu(
      menu,
      rightToLeft: trayLanguage.isRightToLeft,
    );
    _appliedMenu = content;
  }

  _ConnectionItemIntent _connectionIntent() {
    if (_controller.runtimeVerificationPending) {
      return _ConnectionItemIntent.retryVerification;
    }
    if (_controller.canCancelConnection ||
        _controller.canCancelPlannedConnection ||
        _controller.requiresExplicitDisconnect) {
      return _ConnectionItemIntent.stop;
    }
    // As in the window: nothing can connect before that verification, or
    // the new sign-in that the page it opens then offers.
    if (_controller.savedSessionVerificationPending &&
        !_controller.canResumeOffline) {
      return _ConnectionItemIntent.retrySession;
    }
    return _ConnectionItemIntent.connect;
  }

  /// What this window does before the controller is initialized is shown, as
  /// in the window itself.
  bool get _showsLiveState =>
      _controller.isInitialized ||
      _controller.canConnectDuringLaunch ||
      _controller.settledDuringLaunch ||
      _controller.isConnectionCommandRunning ||
      _controller.isStoppingVpn;

  String _statusLabel(AppStrings strings) {
    if (_controller.runtimeVerificationPending) {
      return strings.text('État VPN inconnu');
    }
    if (!_showsLiveState) return strings.text('VPN : vérification en cours');
    return strings.text(switch (_controller.vpnStatus) {
      VpnStatus.connected when _controller.runtimeOwnedByAnotherUser =>
        'VPN connecté',
      VpnStatus.connected
          when _controller.splitTunnel.effectiveMode == 'include' =>
        'VPN : protection partielle',
      VpnStatus.connected => 'VPN : protégé',
      VpnStatus.preparing => 'VPN : préparation',
      VpnStatus.connecting => 'VPN : connexion en cours',
      VpnStatus.disconnecting => 'VPN : déconnexion en cours',
      VpnStatus.blocked => 'VPN : trafic bloqué',
      VpnStatus.error => 'VPN : connexion impossible',
      VpnStatus.disconnected => 'VPN : non protégé',
    });
  }

  tray.Menu _buildMenu(
    AppStrings strings, {
    required String status,
    required String connectionLabel,
    required bool connectionDisabled,
    required bool offersForcedStop,
  }) => tray.Menu(
    items: [
      tray.MenuItem(key: 'open', label: strings.text('Ouvrir FuzeVPN')),
      tray.MenuItem(label: status, disabled: true),
      tray.MenuItem.separator(),
      tray.MenuItem(
        key: 'connection',
        label: connectionLabel,
        disabled: connectionDisabled,
      ),
      if (offersForcedStop)
        tray.MenuItem(key: 'disconnect', label: strings.text('Déconnecter')),
      // The item above lifts the block; this one connects again under it.
      if (_controller.offersRetryWhileBlocked)
        tray.MenuItem(key: 'retry', label: strings.text('Réessayer')),
      // The item above connects now; this one gives up what would connect
      // by itself.
      if (_controller.canCancelAutomaticConnection)
        tray.MenuItem(key: 'cancel-automatic', label: strings.text('Annuler')),
      tray.MenuItem(
        key: 'locations',
        label: strings.text('Choisir un emplacement'),
      ),
      tray.MenuItem(key: 'settings', label: strings.text('Réglages')),
      tray.MenuItem(key: 'help', label: strings.text('Aide')),
      tray.MenuItem.separator(),
      tray.MenuItem(key: 'quit', label: strings.text('Quitter FuzeVPN')),
    ],
  );

  @override
  void onTrayIconUnavailable() {
    _generation++;
    _isReady = false;
    unawaited(_window.setTrayAvailable(false));
  }

  @override
  void onTrayIconAvailable() {
    if (!_listening) return;
    unawaited(_restoreTray());
  }

  Future<void> _restoreTray() async {
    final generation = ++_generation;
    _isReady = true;
    _appliedBadge = null;
    _appliedMenu = null;
    await _refreshMenuSafely();
    if (generation == _generation && _isReady) {
      await _window.setTrayAvailable(true);
    }
  }

  @override
  void onTrayIconMouseDown() {
    _controller.pressesOutside.value++;
    unawaited(_show(AppSection.connection));
  }

  @override
  void onTrayIconRightMouseDown() {
    unawaited(_openMenu());
  }

  Future<void> _openMenu() async {
    _openMenus++;
    try {
      // Returns once the menu is closed.
      await tray.trayManager.popUpContextMenu();
    } finally {
      _openMenus--;
      _closedMenus++;
      if (_openMenus == 0 && _menuHeld) {
        _menuHeld = false;
        unawaited(_refreshMenuSafely());
      }
    }
  }

  @override
  void onTrayMenuItemClick(tray.MenuItem menuItem) {
    _controller.pressesOutside.value++;
    switch (menuItem.key) {
      case 'open':
        unawaited(_show(AppSection.connection));
        break;
      case 'connection':
        unawaited(_handleConnection(_connectionItemIntent));
        break;
      case 'disconnect':
        unawaited(_handleConnection(_ConnectionItemIntent.stop));
        break;
      case 'retry':
        unawaited(_retryConnection());
        break;
      case 'cancel-automatic':
        unawaited(_cancelAutomaticConnection());
        break;
      case 'locations':
        unawaited(_show(AppSection.locations));
        break;
      case 'settings':
        unawaited(_show(AppSection.settings));
        break;
      case 'help':
        unawaited(_show(AppSection.help));
        break;
      case 'quit':
        unawaited(_quit());
        break;
    }
  }

  Future<void> _show(AppSection section) async {
    _controller.selectSection(section);
    await _window.show();
  }

  Future<void> _retryConnection() async {
    await _show(AppSection.connection);
    // The menu may have gone stale: the block ended, or an attempt runs.
    if (!_controller.offersRetryWhileBlocked) return;
    await _controller.retryConnection();
  }

  Future<void> _cancelAutomaticConnection() async {
    await _show(AppSection.connection);
    // The attempt may have begun since, and is cancelled likewise. Once it
    // has succeeded, only a Disconnect ends the tunnel.
    if (!_controller.canCancelAutomaticConnection &&
        !_controller.canCancelPlannedConnection &&
        !_controller.canCancelConnection) {
      return;
    }
    await _controller.disconnectVpn();
  }

  Future<void> _handleConnection(_ConnectionItemIntent intent) async {
    await _show(AppSection.connection);
    switch (intent) {
      case _ConnectionItemIntent.stop:
        await _controller.disconnectVpn();
      case _ConnectionItemIntent.retryVerification:
        // Passive, and a no-op once the state is known again.
        await _controller.retryRuntimeVerification();
      case _ConnectionItemIntent.retrySession:
        await _controller.retrySavedSessionVerification();
      case _ConnectionItemIntent.connect:
        // Meanwhile a tunnel came up or a protection was retained: an item
        // that offered to connect never disconnects.
        if (_controller.requiresExplicitDisconnect) return;
        await _controller.quickConnect();
    }
  }

  Future<void> _quit() async {
    final request = _onQuitRequested;
    if (request != null) {
      await _window.show();
      await request();
      return;
    }
    try {
      await tray.trayManager.destroy();
    } finally {
      await _window.quit();
    }
  }
}
