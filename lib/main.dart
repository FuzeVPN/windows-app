// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:ui';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import 'app_controller.dart';
import 'app_exit.dart';
import 'app_shell.dart';
import 'app_theme.dart';
import 'brand_config.dart';
import 'core/diagnostic_log.dart';
import 'core/models.dart' show VpnStatus;
import 'core/tray_controller.dart';
import 'core/window_bridge.dart';
import 'l10n/app_localizations.dart';
import 'l10n/framework_localizations.dart';
import 'press_guard.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  installGlobalErrorHandlers();
  final controller = AppController();
  final navigatorKey = GlobalKey<NavigatorState>();
  Future<void> confirmExit() async {
    final context = navigatorKey.currentContext;
    if (context != null) await requestAppExit(context, controller);
  }

  // Without a notification-area icon, closing the window cannot hide it:
  // Windows keeps it open and this opens the same Quit confirmation, so that
  // a way to quit always exists.
  const WindowBridge().setCloseRequestHandler(confirmExit);
  const WindowBridge().setSessionEndingHandler(
    () => cleanUpForSessionEnd(controller),
  );
  await TrayController(controller, onQuitRequested: confirmExit).initialize();
  runApp(FuzeVpnApp(controller: controller, navigatorKey: navigatorKey));
}

/// Records every uncaught error in the local diagnostic log, by category
/// only (never its message or stack, which may carry account data), and
/// keeps the interface running. In debug builds Flutter's own reporting
/// still runs as well.
void installGlobalErrorHandlers() {
  final presentError = FlutterError.onError;
  FlutterError.onError = (details) {
    unawaited(
      DiagnosticLog.recordFailure(
        area: 'app',
        event: 'uncaught_error',
        error: details.exception,
        stage: 'flutter_framework',
      ),
    );
    if (kDebugMode) presentError?.call(details);
  };
  // Errors outside the framework's callbacks (asynchronous gaps, timers,
  // platform messages): the root zone's equivalent of runZonedGuarded.
  PlatformDispatcher.instance.onError = (error, stack) {
    unawaited(
      DiagnosticLog.recordFailure(
        area: 'app',
        event: 'uncaught_error',
        error: error,
        stage: 'platform_dispatcher',
      ),
    );
    // Handled: the process keeps running instead of reporting a crash.
    return true;
  };
}

Future<void> _waitBeforeSurvivalCheck() =>
    Future<void>.delayed(const Duration(seconds: 3));

AppStrings _shownStrings(AppController controller) => AppStrings.forLanguage(
  controller.language.shownFor(PlatformDispatcher.instance.locales),
);

/// Another program can still have the shutdown cancelled after the VPN was
/// stopped for it. The user then goes on without any protection, and a stop
/// on purpose is never notified: this says it once. Nothing reconnects alone.
Future<void> _tellIfSessionGoesOn(
  AppController controller,
  WindowBridge window,
  Future<void> Function() nextCheck,
) async {
  bool stopping() =>
      controller.isStoppingVpn ||
      controller.vpnStatus == VpnStatus.disconnecting;
  var untouched = true;
  void watch() {
    // Turned on again, or not stopped after all, which is said elsewhere.
    if (!stopping() && controller.vpnStatus != VpnStatus.disconnected) {
      untouched = false;
    }
  }

  controller.addListener(watch);
  try {
    watch();
    while (untouched) {
      await nextCheck();
      if (!window.isSessionEnding && !stopping()) break;
    }
  } finally {
    controller.removeListener(watch);
  }
  watch();
  if (!untouched ||
      controller.runtimeVerificationPending ||
      !controller.windowsNotificationsEnabled) {
    return;
  }
  final strings = _shownStrings(controller);
  try {
    await window.showNotification(
      title: strings.text('VPN déconnecté'),
      message: strings.text('VPN : non protégé'),
    );
  } catch (_) {
    // Only informative: the window is closing after all.
  }
}

/// Windows ends the session (sign-out, restart, shutdown). An installed copy
/// leaves the VPN to its Windows service, as Quit does. A portable copy's
/// engine stops with this process and would leave its kill switch blocking
/// the network: it runs the explicit stop first, as its Quit does, while
/// Windows waits (the native side bounds the wait).
Future<void> cleanUpForSessionEnd(
  AppController controller, {
  WindowBridge window = const WindowBridge(),
  Duration deadline = const Duration(seconds: 18),
  Future<void> Function() nextSurvivalCheck = _waitBeforeSurvivalCheck,
}) async {
  // Startup may not have read the mode yet. Only a read that fails or stays
  // silent leaves the copy treated as portable. Windows waits 3 s for the
  // answer to this event.
  await controller.updates.ensureInstallationMode().timeout(
    const Duration(seconds: 1),
    onTimeout: () {},
  );
  final portable = !controller.updates.canUseInstaller;
  bool engaged() =>
      controller.isStoppingVpn ||
      controller.vpnStatus == VpnStatus.disconnecting ||
      controller.canCancelConnection ||
      controller.requiresExplicitDisconnect ||
      controller.retainsBlockingProtection ||
      controller.runtimeVerificationPending;
  if (!portable || !engaged()) return;
  await window.beginSessionEndCleanup(
    _shownStrings(controller).text(
      'FuzeVPN arrête le VPN et retire ses protections avant la fin de la session.',
    ),
  );
  unawaited(() async {
    // A revocation owns the VPN before the server replies. If it is refused,
    // the explicit stop is still owed. Sign-out and installation likewise
    // take over the stop and make an immediate disconnectVpn() a no-op.
    final ready = Completer<void>();
    var stoppedHere = false;
    void checkOwner() {
      if (ready.isCompleted) return;
      if (!engaged() ||
          (!controller.isRevokingCurrentDevice &&
              !controller.isSigningOut &&
              !controller.isInstallingUpdate)) {
        ready.complete();
      }
    }

    controller.addListener(checkOwner);
    try {
      checkOwner();
      // Share one deadline across the wait for the owner and the actual
      // disconnect. A disconnect already in flight returns its own future.
      await ready.future
          .then((_) async {
            if (!engaged()) return;
            // The user may have asked for this very stop already.
            stoppedHere =
                !controller.isStoppingVpn &&
                controller.vpnStatus != VpnStatus.disconnecting;
            await controller.disconnectVpn();
          })
          .timeout(deadline);
    } catch (_) {
      // The native deadline ends the wait; the outcome is in the log.
    } finally {
      controller.removeListener(checkOwner);
      await window.endSessionEndCleanup();
    }
    if (stoppedHere) {
      await _tellIfSessionGoesOn(controller, window, nextSurvivalCheck);
    }
  }());
}

class FuzeVpnApp extends StatefulWidget {
  const FuzeVpnApp({super.key, this.controller, this.navigatorKey});

  final AppController? controller;
  final GlobalKey<NavigatorState>? navigatorKey;

  @override
  State<FuzeVpnApp> createState() => _FuzeVpnAppState();
}

class _FuzeVpnAppState extends State<FuzeVpnApp> with WidgetsBindingObserver {
  late final AppController _controller = widget.controller ?? AppController();
  ThemeMode? _titleBarTheme;

  void _syncTitleBarTheme() {
    if (_titleBarTheme == _controller.themeMode) return;
    _titleBarTheme = _controller.themeMode;
    unawaited(const WindowBridge().setTheme(_controller.themeMode.name));
  }

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _controller.addListener(_syncTitleBarTheme);
    _syncTitleBarTheme();
    unawaited(_controller.initialize());
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _controller.removeListener(_syncTitleBarTheme);
    if (widget.controller == null) {
      _controller.dispose();
    }
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed) _controller.renewSessionIfDue();
  }

  @override
  void didChangeLocales(List<Locale>? locales) {
    if (_controller.language == AppLanguage.system) setState(() {});
  }

  Locale get _themeLocale =>
      _controller.language.locale ??
      AppStrings.resolveLocales(
        WidgetsBinding.instance.platformDispatcher.locales,
      );

  @override
  Widget build(BuildContext context) => AnimatedBuilder(
    // Not only for the theme and the language: no page listens to the
    // controller. They are refreshed, and their didUpdateWidget called, because
    // MaterialApp is built again at each notification.
    animation: _controller,
    builder: (context, _) => MaterialApp(
      navigatorKey: widget.navigatorKey,
      title: BrandConfig.appName,
      debugShowCheckedModeBanner: false,
      theme: AppTheme.light(locale: _themeLocale),
      darkTheme: AppTheme.dark(locale: _themeLocale),
      // Here rather than in the shell, so that every dialog gets them.
      highContrastTheme: AppTheme.light(
        locale: _themeLocale,
        highContrast: true,
      ),
      highContrastDarkTheme: AppTheme.dark(
        locale: _themeLocale,
        highContrast: true,
      ),
      themeMode: _controller.themeMode,
      locale: _controller.language.locale,
      supportedLocales: AppStrings.supportedLocales,
      localizationsDelegates: [
        AppLocalizations.delegate,
        ...appFrameworkLocalizationsDelegates,
      ],
      localeListResolutionCallback: (locales, supportedLocales) =>
          AppStrings.resolveLocales(locales ?? const []),
      builder: (context, child) =>
          PressGuard(controller: _controller, child: child!),
      home: AppShell(controller: _controller),
    ),
  );
}
