// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:ffi' show DynamicLibrary, DynamicLibraryExtension, Int32, Uint32;
import 'dart:io';

import 'package:flutter/services.dart';

import 'split_tunnel.dart';

/// [systemResumed] is sent at every wake-up of the PC. [userResumed] follows
/// it once a person is back, sometimes hours later.
/// [standbyEnded] replaces both on a PC with modern standby, which begins each
/// time the screen turns off. Unlike a sleep, it often leaves the tunnel up.
enum WindowsConnectivityEvent {
  networkAvailable,
  systemResumed,
  userResumed,
  standbyEnded,
}

/// Outcome of [RuntimeReleaseBridge.releaseRuntimeAsAdministrator].
enum RuntimeReleaseStatus {
  /// The service disconnected both protocols and released the other
  /// account's runtime and persistent kill switch.
  released,

  /// The administrator prompt (UAC) was declined.
  cancelled,

  /// The credentials given are not those of an elevated administrator.
  refused,

  /// Not available here (portable copy).
  unsupported,

  /// The service is unreachable or untrusted, or another release runs.
  failed,
}

/// Lets an administrator release a VPN runtime (and its persistent kill
/// switch) that another Windows account left engaged on this PC. The
/// service shows a UAC prompt parented to the FuzeVPN window and relaunches
/// the signed interface elevated; only this explicit action releases
/// another account's runtime.
class RuntimeReleaseBridge {
  const RuntimeReleaseBridge();

  // The window channel owns the UAC prompt's parent window; the WireGuard
  // channel is the service contract's other route, used by an interface
  // whose window channel does not route the call.
  static const _windowChannel = MethodChannel('fuzevpn/window');
  static const _wireGuardChannel = MethodChannel(
    'com.fuzevpn/windows_wireguard',
  );

  Future<({RuntimeReleaseStatus status, int? windowsError})>
  releaseRuntimeAsAdministrator() async {
    if (!Platform.isWindows) {
      return (status: RuntimeReleaseStatus.unsupported, windowsError: null);
    }
    try {
      Object? result;
      try {
        result = await _windowChannel.invokeMethod<Object?>(
          'releaseRuntimeAsAdministrator',
        );
      } on MissingPluginException {
        // Never answered by the window channel: nothing was started there.
        result = await _wireGuardChannel.invokeMethod<Object?>(
          'releaseRuntimeAsAdministrator',
        );
      }
      final map = result is Map ? result : const {};
      final error = map['win32_error'];
      final status = switch (map['status']) {
        'released' => RuntimeReleaseStatus.released,
        'cancelled' => RuntimeReleaseStatus.cancelled,
        'refused' => RuntimeReleaseStatus.refused,
        'unsupported' => RuntimeReleaseStatus.unsupported,
        _ => RuntimeReleaseStatus.failed,
      };
      return (status: status, windowsError: error is int ? error : null);
    } on MissingPluginException {
      // An interface without the native route: nothing was released.
      return (status: RuntimeReleaseStatus.unsupported, windowsError: null);
    } on PlatformException catch (error) {
      final details = error.details;
      final code = details is Map ? details['win32_error'] : null;
      return (
        status: RuntimeReleaseStatus.failed,
        windowsError: code is int ? code : null,
      );
    }
  }
}

class WindowBridge {
  const WindowBridge();

  static const _channel = MethodChannel('fuzevpn/window');
  // A missing native version must not label a new device as an old release.
  static const fallbackDeviceName = 'FuzeVPN -- Windows';

  /// Opaque identifier of the physical route, independent of the VPN adapter.
  /// Missing or ambiguous network identity always restarts automatic selection.
  Future<String?> physicalNetworkId() async {
    if (!Platform.isWindows) return null;
    try {
      return await _channel
          .invokeMethod<String>('physicalNetworkId')
          .timeout(const Duration(seconds: 1));
    } catch (_) {
      return null;
    }
  }

  /// Whether applications can be excluded from the tunnel here (read-only
  /// check of the split tunnel driver, no privilege needed).
  Future<SplitTunnelAppsAvailability> splitTunnelAppsAvailability() async {
    if (!Platform.isWindows) return SplitTunnelAppsAvailability.unknown;
    try {
      return SplitTunnelAppsAvailability.fromReply(
        await _channel.invokeMethod<Object?>('splitTunnelAppsAvailability'),
      );
    } catch (_) {
      return SplitTunnelAppsAvailability.unknown;
    }
  }

  /// The executable the user picks to exclude from the tunnel, or null when
  /// the picker is cancelled. Throws a [PlatformException]
  /// (split_tunnel_app_invalid, split_tunnel_app_forbidden) for a file that
  /// cannot be excluded.
  Future<String?> pickSplitTunnelApplication({required String title}) async {
    if (!Platform.isWindows) return null;
    return _channel.invokeMethod<String>('pickSplitTunnelApplication', {
      'title': title,
    });
  }

  Future<String> deviceName() async {
    if (!Platform.isWindows) return fallbackDeviceName;
    try {
      final value = await _channel.invokeMethod<String>('getDeviceName');
      final name = value?.trim();
      return name == null || name.isEmpty ? fallbackDeviceName : name;
    } catch (_) {
      return fallbackDeviceName;
    }
  }

  Future<void> show() async {
    if (!Platform.isWindows) return;
    try {
      await _channel.invokeMethod<void>('show');
    } on PlatformException {
      // The tray remains usable even if Windows cannot restore the window.
    }
  }

  /// Exits after the caller confirms the runtime-specific consequence: an
  /// installed service retains its lifetime, tunnel and kill switch; the
  /// portable engine stops with this window and keeps a kill switch that no
  /// explicit stop released beforehand.
  Future<void> quit() async {
    if (!Platform.isWindows) return;
    await _channel.invokeMethod<void>('quit');
  }

  Future<bool> isLaunchAtStartupEnabled() async {
    if (!Platform.isWindows) return false;
    return await _channel.invokeMethod<bool>('isLaunchAtStartupEnabled') ??
        false;
  }

  /// Whether the launch asked for above was turned off in Windows itself
  /// (Settings, Task Manager). Windows keeps that choice apart and ignores
  /// ours: only the person can lift it, there.
  Future<bool> isLaunchAtStartupBlocked() async {
    if (!Platform.isWindows) return false;
    return await _channel.invokeMethod<bool>('isLaunchAtStartupBlocked') ??
        false;
  }

  /// Whether signing in to Windows starts another copy of FuzeVPN, portable
  /// or installed, instead of this one.
  Future<bool> isOtherCopyLaunchedAtStartup() async {
    if (!Platform.isWindows) return false;
    return await _channel.invokeMethod<bool>('isOtherCopyLaunchedAtStartup') ??
        false;
  }

  Future<void> setTrayAvailable(bool available) async {
    if (!Platform.isWindows) return;
    try {
      await _channel.invokeMethod<void>('setTrayAvailable', {
        'available': available,
      });
    } catch (_) {
      if (!available) await show();
    }
  }

  /// The title bar follows the theme chosen here ([theme]: light, dark or
  /// system), which can differ from the one of Windows.
  Future<void> setTheme(String theme) async {
    if (!Platform.isWindows) return;
    try {
      await _channel.invokeMethod<void>('setTheme', {'theme': theme});
    } catch (_) {
      // Appearance only: the title bar keeps the theme of Windows.
    }
  }

  Future<void> setLaunchAtStartup(bool enabled) async {
    if (!Platform.isWindows) return;
    await _channel.invokeMethod<void>('setLaunchAtStartup', {
      'enabled': enabled,
    });
  }

  Future<void> showNotification({
    required String title,
    required String message,
  }) async {
    if (!Platform.isWindows) return;
    try {
      await _channel.invokeMethod<void>('showNotification', {
        'title': title,
        'message': message,
      });
    } on PlatformException {
      // Notifications are informative and must never affect the VPN state.
    }
  }

  // The channel has a single native-to-Dart handler: both subscriptions
  // share it, and it is removed once neither is registered.
  static Future<void> Function(WindowsConnectivityEvent event)?
  _connectivityHandler;
  static Future<void> Function()? _closeRequestHandler;
  static Future<void> Function()? _sessionEndingHandler;

  static void _syncNativeEventHandler() {
    _channel.setMethodCallHandler(
      _connectivityHandler == null &&
              _closeRequestHandler == null &&
              _sessionEndingHandler == null
          ? null
          : _handleNativeEvent,
    );
  }

  static Future<void> _handleNativeEvent(MethodCall call) async {
    switch (call.method) {
      case 'networkAvailable':
        await _connectivityHandler?.call(
          WindowsConnectivityEvent.networkAvailable,
        );
      case 'systemResumed':
        await _connectivityHandler?.call(
          WindowsConnectivityEvent.systemResumed,
        );
      case 'userResumed':
        await _connectivityHandler?.call(WindowsConnectivityEvent.userResumed);
      case 'standbyEnded':
        await _connectivityHandler?.call(WindowsConnectivityEvent.standbyEnded);
      case 'closeRequested':
        final handler = _closeRequestHandler;
        if (handler == null) return;
        // The confirmation may stay open for a long time: the native call
        // never waits for it, and a failure there never reaches Windows.
        unawaited(Future<void>.sync(handler).catchError((Object _) {}));
      case 'sessionEnding':
        // Answered once the handler has decided: it calls
        // [beginSessionEndCleanup] first when a cleanup must run, and
        // Windows then waits for [endSessionEndCleanup] within a deadline.
        final handler = _sessionEndingHandler;
        if (handler == null) return;
        try {
          await handler();
        } catch (_) {
          // The session ends anyway; the answer only ends the native wait.
        }
    }
  }

  /// Registers what runs when Windows ends the session (sign-out, restart,
  /// shutdown). [handler] must return quickly: it starts its cleanup and
  /// announces it with [beginSessionEndCleanup] before returning.
  void setSessionEndingHandler(Future<void> Function()? handler) {
    if (!Platform.isWindows) return;
    _sessionEndingHandler = handler;
    _syncNativeEventHandler();
  }

  /// Windows keeps the session open, showing [reason], until
  /// [endSessionEndCleanup] or a native deadline.
  Future<void> beginSessionEndCleanup(String reason) async {
    if (!Platform.isWindows) return;
    try {
      await _channel.invokeMethod<void>('beginSessionEndCleanup', {
        'reason': reason,
      });
    } on PlatformException {
      // Without a block reason the cleanup still runs, best effort.
    }
  }

  /// Whether Windows is ending this session. It no longer is once a shutdown
  /// was cancelled, even after [setSessionEndingHandler]'s handler ran.
  bool get isSessionEnding =>
      Platform.isWindows && _systemMetric(_smShuttingDown) != 0;

  // Windows SDK, winuser.h.
  static const _smShuttingDown = 0x2000;
  static final _systemMetric = DynamicLibrary.open('user32.dll')
      .lookupFunction<Int32 Function(Int32), int Function(int)>(
        'GetSystemMetrics',
      );

  /// The longest time between the two clicks of a double click, as set in
  /// Windows: 200 to 900 ms in its settings, 500 ms unless changed there.
  Duration get doubleClickTime =>
      Duration(milliseconds: Platform.isWindows ? _doubleClickTime() : 500);

  static final _doubleClickTime = DynamicLibrary.open('user32.dll')
      .lookupFunction<Uint32 Function(), int Function()>('GetDoubleClickTime');

  Future<void> endSessionEndCleanup() async {
    if (!Platform.isWindows) return;
    try {
      await _channel.invokeMethod<void>('endSessionEndCleanup');
    } on PlatformException {
      // The native deadline ends the wait.
    }
  }

  void startConnectivityListener(
    Future<void> Function(WindowsConnectivityEvent event) handler,
  ) {
    if (!Platform.isWindows) return;
    _connectivityHandler = handler;
    _syncNativeEventHandler();
  }

  void stopConnectivityListener() {
    if (!Platform.isWindows) return;
    _connectivityHandler = null;
    _syncNativeEventHandler();
  }

  /// Registers what answers a request to close the window that Windows could
  /// not turn into "hide to the notification area" because no icon exists
  /// there. The window then stays open and is the only place left to quit
  /// from: [handler] opens the Quit confirmation. The request itself changes
  /// nothing in the VPN. Passing null removes the registration.
  void setCloseRequestHandler(Future<void> Function()? handler) {
    if (!Platform.isWindows) return;
    _closeRequestHandler = handler;
    _syncNativeEventHandler();
  }
}
