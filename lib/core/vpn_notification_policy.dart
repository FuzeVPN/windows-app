// SPDX-License-Identifier: MPL-2.0
import 'models.dart';

enum VpnNotificationEvent {
  connected,
  unexpectedDisconnection,
  importantError,

  /// A connection or reconnection failed and the VPN's protections keep
  /// blocking Internet access (kill switch): the user must act.
  failedWhileBlocked,

  /// A connect was cancelled at the user's request (connection_cancelled)
  /// and the kill switch it prepared keeps blocking Internet access until
  /// the explicit Disconnect. Not a failure: reported calmly, since the
  /// window may be hidden.
  cancelledWhileBlocked,

  /// A requested stop left a tunnel running or could not be confirmed.
  stopFailed,

  /// A stop on purpose (Disconnect, sign-out) failed and the VPN's
  /// protections keep blocking Internet access: the user must try again.
  stopFailedWhileBlocked,

  /// Another Windows account has the VPN: the connection that was tried here
  /// ends, or the kill switch of that account begins to block Internet access.
  heldByAnotherAccount,
}

/// Keeps Windows notifications intentionally rare and predictable.
///
/// [intentional]: the VPN is being stopped on purpose (explicit Disconnect,
/// account sign-out, update installation, removal of this device). Its end
/// is never presented as an unexpected interruption, nor the connection it
/// replaces as a failed one. A stop that fails and leaves Internet blocked is
/// still reported, since the window may be hidden.
///
/// [sessionEnded]: that end only comes from the account session, which nobody
/// asked to close: the connection it ends is a failed one.
///
/// [cancelled]: the connect in progress was cancelled at the user's request
/// (connection_cancelled). A kill switch it leaves in place is reported as
/// [VpnNotificationEvent.cancelledWhileBlocked], never as a failure.
///
/// [locationChangeFailed]: a server change just ended without the
/// reconnection it promised. Its state may not change: the kill switch was
/// already blocking while the change was followed.
///
/// [locationChangeLostTunnel]: a server change left no tunnel and will not
/// bring one back. Without a kill switch, the state then only says that the
/// VPN is off.
///
/// [waitingForLocationChange]: the kill switch blocks until the server is
/// ready, then the connection follows. That is no failure.
///
/// [anothers]: the VPN shown belongs to another Windows account. [previous]
/// and [current] then only tell of the one of this account: nothing.
/// [anothersTunnelLost]: that account keeps the kill switch without a tunnel.
///
/// [released]: an administrator released the VPN. Nothing blocks or connects
/// any more, whatever was shown before.
///
/// [known]: the last settled state that the person knows of, once [current] is
/// settled too. What came since then may have told nothing of a loss.
///
/// [awaited]: the person asked for the connection that [current] ends, and
/// nothing has told them its outcome yet.
VpnNotificationEvent? vpnNotificationEventFor({
  required VpnStatus previous,
  required VpnStatus current,
  required bool initialized,
  required bool enabled,
  bool intentional = false,
  bool sessionEnded = false,
  bool cancelled = false,
  bool locationChangeFailed = false,
  bool locationChangeLostTunnel = false,
  bool waitingForLocationChange = false,
  bool released = false,
  bool anothers = false,
  bool anothersTunnelLost = false,
  VpnStatus? known,
  bool awaited = false,
}) {
  if (!initialized || !enabled) return null;
  final tried =
      awaited ||
      previous == VpnStatus.preparing ||
      previous == VpnStatus.connecting;
  if (anothers && !intentional && (tried || anothersTunnelLost)) {
    return VpnNotificationEvent.heldByAnotherAccount;
  }
  final event = _eventBetween(
    previous: previous,
    current: current,
    intentional: intentional,
    sessionEnded: sessionEnded,
    cancelled: cancelled,
    locationChangeFailed: locationChangeFailed,
    waitingForLocationChange: waitingForLocationChange,
    released: released,
  );
  if (event != null || intentional || waitingForLocationChange) return event;
  if (awaited &&
      (current == VpnStatus.error ||
          locationChangeLostTunnel && current == VpnStatus.disconnected)) {
    return VpnNotificationEvent.importantError;
  }
  // The VPN was shown off already, a server change having stopped its tunnel.
  if (awaited && released && current == VpnStatus.disconnected) {
    return VpnNotificationEvent.unexpectedDisconnection;
  }
  if (awaited && current == VpnStatus.blocked) {
    return cancelled
        ? VpnNotificationEvent.cancelledWhileBlocked
        : VpnNotificationEvent.failedWhileBlocked;
  }
  // The failure told until then did not say that Internet is blocked.
  if (known == VpnStatus.error && current == VpnStatus.blocked) {
    return VpnNotificationEvent.failedWhileBlocked;
  }
  final lost = switch (known) {
    VpnStatus.connected => current != VpnStatus.connected,
    // Nothing holds the traffic back any more, and nobody asked for that.
    VpnStatus.blocked =>
      current == VpnStatus.disconnected || current == VpnStatus.error,
    _ => false,
  };
  return lost ? VpnNotificationEvent.unexpectedDisconnection : null;
}

/// What the change from one state to the next one tells by itself.
VpnNotificationEvent? _eventBetween({
  required VpnStatus previous,
  required VpnStatus current,
  required bool intentional,
  required bool sessionEnded,
  required bool cancelled,
  required bool locationChangeFailed,
  required bool waitingForLocationChange,
  required bool released,
}) {
  final failedWhileBlocked = cancelled
      ? VpnNotificationEvent.cancelledWhileBlocked
      : VpnNotificationEvent.failedWhileBlocked;
  if (locationChangeFailed &&
      !intentional &&
      previous != VpnStatus.connected &&
      current == VpnStatus.blocked) {
    return failedWhileBlocked;
  }
  if (previous == current) return null;
  if (intentional && previous == VpnStatus.disconnecting) {
    return switch (current) {
      VpnStatus.connected || VpnStatus.error => VpnNotificationEvent.stopFailed,
      VpnStatus.blocked => VpnNotificationEvent.stopFailedWhileBlocked,
      _ => null,
    };
  }
  if (current == VpnStatus.connected) {
    return VpnNotificationEvent.connected;
  }
  if (intentional) {
    final connectionEnded =
        (previous == VpnStatus.preparing || previous == VpnStatus.connecting) &&
        (current == VpnStatus.error || current == VpnStatus.disconnected);
    if (connectionEnded) {
      return sessionEnded ? VpnNotificationEvent.importantError : null;
    }
    if (current == VpnStatus.disconnected ||
        current == VpnStatus.disconnecting ||
        current == VpnStatus.blocked) {
      return null;
    }
  }
  if (released && current == VpnStatus.disconnected) {
    return VpnNotificationEvent.unexpectedDisconnection;
  }
  if (previous == VpnStatus.connected &&
      (current == VpnStatus.disconnected || current == VpnStatus.blocked)) {
    return VpnNotificationEvent.unexpectedDisconnection;
  }
  if (current == VpnStatus.blocked &&
      (previous == VpnStatus.connecting || previous == VpnStatus.preparing)) {
    return waitingForLocationChange ? null : failedWhileBlocked;
  }
  if (current == VpnStatus.error) {
    return VpnNotificationEvent.importantError;
  }
  return null;
}

/// The state badge drawn over the notification-area icon.
enum TrayIconBadge {
  none('none'),
  protected('protected'),
  pending('pending'),
  blocked('blocked'),
  alert('alert');

  const TrayIconBadge(this.channelValue);

  /// The value the tray plugin's setIconBadge method expects.
  final String channelValue;
}

/// What the notification-area icon shows: the user sees the state without
/// opening the window or hovering for the tooltip.
TrayIconBadge trayIconBadgeFor({
  required VpnStatus status,
  required bool verificationPending,
  required bool initialized,
}) {
  if (verificationPending || !initialized) return TrayIconBadge.pending;
  return switch (status) {
    VpnStatus.connected => TrayIconBadge.protected,
    VpnStatus.preparing ||
    VpnStatus.connecting ||
    VpnStatus.disconnecting => TrayIconBadge.pending,
    VpnStatus.blocked => TrayIconBadge.blocked,
    VpnStatus.error => TrayIconBadge.alert,
    VpnStatus.disconnected => TrayIconBadge.none,
  };
}
