// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'announced.dart';
import 'app_controller.dart';
import 'app_theme.dart';
import 'core/models.dart';
import 'core/window_bridge.dart';
import 'failure_notice.dart';
import 'focus_outline.dart';
import 'l10n/app_localizations.dart';

final _pendingExitDialogs = <AppController>{};

enum _ExitDecision { quit }

const _protectionPersists =
    'Si vous quittez maintenant, le kill switch peut continuer à bloquer Internet après la fermeture. Relancez FuzeVPN et choisissez Déconnecter pour le retirer.';

/// Longer than the slowest double-click Windows accepts (900 ms).
const _secondQuitDelay = Duration(seconds: 1);

final _activationKeys = {
  LogicalKeyboardKey.enter,
  LogicalKeyboardKey.numpadEnter,
  LogicalKeyboardKey.space,
};

/// Shared by the account panel, the sign-in dialog, the Windows
/// notification-area menu and a close request that no notification-area icon
/// can absorb.
///
/// Quitting is never refused. In an installed copy, it closes the interface
/// only: the Windows service keeps the tunnel, the kill switch and an
/// operation it already received, and the dialog offers Disconnect beside it
/// while something is engaged. In a portable copy, Quit first performs the
/// explicit stop, which is what releases the protections, and closes once
/// that stop is confirmed; pressing Quit again, once the warning could be
/// read, closes at once.
Future<void> requestAppExit(
  BuildContext context,
  AppController controller,
) async {
  if (!_pendingExitDialogs.add(controller)) return;
  // Normally loaded at startup, where the read may have failed.
  unawaited(controller.updates.ensureInstallationMode());
  try {
    final decision = await showDialog<_ExitDecision>(
      context: context,
      builder: (dialogContext) => _ExitDialog(controller: controller),
    );
    if (decision != _ExitDecision.quit) return;
    try {
      await const WindowBridge().quit();
    } on PlatformException {
      if (!context.mounted) return;
      showFailureNotice(context, 'Impossible de quitter FuzeVPN. Réessayez.');
    }
  } finally {
    _pendingExitDialogs.remove(controller);
  }
}

/// Only an explicit Quit completes this dialog with [_ExitDecision.quit].
class _ExitDialog extends StatefulWidget {
  const _ExitDialog({required this.controller});

  final AppController controller;

  @override
  State<_ExitDialog> createState() => _ExitDialogState();
}

class _ExitDialogState extends State<_ExitDialog> {
  // A stop requested from this dialog has not settled yet.
  bool _stopRequested = false;
  // Portable: that stop was requested by Quit, which closes once it is
  // confirmed. Pressing Quit again meanwhile closes at once.
  bool _quitWhenStopped = false;
  // Runs from that first press: a second one this close is a double-click,
  // not the decision to leave a protection behind.
  Timer? _secondQuitTimer;
  // The last stop requested from this dialog left a tunnel, a protection or
  // an unknown state behind.
  bool _stopFailed = false;
  VoidCallback? _settleListener;
  Completer<void>? _settled;

  AppController get _controller => widget.controller;

  // An explicit stop runs, started here or anywhere else, or another flow
  // (sign-out, update, device removal) is stopping the VPN.
  bool get _stopping =>
      _controller.isStoppingVpn ||
      (_controller.vpnStatus == VpnStatus.disconnecting &&
          !_controller.canCancelConnection);

  bool get _idle =>
      _controller.vpnStatus == VpnStatus.disconnected &&
      !_controller.requiresExplicitDisconnect &&
      !_controller.runtimeVerificationPending;

  @override
  void dispose() {
    _secondQuitTimer?.cancel();
    _releaseSettleListener();
    super.dispose();
  }

  void _releaseSettleListener() {
    final listener = _settleListener;
    if (listener != null) _controller.removeListener(listener);
    _settleListener = null;
    final settled = _settled;
    if (settled != null && !settled.isCompleted) settled.complete();
    _settled = null;
  }

  // A stop this dialog could only join (a sign-out or a device removal
  // performs its own) may outlast the request it answered.
  Future<void> _stopSettled() {
    if (!_stopping) return Future<void>.value();
    _releaseSettleListener();
    final settled = Completer<void>();
    void listener() {
      if (!_stopping) _releaseSettleListener();
    }

    _settled = settled;
    _settleListener = listener;
    _controller.addListener(listener);
    return settled.future;
  }

  /// Returns whether the disconnected state was confirmed.
  Future<bool> _stop() async {
    setState(() {
      _stopRequested = true;
      _stopFailed = false;
    });
    try {
      await _controller.disconnectVpn();
    } catch (_) {
      // The controller's state tells the outcome.
    }
    if (!mounted) return false;
    await _stopSettled();
    if (!mounted) return false;
    final confirmed = _idle;
    setState(() {
      _stopRequested = false;
      _stopFailed = !confirmed;
    });
    return confirmed;
  }

  Future<void> _stopThenQuit() async {
    _secondQuitTimer?.cancel();
    _secondQuitTimer = Timer(_secondQuitDelay, () {});
    setState(() => _quitWhenStopped = true);
    final confirmed = await _stop();
    // Dismissed meanwhile: the stop still completes, the application stays.
    if (!mounted) return;
    setState(() => _quitWhenStopped = false);
    if (confirmed) _confirmQuit();
  }

  void _pressQuit() {
    if (_secondQuitTimer?.isActive ?? false) return;
    _confirmQuit();
  }

  // Quit keeps the focus and changes meaning under it: a key held down stays
  // a single press.
  KeyEventResult _ignoreHeldKey(FocusNode node, KeyEvent event) =>
      event is KeyRepeatEvent && _activationKeys.contains(event.logicalKey)
      ? KeyEventResult.handled
      : KeyEventResult.ignored;

  void _confirmQuit() {
    // Another dialog can open during the portable stop. Finish only our
    // own route, and ignore an answer after Cancel, even during its fade.
    final route = ModalRoute.of<_ExitDecision>(context);
    if (route == null || !route.isActive) return;
    final navigator = Navigator.of(context);
    if (route.isCurrent) {
      navigator.pop(_ExitDecision.quit);
    } else {
      navigator.removeRoute(route, _ExitDecision.quit);
    }
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: Listenable.merge([_controller, _controller.updates]),
    builder: (context, _) {
      final theme = Theme.of(context);
      final view = _view();
      return AlertDialog(
        scrollable: true,
        icon: Align(
          alignment: AlignmentDirectional.centerStart,
          child: Container(
            width: 48,
            height: 48,
            decoration: BoxDecoration(
              color: AppTheme.signal.withValues(alpha: 0.18),
              borderRadius: BorderRadius.circular(14),
            ),
            child: const Icon(Icons.power_settings_new_outlined, size: 24),
          ),
        ),
        titleTextStyle: theme.textTheme.headlineSmall,
        title: FocusTitle(child: Text(context.tr('Quitter FuzeVPN ?'))),
        content: _content(context, view),
        actions: _actions(context, view),
      );
    },
  );

  Widget _content(BuildContext context, _ExitView view) {
    final theme = Theme.of(context);
    return Column(
      mainAxisSize: MainAxisSize.min,
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        const Divider(height: 1),
        const SizedBox(height: 20),
        Announced(
          message: [
            context.tr(view.message),
            if (view.quitLeavesProtection) context.tr(_protectionPersists),
          ].join('\n'),
          onAppear: false,
          child: Text(
            context.tr(view.message),
            style: theme.textTheme.bodyLarge?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
            ),
          ),
        ),
        if (view.quitLeavesProtection) ...[
          const SizedBox(height: 12),
          Text(
            context.tr(_protectionPersists),
            key: const ValueKey('exit-protection-persists'),
            style: theme.textTheme.bodyMedium?.copyWith(
              color: theme.colorScheme.error,
            ),
          ),
        ],
        if (view.showsProgress) ...[
          const SizedBox(height: 20),
          const LinearProgressIndicator(),
        ],
      ],
    );
  }

  List<Widget> _actions(BuildContext context, _ExitView view) => [
    TextButton(
      onPressed: () => Navigator.pop(context),
      child: Text(context.tr('Annuler')),
    ),
    if (view.offersDisconnect)
      OutlinedButton(
        key: const ValueKey('exit-disconnect'),
        onPressed: view.stopping || !_controller.canDisconnectVpn
            ? null
            : _stop,
        child: Text(context.tr('Déconnecter')),
      ),
    // Never disabled: an operation in progress, an update that could
    // not close the window or a kill switch cannot keep the user here.
    Focus(
      canRequestFocus: false,
      includeSemantics: false,
      onKeyEvent: _ignoreHeldKey,
      child: FilledButton(
        key: const ValueKey('exit-quit'),
        onPressed: view.stopsBeforeQuit ? _stopThenQuit : _pressQuit,
        child: Text(
          context.tr(
            view.interfaceOnly
                ? 'Quitter l’interface FuzeVPN'
                : 'Quitter FuzeVPN',
          ),
        ),
      ),
    ),
  ];

  /// Everything the dialog shows and offers, from one reading of the state.
  _ExitView _view() {
    final controller = _controller;
    // Anything not known to be installed (portable, unknown or unreadable)
    // is treated as portable: quitting it without the stop would leave the
    // kill switch with nothing to release it.
    final portable = !controller.updates.canUseInstaller;
    final stopping = _stopping;
    final engaged = _engaged(controller, portable: portable);
    // Busy with something a stop cannot interrupt.
    final otherBusy =
        controller.isConnectionBusy &&
        !controller.canCancelConnection &&
        !stopping;
    final failed = _stopFailed && !stopping && !_idle;
    final String message;
    if (stopping) {
      message = 'Nous arrêtons le tunnel VPN en toute sécurité.';
    } else if (failed) {
      message = controller.shownErrorMessage ?? 'La déconnexion VPN n’a pas pu être confirmée. Réessayez la déconnexion.';
    } else if (otherBusy) {
      message = 'Veuillez patienter pendant l’opération VPN en cours.';
    } else if (portable) {
      message = 'FuzeVPN va se fermer. En version portable, le VPN sera arrêté et ses protections seront retirées si le nettoyage réussit.';
    } else if (engaged &&
        controller.retainsBlockingProtection &&
        controller.killSwitchEnabled) {
      message = controller.blockMayBePartial ? controller.trafficBlockMessage : 'Le kill switch empêche toute fuite. Déconnecter rétablit votre accès Internet.';
    } else {
      message = 'FuzeVPN va se fermer. Le VPN peut rester actif si le service Windows est installé.';
    }
    // Installed: offered beside Quit while something is engaged. Portable:
    // only as the retry of a stop that failed, since Quit stops by itself.
    // It stays in place, disabled, while the stop it started runs, so that
    // no other button slides under the pointer.
    final offersDisconnect =
        (failed && controller.canDisconnectVpn) ||
        (!portable && engaged) ||
        (_stopRequested && !_quitWhenStopped);
    // Installed: the service outlives this window with whatever it holds.
    final interfaceOnly =
        !portable && (engaged || stopping || otherBusy || failed);
    // Portable: the first press stops, then closes once that is confirmed.
    // A press while that stop runs, or after it failed, closes at once.
    final stopsBeforeQuit =
        portable && !_quitWhenStopped && !failed && (engaged || stopping);
    // Portable: Quit now closes without a confirmed stop (it failed, or
    // Quit is pressed again while it runs). The engine ends with this
    // window and nothing is left to release a kill switch it holds.
    final quitLeavesProtection =
        portable && !stopsBeforeQuit && (failed || stopping || engaged);
    return (
      message: message,
      stopping: stopping,
      showsProgress: stopping || otherBusy,
      offersDisconnect: offersDisconnect,
      interfaceOnly: interfaceOnly,
      stopsBeforeQuit: stopsBeforeQuit,
      quitLeavesProtection: quitLeavesProtection,
    );
  }
}

typedef _ExitView = ({
  String message,
  bool stopping,
  bool showsProgress,
  bool offersDisconnect,
  bool interfaceOnly,
  bool stopsBeforeQuit,
  bool quitLeavesProtection,
});

// Something a Disconnect would stop or release right now. A healthy
// tunnel counts only in a portable copy, whose Quit stops it, and there
// even while another operation briefly holds the stop back:
// disconnectVpn() waits for it.
bool _engaged(AppController controller, {required bool portable}) => portable
    ? controller.canCancelConnection ||
          controller.requiresExplicitDisconnect ||
          controller.retainsBlockingProtection ||
          controller.runtimeVerificationPending
    : controller.canDisconnectVpn &&
          (controller.canCancelConnection ||
              controller.retainsBlockingProtection ||
              controller.runtimeVerificationPending);
