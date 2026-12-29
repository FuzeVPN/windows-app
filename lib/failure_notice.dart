// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:flutter/material.dart';

import 'announced.dart';
import 'app_theme.dart';
import 'core/answers.dart';
import 'l10n/app_localizations.dart';

/// The context of the window, for a confirmation opened from a page: the
/// notification area can change that page meanwhile, and what the user then
/// confirms must still run and tell its outcome.
BuildContext windowContext(BuildContext context) =>
    Navigator.of(context, rootNavigator: true).context;

/// Closes the dialog of [context] with [answer], even under another one, and
/// never the one above it. Does nothing once the dialog was dismissed.
void finishOwnRoute<T>(BuildContext context, T answer) {
  final route = ModalRoute.of<T>(context);
  if (route == null || !route.isActive) return;
  final navigator = Navigator.of(context);
  if (route.isCurrent) {
    navigator.pop(answer);
  } else {
    navigator.removeRoute(route, answer);
  }
}

/// Shows the outcome of an action at the bottom of the page, for a few
/// seconds.
///
/// A [lasting] one leaves something to do: it stays until it is closed, since
/// it cannot be read again.
void showNotice(BuildContext context, String message, {bool lasting = false}) {
  final messenger = ScaffoldMessenger.of(context);
  final text = AnnouncedText(context.tr(message), answer: nextMoment());
  messenger
    // Otherwise the next notice would wait behind a lasting one.
    ..clearSnackBars()
    ..showSnackBar(
      SnackBar(
        persist: lasting,
        content: !lasting
            ? text
            : Row(
                children: [
                  Expanded(child: text),
                  const SizedBox(width: 12),
                  TextButton(
                    // The notice is dark in both themes.
                    style: ButtonStyle(
                      foregroundColor: const WidgetStatePropertyAll(
                        AppTheme.signal,
                      ),
                      side: WidgetStateProperty.fromMap({
                        WidgetState.focused: const BorderSide(
                          color: AppTheme.ivory,
                          width: 2,
                        ),
                      }),
                    ),
                    onPressed: messenger.hideCurrentSnackBar,
                    child: Text(context.tr('Fermer')),
                  ),
                ],
              ),
      ),
    );
}

/// Tells why an action failed, where it can be read.
///
/// A [SnackBar] belongs to the page: while a dialog is open it would stay
/// under its barrier, so the reason then opens above that dialog.
void showFailureNotice(BuildContext context, String message) {
  var dialogOnTop = false;
  // Only looks at the top route: nothing is popped.
  Navigator.of(context, rootNavigator: true).popUntil((route) {
    dialogOnTop = route is PopupRoute;
    return true;
  });
  if (!dialogOnTop) {
    showNotice(context, message);
    return;
  }
  unawaited(
    showDialog<void>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        content: AnnouncedText(dialogContext.tr(message)),
        actions: [
          TextButton(
            autofocus: true,
            onPressed: () => Navigator.pop(dialogContext),
            child: Text(dialogContext.tr('Fermer')),
          ),
        ],
      ),
    ),
  );
}
