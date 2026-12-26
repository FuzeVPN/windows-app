// SPDX-License-Identifier: MPL-2.0
import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:url_launcher/url_launcher.dart';

import 'announced.dart';
import 'app_controller.dart';
import 'app_exit.dart';
import 'app_theme.dart';
import 'brand_config.dart';
import 'core/answers.dart';
import 'core/location_directory.dart';
import 'core/models.dart';
import 'core/native_tunnel_errors.dart'
    show
        connectionCancelledBlockedMessage,
        installedFileMissingMessage,
        isNetworkShareRefusal,
        localServiceUnavailableMessage,
        otherSessionMessage,
        portableFolderUnsupportedMessage;
import 'core/split_tunnel.dart';
import 'core/traffic_statistics.dart';
import 'core/window_bridge.dart' show RuntimeReleaseStatus;
import 'core/windows_tls_trust.dart';
import 'core/windows_update_controller.dart';
import 'country_flag_assets.dart';
import 'failure_notice.dart';
import 'focus_outline.dart';
import 'fuze_emblem.dart';
import 'l10n/app_localizations.dart';
import 'l10n/date_time_format.dart';
import 'l10n/text_folding.dart';
import 'windows_update_panel.dart';

part 'settings_page.dart';
part 'connection_page.dart';
part 'devices_page.dart';
part 'locations_page.dart';
part 'diagnostics_panel.dart';
part 'account_subscription_panel.dart';

class AppShell extends StatefulWidget {
  const AppShell({super.key, required this.controller});

  final AppController controller;

  @override
  State<AppShell> createState() => _AppShellState();
}

class _AppShellState extends State<AppShell> {
  _SignInRequest? get _signInRequest => _activeSignInRequests[controller];
  bool _authenticationGateScheduled = false;
  bool _resumeConnectionAfterSignIn = false;
  String? _dismissedUpdateVersion;
  final _scaffoldKey = GlobalKey<ScaffoldState>();
  Object? _locationSearchRequest;
  bool _openProtocolSettings = false;

  AppController get controller => widget.controller;

  @override
  void initState() {
    super.initState();
    controller.addListener(_handleControllerChanged);
    _scheduleAuthenticationGate();
  }

  @override
  void didUpdateWidget(covariant AppShell oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != controller) {
      oldWidget.controller.removeListener(_handleControllerChanged);
      controller.addListener(_handleControllerChanged);
    }
    _scheduleAuthenticationGate();
  }

  @override
  void dispose() {
    controller.removeListener(_handleControllerChanged);
    super.dispose();
  }

  void _handleControllerChanged() {
    if (controller.section != AppSection.settings) {
      _openProtocolSettings = false;
    }
    if (controller.section != AppSection.locations) {
      _locationSearchRequest = null;
    }
    _scheduleAuthenticationGate();
  }

  void _findLocation() {
    _scaffoldKey.currentState?.closeDrawer();
    _locationSearchRequest = Object();
    controller.selectSection(AppSection.locations);
  }

  bool get _needsAuthenticationGate => mounted && _signInRequired(controller);

  void _scheduleAuthenticationGate() {
    if (!_needsAuthenticationGate) return;
    _resumeConnectionAfterSignIn |= controller
        .takeResumeConnectionAfterSignIn();
    if (_signInRequest case final request?) {
      request.merge(
        resumeConnection: _resumeConnectionAfterSignIn,
        authenticationRequired: true,
      );
      _resumeConnectionAfterSignIn = false;
      return;
    }
    if (_authenticationGateScheduled) return;
    _authenticationGateScheduled = true;
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      _authenticationGateScheduled = false;
      if (!_needsAuthenticationGate) {
        if (_signInRequest == null) _resumeConnectionAfterSignIn = false;
        return;
      }
      await _openSignInDialog(authenticationRequired: true);
    });
  }

  Future<void> _openSignInDialog({
    bool resumeConnection = false,
    bool authenticationRequired = false,
  }) {
    if (!mounted) return Future.value();
    resumeConnection |= _resumeConnectionAfterSignIn;
    _resumeConnectionAfterSignIn = false;
    return _showSignInDialog(
      context,
      controller,
      resumeConnection: resumeConnection,
      authenticationRequired: authenticationRequired,
    ).whenComplete(() {
      if (mounted) _scheduleAuthenticationGate();
    });
  }

  @override
  Widget build(BuildContext context) {
    final shell = LayoutBuilder(
      builder: (context, constraints) {
        final textScale = MediaQuery.textScalerOf(context).scale(14) / 14;
        final desktop = constraints.maxWidth >= 1040 && textScale <= 1.35;
        // Keep the content under the same parents as the desktop sidebar
        // becomes a drawer. Page fields, focus and scroll offsets survive.
        return Scaffold(
          key: _scaffoldKey,
          appBar: desktop
              ? null
              : AppBar(
                  toolbarHeight: 64,
                  title: const _FuzeBrand(),
                  actions: [
                    IconButton(
                      tooltip: context.tr('Ouvrir l’aide'),
                      onPressed: () =>
                          controller.selectSection(AppSection.help),
                      icon: const Icon(Icons.help_outline),
                    ),
                    _AccountBlock(controller: controller, compact: true),
                    const SizedBox(width: 8),
                  ],
                ),
          drawer: desktop
              ? null
              : Drawer(
                  backgroundColor: AppTheme.brand,
                  child: _Sidebar(
                    controller: controller,
                    compact: false,
                    closeOnSelect: true,
                  ),
                ),
          body: SafeArea(
            child: Row(
              children: [
                // Tab goes through one, then the other, whatever is at the
                // same height.
                if (desktop)
                  FocusTraversalGroup(
                    child: _Sidebar(controller: controller, compact: false),
                  ),
                Expanded(child: FocusTraversalGroup(child: _body())),
              ],
            ),
          ),
        );
      },
    );
    return CallbackShortcuts(
      bindings: <ShortcutActivator, VoidCallback>{
        const SingleActivator(LogicalKeyboardKey.digit1, control: true): () =>
            controller.selectSection(AppSection.connection),
        const SingleActivator(LogicalKeyboardKey.digit2, control: true): () =>
            controller.selectSection(AppSection.locations),
        const SingleActivator(LogicalKeyboardKey.comma, control: true): () =>
            controller.selectSection(AppSection.settings),
        const SingleActivator(LogicalKeyboardKey.keyF, control: true):
            _findLocation,
      },
      // The shortcuts only hear keys while the focus is below them, which is
      // not the case at launch nor after clicking outside a text field.
      child: FocusScope(
        autofocus: true,
        includeSemantics: false,
        child: FocusTraversalGroup(child: shell),
      ),
    );
  }

  Widget _body() => LayoutBuilder(
    builder: (context, constraints) => SingleChildScrollView(
      key: const ValueKey('shell-content-scroll'),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          _updateNotice(),
          _savedSessionNotice(),
          // Preserve each page's viewport and fixed controls. Large notices
          // scroll away instead of shrinking that viewport or overflowing.
          SizedBox(
            height: constraints.maxHeight,
            child: _Content(
              controller: controller,
              locationSearchRequest: _locationSearchRequest,
              openProtocolSettings: _openProtocolSettings,
              onChooseProtocol: () {
                _openProtocolSettings = true;
                controller.selectSection(AppSection.settings);
              },
            ),
          ),
        ],
      ),
    ),
  );

  Widget _savedSessionNotice() {
    if (!controller.savedSessionVerificationPending) {
      return const SizedBox.shrink();
    }
    final VoidCallback? retry = _canRetrySavedSession(controller)
        ? () => unawaited(_retrySavedSession(context, controller))
        : null;
    final signInAgain = controller.savedSessionOffersSignIn;
    return Padding(
      key: const ValueKey('saved-session-verification-notice'),
      padding: const EdgeInsets.all(16),
      child: _NoticeCard(
        icon: Icons.account_circle_outlined,
        title: 'Vérification du compte',
        message: controller.savedSessionStaysUnreadable
            ? 'Votre session enregistrée ne peut pas être lue. Réessayez ou connectez-vous de nouveau.'
            : _savedSessionPendingMessage(context, controller),
        actionLabel: signInAgain ? 'Se connecter de nouveau' : 'Réessayer',
        onAction: signInAgain
            ? _canReplaceSavedSession(controller)
                  ? () => unawaited(_showSignInDialog(context, controller))
                  : null
            : retry,
        secondaryActionLabel: 'Réessayer',
        onSecondaryAction: signInAgain ? retry : null,
        answer: controller.answers[Asked.account],
      ),
    );
  }

  Widget _updateNotice() {
    final update = controller.updates;
    final version = update.release?.version.toString();
    if (version == null ||
        version == _dismissedUpdateVersion ||
        (update.status != WindowsUpdateStatus.available &&
            update.status != WindowsUpdateStatus.ready)) {
      return const SizedBox.shrink();
    }
    return Material(
      color: Theme.of(context).colorScheme.secondaryContainer,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
        child: Row(
          children: [
            Expanded(
              child: AnnouncedText(
                context.tr('Une nouvelle version est disponible.'),
              ),
            ),
            TextButton(
              onPressed: () => _showUpdatesDialog(context, controller),
              child: Text(context.tr('Mises à jour')),
            ),
            IconButton(
              tooltip: context.tr('Plus tard'),
              onPressed: () =>
                  setState(() => _dismissedUpdateVersion = version),
              icon: const Icon(Icons.close),
            ),
          ],
        ),
      ),
    );
  }
}

class _FuzeBrand extends StatelessWidget {
  const _FuzeBrand({this.compact = false, this.onDark = false});

  final bool compact;
  final bool onDark;

  @override
  Widget build(BuildContext context) {
    final color = onDark
        ? AppTheme.ivory
        : Theme.of(context).colorScheme.onSurface;
    return Semantics(
      label: 'FuzeVPN',
      container: true,
      image: true,
      excludeSemantics: true,
      child: FittedBox(
        fit: BoxFit.scaleDown,
        alignment: AlignmentDirectional.centerStart,
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            FuzeEmblem(color: color),
            if (!compact) ...[
              const SizedBox(width: 8),
              Text(
                'FuzeVPN',
                textScaler: TextScaler.noScaling,
                style: Theme.of(context).textTheme.titleLarge?.copyWith(
                  color: color,
                  fontSize: 25,
                  letterSpacing: -0.9,
                  fontWeight: FontWeight.w800,
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

class _Sidebar extends StatelessWidget {
  const _Sidebar({
    required this.controller,
    required this.compact,
    this.closeOnSelect = false,
  });

  final AppController controller;
  final bool compact;
  final bool closeOnSelect;

  void _select(BuildContext context, AppSection section) {
    controller.selectSection(section);
    // The drawer still takes presses while it closes: popping the navigator
    // again would remove the main page.
    if (closeOnSelect) Scaffold.of(context).closeDrawer();
  }

  @override
  Widget build(BuildContext context) => SizedBox(
    width: compact
        ? 80
        : closeOnSelect
        ? 280
        : 220,
    child: Material(
      color: AppTheme.brand,
      child: SafeArea(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Padding(
              padding: EdgeInsets.fromLTRB(compact ? 20 : 22, 26, 18, 20),
              child: _FuzeBrand(compact: compact, onDark: true),
            ),
            if (!compact)
              Padding(
                padding: const EdgeInsets.fromLTRB(24, 0, 24, 24),
                child: Row(
                  children: [
                    Container(width: 20, height: 2, color: AppTheme.signal),
                    const SizedBox(width: 9),
                    Text(
                      'WINDOWS',
                      style: Theme.of(context).textTheme.labelSmall?.copyWith(
                        color: AppTheme.ivory.withValues(alpha: 0.6),
                        fontSize: 10,
                        letterSpacing: 1.5,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ],
                ),
              ),
            Expanded(
              child: ListView(
                padding: const EdgeInsets.symmetric(horizontal: 12),
                children: [
                  _NavItem(
                    section: AppSection.connection,
                    label: 'Connexion',
                    icon: Icons.shield_outlined,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.connection),
                  ),
                  _NavItem(
                    section: AppSection.locations,
                    label: 'Emplacements',
                    icon: Icons.public_outlined,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.locations),
                  ),
                  _NavItem(
                    section: AppSection.devices,
                    label: 'Appareils',
                    icon: Icons.devices_other_outlined,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.devices),
                  ),
                  Padding(
                    padding: const EdgeInsets.symmetric(
                      vertical: 16,
                      horizontal: 12,
                    ),
                    child: Divider(
                      color: AppTheme.ivory.withValues(alpha: 0.12),
                    ),
                  ),
                  _NavItem(
                    section: AppSection.settings,
                    label: 'Réglages',
                    icon: Icons.tune_outlined,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.settings),
                  ),
                  _NavItem(
                    section: AppSection.help,
                    label: 'Diagnostic',
                    icon: Icons.help_outline,
                    controller: controller,
                    compact: compact,
                    onSelected: () => _select(context, AppSection.help),
                  ),
                ],
              ),
            ),
            Divider(color: AppTheme.ivory.withValues(alpha: 0.12)),
            _AccountBlock(
              controller: controller,
              compact: compact,
              onDark: true,
            ),
          ],
        ),
      ),
    ),
  );
}

class _NavItem extends StatefulWidget {
  const _NavItem({
    required this.section,
    required this.label,
    required this.icon,
    required this.controller,
    required this.compact,
    this.onSelected,
  });

  final AppSection section;
  final String label;
  final IconData icon;
  final AppController controller;
  final bool compact;
  final VoidCallback? onSelected;

  @override
  State<_NavItem> createState() => _NavItemState();
}

class _NavItemState extends State<_NavItem> {
  bool _focused = false;
  AppSection get section => widget.section;
  String get label => widget.label;
  IconData get icon => widget.icon;
  AppController get controller => widget.controller;
  bool get compact => widget.compact;
  VoidCallback? get onSelected => widget.onSelected;

  @override
  Widget build(BuildContext context) {
    final displayLabel = context.tr(label);
    final selected = controller.section == section;
    final color = selected
        ? AppTheme.signal
        : AppTheme.ivory.withValues(alpha: 0.68);
    return Padding(
      padding: const EdgeInsets.only(bottom: 6),
      child: Tooltip(
        message: displayLabel,
        // InkWell gives no role: Windows would present plain text.
        child: Semantics(
          button: true,
          selected: selected,
          child: Material(
            color: selected
                ? AppTheme.signal.withValues(alpha: 0.1)
                : Colors.transparent,
            borderRadius: BorderRadius.circular(6),
            child: InkWell(
              onTap: onSelected ?? () => controller.selectSection(section),
              onFocusChange: (focused) => setState(() => _focused = focused),
              focusColor: Colors.transparent,
              hoverColor: AppTheme.ivory.withValues(alpha: 0.05),
              borderRadius: BorderRadius.circular(6),
              child: Container(
                constraints: const BoxConstraints(minHeight: 46),
                padding: EdgeInsets.symmetric(
                  horizontal: compact ? 16 : 14,
                  vertical: 13,
                ),
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(
                    width: 2,
                    color: _focused
                        ? AppTheme.signal
                        : selected
                        ? AppTheme.signal.withValues(alpha: 0.22)
                        : Colors.transparent,
                  ),
                ),
                child: Row(
                  mainAxisAlignment: compact
                      ? MainAxisAlignment.center
                      : MainAxisAlignment.start,
                  children: [
                    Icon(icon, color: color, size: 21),
                    if (!compact) ...[
                      const SizedBox(width: 12),
                      Expanded(
                        child: Text(
                          displayLabel,
                          style: Theme.of(context).textTheme.labelLarge
                              ?.copyWith(
                                color: color,
                                fontWeight: selected
                                    ? FontWeight.w700
                                    : FontWeight.w500,
                              ),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _AccountBlock extends StatefulWidget {
  const _AccountBlock({
    required this.controller,
    required this.compact,
    this.onDark = false,
  });

  final AppController controller;
  final bool compact;
  final bool onDark;

  @override
  State<_AccountBlock> createState() => _AccountBlockState();
}

class _AccountBlockState extends State<_AccountBlock> {
  bool _focused = false;
  AppController get controller => widget.controller;
  bool get compact => widget.compact;
  bool get onDark => widget.onDark;

  @override
  Widget build(BuildContext context) {
    final signedIn = controller.profile != null;
    final theme = Theme.of(context);
    final foreground = onDark ? AppTheme.ivory : theme.colorScheme.onSurface;
    final sessionPending =
        controller.savedSessionVerificationPending &&
        !controller.savedSessionStaysUnreadable;
    final label = signedIn
        ? (controller.profile!.firstName.isNotEmpty
              ? controller.profile!.firstName
              : controller.profile!.email)
        : context.tr(
            sessionPending ? 'Vérification du compte' : 'Compte non connecté',
          );
    final avatar = Container(
      width: 36,
      height: 36,
      decoration: BoxDecoration(
        color: onDark
            ? AppTheme.signal.withValues(alpha: 0.12)
            : theme.colorScheme.primaryContainer,
        borderRadius: BorderRadius.circular(8),
      ),
      child: Icon(
        signedIn || sessionPending ? Icons.person_outline : Icons.login,
        color: onDark ? AppTheme.signal : theme.colorScheme.onPrimaryContainer,
        size: 20,
      ),
    );
    if (compact) {
      return IconButton(
        tooltip: context.tr('Mon compte'),
        onPressed: () => _openAccountDestination(context, controller),
        icon: avatar,
      );
    }
    return Padding(
      padding: const EdgeInsets.all(12),
      child: Tooltip(
        message: context.tr('Mon compte'),
        child: Semantics(
          button: true,
          child: Material(
            color: onDark
                ? AppTheme.ivory.withValues(alpha: 0.04)
                : theme.colorScheme.surface,
            borderRadius: BorderRadius.circular(6),
            child: InkWell(
              borderRadius: BorderRadius.circular(6),
              onFocusChange: (focused) => setState(() => _focused = focused),
              focusColor: Colors.transparent,
              hoverColor: onDark
                  ? AppTheme.ivory.withValues(alpha: 0.05)
                  : null,
              onTap: () => _openAccountDestination(context, controller),
              child: Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  borderRadius: BorderRadius.circular(6),
                  border: Border.all(
                    width: 2,
                    color: _focused
                        ? (onDark ? AppTheme.signal : theme.colorScheme.primary)
                        : Colors.transparent,
                  ),
                ),
                child: Row(
                  children: [
                    avatar,
                    const SizedBox(width: 10),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            label,
                            // Status labels wrap; a name or email stays on one.
                            maxLines: signedIn ? 1 : 2,
                            overflow: TextOverflow.ellipsis,
                            style: theme.textTheme.labelLarge?.copyWith(
                              color: foreground,
                            ),
                          ),
                          const SizedBox(height: 4),
                          Text(
                            context.tr(
                              signedIn
                                  ? 'Mon compte'
                                  : sessionPending
                                  ? 'Réessayer'
                                  : 'Se connecter',
                            ),
                            style: theme.textTheme.labelSmall?.copyWith(
                              color: foreground.withValues(alpha: 0.58),
                            ),
                          ),
                        ],
                      ),
                    ),
                    Icon(
                      Icons.chevron_right,
                      size: 16,
                      color: foreground.withValues(alpha: 0.45),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _Content extends StatelessWidget {
  const _Content({
    required this.controller,
    required this.locationSearchRequest,
    required this.openProtocolSettings,
    required this.onChooseProtocol,
  });

  final AppController controller;
  final Object? locationSearchRequest;
  final bool openProtocolSettings;
  final VoidCallback onChooseProtocol;

  @override
  Widget build(BuildContext context) => AnimatedSwitcher(
    duration: MediaQuery.disableAnimationsOf(context)
        ? Duration.zero
        : const Duration(milliseconds: 180),
    child: switch (controller.section) {
      AppSection.connection => _ConnectionPage(
        key: const ValueKey('connection'),
        controller: controller,
        onChooseProtocol: onChooseProtocol,
      ),
      AppSection.locations => _LocationsPage(
        key: const ValueKey('locations'),
        controller: controller,
        searchRequest: locationSearchRequest,
        onChooseProtocol: onChooseProtocol,
      ),
      AppSection.devices => DevicesPage(
        key: const ValueKey('devices'),
        controller: controller,
      ),
      AppSection.settings => _SettingsPage(
        key: const ValueKey('settings'),
        controller: controller,
        openProtocolSettings: openProtocolSettings,
      ),
      AppSection.help => _DiagnosticsPage(
        key: const ValueKey('help'),
        controller: controller,
      ),
    },
  );
}

class _PageLayout extends StatelessWidget {
  const _PageLayout({
    required this.title,
    required this.subtitle,
    required this.child,
    this.action,
    this.notice,
    this.scrollController,
    this.maxWidth = 1040,
    this.centerContent = false,
  });

  final String title;
  final String? subtitle;
  final Widget child;
  final Widget? action;
  final Widget? notice;
  final ScrollController? scrollController;
  final double maxWidth;
  final bool centerContent;

  @override
  Widget build(BuildContext context) => SafeArea(
    child: LayoutBuilder(
      builder: (context, constraints) => SingleChildScrollView(
        controller: scrollController,
        padding: EdgeInsets.all(constraints.maxWidth >= 760 ? 24 : 16),
        child: Center(
          child: ConstrainedBox(
            constraints: BoxConstraints(
              maxWidth: maxWidth,
              minHeight: math.max(
                0,
                constraints.maxHeight - (constraints.maxWidth >= 760 ? 48 : 32),
              ),
            ),
            child: Column(
              mainAxisAlignment: centerContent
                  ? MainAxisAlignment.center
                  : MainAxisAlignment.start,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _PageHeading(title: title, subtitle: subtitle, action: action),
                const SizedBox(height: 20),
                if (notice != null) ...[notice!, const SizedBox(height: 12)],
                child,
              ],
            ),
          ),
        ),
      ),
    ),
  );
}

/// Page title behind the signal accent bar, shared by every page. [action]
/// sits beside the title when it fits and below it otherwise.
class _PageHeading extends StatelessWidget {
  const _PageHeading({required this.title, this.subtitle, this.action});

  final String title;
  final String? subtitle;
  final Widget? action;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      final name = Text(
        context.tr(title),
        style: Theme.of(context).textTheme.headlineMedium?.copyWith(
          fontWeight: FontWeight.w700,
          letterSpacing: AppTheme.tracking(context, -0.8),
        ),
      );
      final heading = Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            width: 3,
            height: 36,
            margin: const EdgeInsetsDirectional.only(end: 16, top: 2),
            color: AppTheme.signal,
          ),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                FocusTitle(child: name),
                if (subtitle != null) ...[
                  const SizedBox(height: 4),
                  Text(
                    context.tr(subtitle!),
                    style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                      color: Theme.of(context).colorScheme.onSurfaceVariant,
                    ),
                  ),
                ],
              ],
            ),
          ),
        ],
      );
      if (action == null) return heading;
      final inline =
          constraints.maxWidth >=
          (action is IconButton ? 360 : 640) *
              math.max(1, MediaQuery.textScalerOf(context).scale(14) / 14);
      return inline
          ? Row(
              crossAxisAlignment: CrossAxisAlignment.center,
              children: [
                Expanded(child: heading),
                const SizedBox(width: 24),
                action!,
              ],
            )
          : Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [heading, const SizedBox(height: 12), action!],
            );
    },
  );
}

class _LocationRow extends StatelessWidget {
  const _LocationRow({
    super.key,
    required this.location,
    this.title,
    this.unavailableReason,
    required this.selected,
    required this.favorite,
    required this.recent,
    required this.onTap,
    required this.onToggleFavorite,
  });

  final Location location;
  final String? title;
  final String? unavailableReason;
  final bool selected;
  final bool favorite;
  final bool recent;
  final VoidCallback? onTap;
  final VoidCallback onToggleFavorite;

  @override
  Widget build(BuildContext context) => Semantics(
    button: true,
    enabled: onTap != null,
    selected: selected,
    label:
        '${location.displayName}, ${location.city}, ${_countryName(context, location.countryCode)}${location.p2pAllowed ? ', ${context.tr('P2P autorisé')}' : ''}${favorite ? ', ${context.tr('Favori')}' : ''}${recent ? ', ${context.tr('Récent')}' : ''}${selected ? ', ${context.tr('Sélectionné')}' : ''}${unavailableReason == null ? '' : ', $unavailableReason'}',
    child: LayoutBuilder(
      builder: (context, constraints) {
        final showRecent =
            recent &&
            constraints.maxWidth >=
                520 *
                    math.max(
                      1,
                      MediaQuery.textScalerOf(context).scale(14) / 14,
                    );
        return Material(
          color: selected
              ? Theme.of(context).colorScheme.primaryContainer
              : Colors.transparent,
          // Same selection marking as the country and city rows.
          child: DecoratedBox(
            decoration: BoxDecoration(
              border: BorderDirectional(
                start: BorderSide(
                  color: selected ? AppTheme.signal : Colors.transparent,
                  width: 3,
                ),
              ),
            ),
            child: InkWell(
              onTap: onTap,
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 16,
                  vertical: 15,
                ),
                child: Row(
                  children: [
                    FocusOutline(
                      child: ExcludeSemantics(
                        child: _CountryFlag(
                          countryCode: location.countryCode,
                          width: 36,
                          height: 24,
                        ),
                      ),
                    ),
                    const SizedBox(width: 14),
                    Expanded(
                      // The label of the row already says these texts.
                      child: ExcludeSemantics(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              title ?? location.displayName,
                              style: Theme.of(context).textTheme.titleMedium
                                  ?.copyWith(
                                    fontWeight: FontWeight.w700,
                                    fontSize: 15,
                                    color: unavailableReason == null
                                        ? null
                                        : Theme.of(context)
                                              .colorScheme
                                              .onSurfaceVariant,
                                  ),
                            ),
                            const SizedBox(height: 3),
                            Text(
                              unavailableReason ??
                                  (title == null
                                      ? '${location.city} · ${_countryName(context, location.countryCode)}'
                                      : location.displayName),
                              style: TextStyle(
                                color: Theme.of(context)
                                    .colorScheme
                                    .onSurfaceVariant,
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                    if (location.p2pAllowed)
                      const Padding(
                        padding: EdgeInsetsDirectional.only(start: 8, end: 8),
                        child: _P2pBadge(),
                      ),
                    if (showRecent)
                      Padding(
                        padding: const EdgeInsetsDirectional.only(end: 8),
                        child: ExcludeSemantics(
                          child: _LocationTag(
                            icon: Icons.history,
                            label: context.tr('Récent'),
                          ),
                        ),
                      ),
                    _RowAction(
                      action: favorite
                          ? 'Retirer des favoris'
                          : 'Ajouter aux favoris',
                      target: location.displayName,
                      onPressed: onToggleFavorite,
                      icon: favorite ? Icons.star : Icons.star_border,
                      color: favorite
                          ? AppTheme.warningFor(context)
                          : Theme.of(context).colorScheme.onSurfaceVariant,
                    ),
                    if (selected) ...[
                      const SizedBox(width: 4),
                      Icon(
                        Icons.check_circle,
                        color: Theme.of(context).colorScheme.onPrimaryContainer,
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        );
      },
    ),
  );
}

/// A button found on each row of a list. Its tooltip is the same everywhere:
/// a screen reader also says which row it acts on.
class _RowAction extends StatelessWidget {
  const _RowAction({
    required this.action,
    required this.target,
    required this.icon,
    this.color,
    required this.onPressed,
  });

  final String action;

  /// The row, already translated.
  final String target;
  final IconData icon;
  final Color? color;
  final VoidCallback onPressed;

  @override
  Widget build(BuildContext context) {
    final label = context.tr(action);
    return Tooltip(
      message: label,
      excludeFromSemantics: true,
      child: IconButton(
        onPressed: onPressed,
        icon: Icon(icon, color: color, semanticLabel: '$label, $target'),
      ),
    );
  }
}

class _LocationTag extends StatelessWidget {
  const _LocationTag({required this.icon, required this.label});

  final IconData icon;
  final String label;

  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Icon(icon, size: 14, color: Theme.of(context).colorScheme.primary),
      const SizedBox(width: 4),
      Text(
        label,
        style: Theme.of(context).textTheme.labelSmall?.copyWith(
          color: Theme.of(context).colorScheme.primary,
          fontWeight: FontWeight.w600,
        ),
      ),
    ],
  );
}

/// Gold outline marking a server where P2P (torrent) traffic is allowed. The
/// row's semantic label already says so; the tooltip explains it on hover.
class _P2pBadge extends StatelessWidget {
  const _P2pBadge();

  @override
  Widget build(BuildContext context) {
    final gold = AppTheme.premiumFor(context);
    return Tooltip(
      message: context.tr('P2P autorisé'),
      excludeFromSemantics: true,
      child: ExcludeSemantics(
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
          decoration: BoxDecoration(
            color: gold.withValues(alpha: 0.08),
            border: Border.all(color: gold, width: 1.2),
            borderRadius: BorderRadius.circular(4),
          ),
          child: Text(
            'P2P',
            style: Theme.of(context).textTheme.labelSmall?.copyWith(
              color: gold,
              fontWeight: FontWeight.w800,
              letterSpacing: AppTheme.tracking(context, 0.6),
            ),
          ),
        ),
      ),
    );
  }
}

Future<void> _requestLocationChange(
  BuildContext context,
  AppController controller,
  Location target,
) async {
  if (controller.isConnectionBusy) return;
  final preparation = await controller.prepareLocationChange(target);
  if (!context.mounted) return;
  switch (preparation) {
    case LocationChangePreparation.selectedLocally:
    case LocationChangePreparation.alreadyOnTarget:
    case LocationChangePreparation.saveFailed:
      return;
    case LocationChangePreparation.unavailable:
      showNotice(
        context,
        'Impossible de vérifier cet appareil pour le moment.',
      );
      return;
    case LocationChangePreparation.migrationInProgress:
      showNotice(context, 'Un changement de serveur est déjà en cours.');
      return;
    case LocationChangePreparation.confirmationRequired:
      context = windowContext(context);
      final blocked = controller.vpnStatus == VpnStatus.blocked;
      final mayBePartial = controller.blockMayBePartial;
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (dialogContext) => AlertDialog(
          scrollable: true,
          title: Text(
            context.tr(
              blocked && !mayBePartial
                  ? 'Trafic bloqué par le kill switch'
                  : 'Changer de serveur ?',
            ),
          ),
          content: Text(
            context.tr(
              blocked && mayBePartial
                  ? controller.trafficBlockMessage
                  : blocked
                  ? 'FuzeVPN va se connecter à ce serveur. Internet reste bloqué jusqu’à la connexion.'
                  : 'Souhaitez-vous vraiment changer de serveur ? Votre connexion VPN sera interrompue pendant le changement, puis rétablie automatiquement.',
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(false),
              child: Text(context.tr('Annuler')),
            ),
            FilledButton(
              onPressed: () => Navigator.of(dialogContext).pop(true),
              child: Text(
                context.tr(blocked ? 'Connecter' : 'Changer de serveur'),
              ),
            ),
          ],
        ),
      );
      if (confirmed == true && context.mounted) {
        // As for a quick connection: its page shows the progress, and why
        // this server may refuse.
        if (blocked) controller.selectSection(AppSection.connection);
        await controller.confirmPreparedLocationChange();
      }
      return;
  }
}

Future<void> _showUpdatesDialog(
  BuildContext context,
  AppController controller,
) => showDialog<void>(
  context: context,
  builder: (dialogContext) => AnimatedBuilder(
    animation: controller,
    builder: (context, _) => AlertDialog(
      scrollable: true,
      contentPadding: const EdgeInsets.all(8),
      content: SizedBox(
        width: 500,
        child: WindowsUpdatePanel(
          controller: controller.updates,
          networkBlocker: controller.updateNetworkBlocker,
          installationBlocker: controller.updateInstallationBlocker,
          installationError: controller.updateInstallationError,
          onInstall: controller.installPreparedUpdate,
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(dialogContext),
          child: Text(context.tr('Fermer')),
        ),
      ],
    ),
  ),
);

class _NoticeCard extends StatelessWidget {
  const _NoticeCard({
    required this.icon,
    required this.title,
    required this.message,
    this.detail,
    this.actionLabel,
    this.onAction,
    this.secondaryActionLabel,
    this.onSecondaryAction,
    this.waits = false,
    this.answer,
  });

  final IconData icon;
  final String title;
  final String message;

  /// Already translated text shown under [message].
  final String? detail;
  final String? actionLabel;
  final VoidCallback? onAction;
  final String? secondaryActionLabel;
  final VoidCallback? onSecondaryAction;

  /// [onAction] is under way: its button waits, and keeps the focus.
  final bool waits;

  /// See [Announced.answer].
  final int? answer;

  @override
  Widget build(BuildContext context) => Announced(
    message: [context.tr(title), context.tr(message), ?detail].join('\n'),
    answer: answer,
    child: _card(context),
  );

  Widget _card(BuildContext context) => Semantics(
    liveRegion: true,
    child: Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: LayoutBuilder(
          builder: (context, constraints) {
            // Two actions side by side would squeeze the text.
            final inlineAction =
                onSecondaryAction == null &&
                constraints.maxWidth >=
                    660 *
                        math.max(
                          1,
                          MediaQuery.textScalerOf(context).scale(14) / 14,
                        );
            final primary = onAction == null
                ? null
                : SteadyFocus(
                    builder: (node) => OutlinedButton(
                      focusNode: node,
                      onPressed: waits ? null : onAction,
                      child: Text(context.tr(actionLabel!)),
                    ),
                  );
            final action = onSecondaryAction == null
                ? primary
                : Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      ?primary,
                      TextButton(
                        onPressed: onSecondaryAction,
                        child: Text(context.tr(secondaryActionLabel!)),
                      ),
                    ],
                  );
            return Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(
                  icon,
                  size: 22,
                  color: Theme.of(context).colorScheme.primary,
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        context.tr(title),
                        style: const TextStyle(fontWeight: FontWeight.w700),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        context.tr(message),
                        style: TextStyle(
                          color: Theme.of(context).colorScheme.onSurfaceVariant,
                        ),
                      ),
                      if (detail != null) ...[
                        const SizedBox(height: 8),
                        Text(
                          detail!,
                          key: const ValueKey('notice-card-detail'),
                        ),
                      ],
                      if (action != null && !inlineAction) ...[
                        const SizedBox(height: 8),
                        action,
                      ],
                    ],
                  ),
                ),
                if (action != null && inlineAction) ...[
                  const SizedBox(width: 16),
                  action,
                ],
              ],
            );
          },
        ),
      ),
    ),
  );
}

class _DeviceEnrollmentIssueCard extends StatelessWidget {
  const _DeviceEnrollmentIssueCard({
    required this.controller,
    required this.issue,
    required this.onChooseProtocol,
  });

  final AppController controller;
  final DeviceEnrollmentIssue issue;
  final VoidCallback onChooseProtocol;

  @override
  Widget build(BuildContext context) {
    // Toggling from a retained kill switch would only disconnect. Hide the
    // retry instead when the controller cannot honour it.
    final VoidCallback? retry = controller.canRetryConnection
        ? controller.retryConnection
        : null;
    // A profile kept for another key, one whose key is no longer readable
    // here or an expired certificate: a renewal (new key) replaces it.
    final VoidCallback? renew = controller.canRenewOpenVpnProfile
        ? controller.renewOpenVpnProfile
        : null;
    // The server refuses to renew a revoked profile: a new key replaces it.
    final VoidCallback? replace = controller.canRenewOpenVpnProfile
        ? controller.replaceRevokedOpenVpnProfile
        : null;
    final (String, VoidCallback?) action = switch (issue.kind) {
      DeviceEnrollmentIssueKind.sessionExpired => (
        'Se connecter',
        () => _showSignInDialog(context, controller),
      ),
      // The Web confirmation page needs the link from the e-mail itself, so
      // the app sends a new one with its own session instead.
      DeviceEnrollmentIssueKind.emailVerificationRequired => (
        'Renvoyer l’e-mail',
        controller.resendVerificationEmail,
      ),
      DeviceEnrollmentIssueKind.subscriptionRequired => (
        'Mon compte',
        () => _openAccountDestination(context, controller),
      ),
      DeviceEnrollmentIssueKind.deviceLimit => (
        'Gérer mes appareils',
        () => controller.selectSection(AppSection.devices),
      ),
      DeviceEnrollmentIssueKind.deviceExists => (
        'Gérer sur le Web',
        () => _openWebsite(context, BrandConfig.portalDashboard),
      ),
      DeviceEnrollmentIssueKind.deviceIdentityRevoked => (
        'Créer une nouvelle identité',
        () => _confirmIdentityReset(context, controller),
      ),
      DeviceEnrollmentIssueKind.deviceRemoved => ('Ajouter ce PC', retry),
      DeviceEnrollmentIssueKind.localIdentityUnavailable => (
        'Créer une nouvelle identité',
        () => _confirmIdentityReset(
          context,
          controller,
          replaceCurrentDevice: true,
        ),
      ),
      DeviceEnrollmentIssueKind.openVpnIdentityUnreadable ||
      DeviceEnrollmentIssueKind.openVpnProfileExists => (
        'Renouveler le profil',
        renew,
      ),
      DeviceEnrollmentIssueKind.openVpnProfileRevoked => (
        'Renouveler le profil',
        replace,
      ),
      DeviceEnrollmentIssueKind.openVpnOperationPending => ('Réessayer', retry),
      DeviceEnrollmentIssueKind.openVpnSignerUnavailable => (
        'Voir les réglages',
        onChooseProtocol,
      ),
      DeviceEnrollmentIssueKind.nodeUnavailable => (
        'Voir les options',
        () => _showNodeUnavailableDialog(context, controller),
      ),
      DeviceEnrollmentIssueKind.serverFull ||
      DeviceEnrollmentIssueKind.capacityUnavailable => (
        'Choisir un emplacement',
        () => controller.selectSection(AppSection.locations),
      ),
      DeviceEnrollmentIssueKind.rateLimited => ('Réessayer', retry),
      DeviceEnrollmentIssueKind.unknown => ('Réessayer', retry),
    };
    final notice =
        issue.kind == DeviceEnrollmentIssueKind.emailVerificationRequired
        ? controller.verificationEmailNotice
        : null;
    return _NoticeCard(
      icon: Icons.info_outline,
      title: issue.title,
      message: issue.message,
      detail: notice == null
          ? null
          : context
                .tr(notice)
                .replaceAll(
                  '{seconds}',
                  '${controller.verificationEmailRetryAfterSeconds ?? ''}',
                ),
      actionLabel: action.$1,
      onAction: action.$2,
      answer: controller.answers[Asked.connection],
    );
  }
}

class _ConnectionState {
  const _ConnectionState({
    required this.label,
    required this.description,
    required this.icon,
    required this.color,
  });

  final String label;
  final String description;
  final IconData icon;
  final Color color;

  /// What a screen reader says for this state.
  String spoken(BuildContext context) =>
      '${context.tr('État VPN : {status}').replaceAll('{status}', label)}\n$description';
}

_ConnectionState _connectionState(
  AppController controller,
  BuildContext context,
) => switch (controller.vpnStatus) {
  // This account's settings say nothing about another account's tunnel.
  VpnStatus.connected when controller.runtimeOwnedByAnotherUser =>
    _ConnectionState(
      label: context.tr('VPN connecté'),
      description: context.tr(otherSessionMessage),
      icon: Icons.lock_outline,
      color: AppTheme.successFor(context),
    ),
  // In inclusion mode, everything outside the list bypasses the VPN.
  VpnStatus.connected when controller.splitTunnel.effectiveMode == 'include' =>
    _ConnectionState(
      label: context.tr('Protection partielle'),
      description: context.tr(
        'Seules les adresses de votre liste passent par le VPN.',
      ),
      icon: Icons.lock_outline,
      color: AppTheme.successFor(context),
    ),
  VpnStatus.connected => _ConnectionState(
    label: context.tr('Protégé'),
    description: context.tr('Votre connexion est protégée par FuzeVPN.'),
    icon: Icons.lock_outline,
    color: AppTheme.successFor(context),
  ),
  VpnStatus.connecting => _ConnectionState(
    label: context.tr('Connexion en cours'),
    description: context.tr('Nous établissons une connexion sécurisée.'),
    icon: Icons.sync,
    color: Theme.of(context).colorScheme.onSurface,
  ),
  VpnStatus.preparing => _ConnectionState(
    label: context.tr('Préparation de la connexion'),
    description: context.tr('Nous préparons votre connexion sécurisée.'),
    icon: Icons.sync,
    color: Theme.of(context).colorScheme.onSurface,
  ),
  VpnStatus.disconnecting => _ConnectionState(
    label: context.tr('Déconnexion en cours'),
    description: context.tr('Nous arrêtons le tunnel VPN en toute sécurité.'),
    icon: Icons.sync,
    color: Theme.of(context).colorScheme.onSurface,
  ),
  VpnStatus.blocked => _ConnectionState(
    label: context.tr('Trafic bloqué'),
    description: context.tr(controller.trafficBlockMessage),
    icon: Icons.gpp_maybe_outlined,
    color: AppTheme.warningFor(context),
  ),
  VpnStatus.error => _ConnectionState(
    label: context.tr('Connexion impossible'),
    description: context.tr(
      'La connexion nécessite votre attention. Consultez le diagnostic.',
    ),
    icon: Icons.error_outline,
    color: Theme.of(context).colorScheme.error,
  ),
  VpnStatus.disconnected => _ConnectionState(
    label: context.tr('Non protégé'),
    description: context.tr(
      'Votre trafic utilise actuellement votre connexion Internet normale.',
    ),
    icon: Icons.shield_outlined,
    color: Theme.of(context).colorScheme.onSurface,
  ),
};

String _formatDuration(Duration value) {
  final hours = value.inHours;
  final minutes = value.inMinutes.remainder(60).toString().padLeft(2, '0');
  final seconds = value.inSeconds.remainder(60).toString().padLeft(2, '0');
  return hours > 0 ? '$hours:$minutes:$seconds' : '$minutes:$seconds';
}

class _CountryFlag extends StatelessWidget {
  const _CountryFlag({
    required this.countryCode,
    required this.width,
    required this.height,
  });

  final String countryCode;
  final double width;
  final double height;

  @override
  Widget build(BuildContext context) {
    final normalizedCode = countryCode.trim().toUpperCase();
    final isIsoCode = _isIsoCountryCode(normalizedCode);
    // Decided synchronously: a country published by the API after this build
    // shows its bundled flag at once, without waiting for an asset lookup.
    final flagAsset = isIsoCode ? countryFlagAsset(normalizedCode) : null;

    return Semantics(
      key: ValueKey('country-flag-$normalizedCode'),
      label: flagAsset != null
          ? context
                .tr('Drapeau : {country}')
                .replaceAll('{country}', _countryName(context, normalizedCode))
          : _countryName(context, normalizedCode),
      child: Container(
        width: width,
        height: height,
        clipBehavior: Clip.antiAlias,
        decoration: BoxDecoration(
          color: Theme.of(context).colorScheme.surfaceContainerHighest,
          borderRadius: BorderRadius.circular(4),
          border: Border.all(color: Theme.of(context).dividerColor),
        ),
        child: !isIsoCode
            ? Icon(
                Icons.flag_outlined,
                size: height * 0.75,
                color: Theme.of(context).colorScheme.onSurfaceVariant,
              )
            : flagAsset == null
            ? _CountryCodeBadge(normalizedCode)
            : Image.asset(
                flagAsset,
                fit: BoxFit.cover,
                filterQuality: FilterQuality.medium,
                cacheWidth: _flagCacheWidth(context, width, height),
                // The enclosing Semantics node already names the flag.
                excludeFromSemantics: true,
                errorBuilder: (context, error, stackTrace) =>
                    _CountryCodeBadge(normalizedCode),
              ),
      ),
    );
  }
}

bool _isIsoCountryCode(String code) {
  if (code.length != 2) return false;
  final units = code.codeUnits;
  return !units.any((unit) => unit < 0x41 || unit > 0x5A);
}

/// Decoded width, in physical pixels, of a flag shown in a [width] by
/// [height] box, so that a long list does not keep full-size bitmaps. Null
/// keeps the image at its own width.
///
/// The displayed width times the device pixel ratio is not enough on its own:
/// - [BoxFit.cover] scales a flag wider than the box up to the box height. A
///   third of the bundled flags are 2:1, so the box width alone would decode
///   them too small and stretch them; twice the height covers them.
/// - Decoding straight to a much smaller size drops source pixels and leaves
///   jagged stripes at 24 by 16. Halving at most stays clean; the rest of the
///   reduction is left to [FilterQuality.medium] when the flag is painted.
int? _flagCacheWidth(BuildContext context, double width, double height) {
  final displayedWidth =
      (math.max(width, height * 2) * MediaQuery.devicePixelRatioOf(context))
          .ceil();
  // Never enlarge while decoding.
  if (displayedWidth >= countryFlagImageWidth) return null;
  return math.max(displayedWidth, countryFlagImageWidth ~/ 2);
}

/// The ISO code on a neutral background, for a code without a bundled flag.
class _CountryCodeBadge extends StatelessWidget {
  const _CountryCodeBadge(this.countryCode);

  final String countryCode;

  @override
  Widget build(BuildContext context) => CustomPaint(
    painter: _CountryCodeBadgePainter(countryCode),
    child: const SizedBox.expand(),
  );
}

class _CountryCodeBadgePainter extends CustomPainter {
  const _CountryCodeBadgePainter(this.countryCode);

  final String countryCode;

  @override
  void paint(Canvas canvas, Size size) =>
      _genericFlag(canvas, size, countryCode);

  @override
  bool shouldRepaint(covariant _CountryCodeBadgePainter oldDelegate) =>
      oldDelegate.countryCode != countryCode;
}

void _genericFlag(Canvas canvas, Size size, String code) {
  // An ISO badge is honest when no flag image is bundled for the code or the
  // bundled image cannot be read. Never invent a national flag from hashed
  // colors.
  canvas.drawRect(Offset.zero & size, Paint()..color = const Color(0xffe4e7ea));
  final painter = TextPainter(
    text: TextSpan(
      text: code,
      style: TextStyle(
        color: const Color(0xff101820),
        fontSize: size.height * .60,
        fontFamily: 'Segoe UI',
        fontWeight: FontWeight.w700,
      ),
    ),
    textDirection: TextDirection.ltr,
    maxLines: 1,
  )..layout(maxWidth: size.width);
  painter.paint(
    canvas,
    Offset(
      (size.width - painter.width) / 2,
      (size.height - painter.height) / 2,
    ),
  );
  painter.dispose();
}

String _countryName(BuildContext context, String code) =>
    AppLocalizations.of(context).strings.countryName(code);

Future<void> _requestConnection(
  BuildContext context,
  AppController controller,
) async {
  if (controller.runtimeVerificationPending) {
    await controller.retryRuntimeVerification();
    return;
  }
  if (controller.requiresExplicitDisconnect) {
    // The button says Disconnect: send that intent, never a toggle that a
    // state change in between could turn into a connection.
    await controller.disconnectVpn();
    return;
  }
  if (controller.savedSessionVerificationPending) {
    if (controller.canResumeOffline) {
      await controller.quickConnect();
      return;
    }
    if (!controller.savedSessionOffersSignIn) {
      await _retrySavedSession(context, controller);
      return;
    }
  }
  if (controller.profile == null) {
    await _showSignInDialog(context, controller, resumeConnection: true);
    return;
  }
  await controller.quickConnect();
}

/// The saved session still waits for its verification: the account cannot be
/// shown, and « Mon compte » can only verify, replace or close that session.
bool _awaitsSavedSession(AppController controller) =>
    controller.savedSessionVerificationPending &&
    !controller.savedSessionStaysUnreadable;

bool _canRetrySavedSession(AppController controller) =>
    !controller.isVerifyingSavedSession &&
    !controller.runtimeVerificationPending &&
    (!controller.requiresExplicitDisconnect ||
        controller.vpnStatus == VpnStatus.connected) &&
    !controller.isConnectionBusy;

/// The notice only goes away once the account is back: a word says it.
Future<void> _retrySavedSession(
  BuildContext context,
  AppController controller,
) async {
  final window = windowContext(context);
  await controller.retrySavedSessionVerification();
  if (window.mounted &&
      controller.profile != null &&
      !controller.savedSessionVerificationPending) {
    showNotice(window, 'Vérifié');
  }
}

bool _canReplaceSavedSession(AppController controller) =>
    !controller.runtimeVerificationPending && !controller.isConnectionBusy;

String _savedSessionPendingMessage(
  BuildContext context,
  AppController controller,
) => controller.savedSessionStaysRefused
    ? context.tr(
        'Votre session n’a pas pu être confirmée. Réessayez ou connectez-vous de nouveau.',
      )
    : [
        context.tr('Votre session est conservée. Réessayez sa vérification.'),
        if (controller.savedSessionVerificationErrorMessage case final message?)
          context.tr(message),
      ].join('\n');

Future<void> _openAccountDestination(
  BuildContext context,
  AppController controller,
) async {
  // The control that was pressed goes away when the window changes width: the
  // chosen action must still run.
  context = windowContext(context);
  final profile = controller.profile;
  if (_awaitsSavedSession(controller)) {
    final action = await showDialog<String>(
      context: context,
      builder: (_) => _PendingAccountDialog(controller: controller),
    );
    if (!context.mounted) return;
    if (action == 'retry') {
      await _retrySavedSession(context, controller);
    } else if (action == 'signIn') {
      await _showSignInDialog(context, controller);
    } else if (action == 'signOut') {
      await _signOutOfAccount(
        context,
        controller,
        stillCurrent: () =>
            controller.profile != null ||
            controller.savedSessionVerificationPending,
      );
    }
    return;
  }
  if (profile == null) {
    await _showSignInDialog(context, controller);
    return;
  }
  final action = await showDialog<String>(
    context: context,
    builder: (dialogContext) => _AccountDialog(
      controller: controller,
      userId: profile.userId,
      email: profile.email,
    ),
  );
  if (!context.mounted) return;
  if (action == 'quit') {
    await requestAppExit(context, controller);
  } else if (action == 'forgetDevice') {
    await _forgetThisDevice(context, controller, profile.userId);
  } else if (action == 'signOut') {
    await _signOutOfAccount(
      context,
      controller,
      stillCurrent: () => controller.profile?.userId == profile.userId,
    );
  }
}

/// Closes the session, after a confirmation when that also stops the VPN.
Future<void> _signOutOfAccount(
  BuildContext context,
  AppController controller, {
  required bool Function() stillCurrent,
}) async {
  if (!stillCurrent()) return;
  if (controller.requiresExplicitDisconnect || controller.isConnectionBusy) {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        scrollable: true,
        title: Text(context.tr('Se déconnecter du compte ?')),
        content: Text(
          context.tr(
            'Cette action ferme votre session et demande l’arrêt du VPN.',
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext, false),
            child: Text(context.tr('Annuler')),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(dialogContext, true),
            child: Text(context.tr('Se déconnecter du compte')),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
  }
  if (!stillCurrent()) return;
  await controller.signOut();
  if (context.mounted && stillCurrent() && controller.errorMessage != null) {
    showNotice(context, controller.shownErrorMessage!, lasting: true);
  }
}

/// Signs out and also removes this PC from the account and erases its local
/// VPN identity, after a confirmation that says so.
Future<void> _forgetThisDevice(
  BuildContext context,
  AppController controller,
  String userId,
) async {
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      scrollable: true,
      title: Text(context.tr('Se déconnecter et oublier cet appareil ?')),
      content: Text(
        context.tr(
          'Cette action arrête le VPN, retire ce PC de votre compte, efface son identité VPN locale et ferme votre session. Une nouvelle connexion l’ajoutera comme nouvel appareil.',
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(dialogContext, false),
          child: Text(context.tr('Annuler')),
        ),
        FilledButton(
          key: const ValueKey('account-forget-device-confirm'),
          style: FilledButton.styleFrom(
            backgroundColor: Theme.of(dialogContext).colorScheme.error,
            foregroundColor: Theme.of(dialogContext).colorScheme.onError,
          ),
          onPressed: () => Navigator.pop(dialogContext, true),
          child: Text(context.tr('Se déconnecter et oublier cet appareil')),
        ),
      ],
    ),
  );
  if (confirmed != true || !context.mounted) return;
  if (controller.profile?.userId != userId) return;
  final result = await controller.signOutAndForgetDevice();
  if (!context.mounted) return;
  final message = switch (result) {
    DeviceForgetResult.forgotten =>
      'Cet appareil a été retiré de votre compte, son identité VPN locale est effacée et votre session est fermée.',
    DeviceForgetResult.forgottenLocallyOnly =>
      'L’identité VPN locale est effacée et votre session est fermée. Si ce PC figure encore dans la liste de vos appareils, retirez-le depuis un autre appareil.',
    DeviceForgetResult.forgottenWithLocalCleanupWarning =>
      controller.shownErrorMessage,
    DeviceForgetResult.failed =>
      controller.deviceErrorMessage ?? controller.shownErrorMessage ?? 'Cet appareil n’a pas pu être retiré. Vérifiez votre connexion puis réessayez.',
  };
  if (message == null) return;
  if (controller.profile == null) {
    // The sign-in dialog opens by itself and would hide the outcome.
    _signInNotices[controller] = message;
    _activeSignInRequests[controller]?.refresh();
    if (_signInRequired(controller)) return;
  }
  showNotice(context, message, lasting: true);
}

/// « Mon compte » while the service cannot confirm the saved session: closing
/// that session needs neither the service nor the account's details.
class _PendingAccountDialog extends StatefulWidget {
  const _PendingAccountDialog({required this.controller});

  final AppController controller;

  @override
  State<_PendingAccountDialog> createState() => _PendingAccountDialogState();
}

class _PendingAccountDialogState extends State<_PendingAccountDialog> {
  AppController get controller => widget.controller;

  @override
  void initState() {
    super.initState();
    controller.addListener(_closeOnceSettled);
  }

  @override
  void dispose() {
    controller.removeListener(_closeOnceSettled);
    super.dispose();
  }

  // The account or the sign-in form replaces this dialog, which another one
  // may cover meanwhile.
  void _closeOnceSettled() {
    if (_awaitsSavedSession(controller)) return;
    final route = ModalRoute.of(context);
    if (route != null && route.isActive) {
      Navigator.of(context).removeRoute(route);
    }
  }

  @override
  Widget build(BuildContext context) => AnimatedBuilder(
    animation: controller,
    builder: (context, _) => AlertDialog(
      scrollable: true,
      title: FocusTitle(child: Text(context.tr('Mon compte'))),
      content: Text(_savedSessionPendingMessage(context, controller)),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(context),
          child: Text(context.tr('Fermer')),
        ),
        TextButton(
          key: const ValueKey('pending-account-sign-out'),
          style: TextButton.styleFrom(
            foregroundColor: Theme.of(context).colorScheme.error,
          ),
          onPressed: () => Navigator.pop(context, 'signOut'),
          child: Text(context.tr('Se déconnecter du compte')),
        ),
        if (controller.savedSessionStaysRefused)
          TextButton(
            key: const ValueKey('pending-account-sign-in'),
            onPressed: _canReplaceSavedSession(controller)
                ? () => Navigator.pop(context, 'signIn')
                : null,
            child: Text(context.tr('Se connecter de nouveau')),
          ),
        FilledButton(
          key: const ValueKey('pending-account-retry'),
          onPressed: _canRetrySavedSession(controller)
              ? () => Navigator.pop(context, 'retry')
              : null,
          child: Text(context.tr('Réessayer')),
        ),
      ],
    ),
  );
}

class _AccountDialog extends StatefulWidget {
  const _AccountDialog({
    required this.controller,
    required this.userId,
    required this.email,
  });

  final AppController controller;
  final String userId;
  final String email;

  @override
  State<_AccountDialog> createState() => _AccountDialogState();
}

class _AccountDialogState extends State<_AccountDialog> {
  final accountScrollController = ScrollController();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && widget.controller.profile?.userId == widget.userId) {
        unawaited(widget.controller.refreshSubscription());
      }
    });
  }

  @override
  void dispose() {
    accountScrollController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final dialogContext = context;
    return AnimatedBuilder(
      animation: widget.controller,
      builder: (context, _) => AlertDialog(
        title: Row(
          children: [
            const Icon(Icons.account_circle_outlined, size: 25),
            const SizedBox(width: 12),
            Expanded(child: FocusTitle(child: Text(context.tr('Mon compte')))),
          ],
        ),
        content: SizedBox(
          width: 440,
          child: Scrollbar(
            controller: accountScrollController,
            thumbVisibility: true,
            child: SingleChildScrollView(
              controller: accountScrollController,
              padding: const EdgeInsetsDirectional.only(end: 12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Container(
                    padding: const EdgeInsets.all(12),
                    decoration: BoxDecoration(
                      color: Theme.of(
                        dialogContext,
                      ).colorScheme.surfaceContainerHighest,
                      borderRadius: BorderRadius.circular(6),
                    ),
                    child: SelectableText(
                      widget.email,
                      style: Theme.of(dialogContext).textTheme.bodyLarge
                          ?.copyWith(fontWeight: FontWeight.w600),
                    ),
                  ),
                  const SizedBox(height: 16),
                  _AccountSubscriptionPanel(
                    controller: widget.controller,
                    accountIsCurrent:
                        widget.controller.profile?.userId == widget.userId,
                  ),
                  const SizedBox(height: 10),
                  OutlinedButton.icon(
                    onPressed: () =>
                        _openWebsite(context, BrandConfig.portalDashboard),
                    icon: const Icon(Icons.open_in_new),
                    label: Text(context.tr('Gérer mon abonnement sur le Web')),
                  ),
                  const SizedBox(height: 12),
                  const Divider(),
                  const SizedBox(height: 8),
                  FilledButton.icon(
                    style: FilledButton.styleFrom(
                      backgroundColor: Theme.of(
                        dialogContext,
                      ).colorScheme.error,
                      foregroundColor: Theme.of(
                        dialogContext,
                      ).colorScheme.onError,
                    ),
                    onPressed: () => Navigator.pop(dialogContext, 'signOut'),
                    icon: const Icon(Icons.logout),
                    label: Text(context.tr('Se déconnecter du compte')),
                  ),
                  const SizedBox(height: 4),
                  OutlinedButton.icon(
                    key: const ValueKey('account-forget-device'),
                    style: OutlinedButton.styleFrom(
                      foregroundColor: Theme.of(
                        dialogContext,
                      ).colorScheme.error,
                    ),
                    onPressed: widget.controller.runtimeOwnedByAnotherUser
                        ? null
                        : () => Navigator.pop(dialogContext, 'forgetDevice'),
                    icon: const Icon(Icons.phonelink_erase_outlined),
                    label: Text(
                      context.tr('Se déconnecter et oublier cet appareil'),
                    ),
                  ),
                  const SizedBox(height: 4),
                  TextButton.icon(
                    onPressed: () => Navigator.pop(dialogContext, 'quit'),
                    icon: const Icon(Icons.power_settings_new),
                    label: Text(context.tr('Quitter FuzeVPN')),
                  ),
                ],
              ),
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(dialogContext),
            child: Text(context.tr('Fermer')),
          ),
        ],
      ),
    );
  }
}

Future<void> _confirmIdentityReset(
  BuildContext context,
  AppController controller, {
  bool replaceCurrentDevice = false,
}) async {
  context = windowContext(context);
  final userId = controller.profile?.userId;
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      scrollable: true,
      title: Text(context.tr('Créer une nouvelle identité VPN ?')),
      content: Text(
        context.tr(
          'Le tunnel VPN sera déconnecté et l’identité VPN locale actuelle sera supprimée. Une nouvelle identité sera créée pour ce compte uniquement.',
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(false),
          child: Text(context.tr('Annuler')),
        ),
        FilledButton(
          onPressed: () => Navigator.of(dialogContext).pop(true),
          child: Text(context.tr('Continuer')),
        ),
      ],
    ),
  );
  if (confirmed == true && controller.profile?.userId == userId) {
    await controller.retryAfterIdentityReset(
      replaceCurrentDevice: replaceCurrentDevice,
    );
  }
}

Future<void> _showNodeUnavailableDialog(
  BuildContext context,
  AppController controller,
) async {
  // From a retained kill switch a toggle would only disconnect: offer the
  // retry only when the same connection can run again with WFP in place.
  final canRetry = controller.canRetryConnection;
  context = windowContext(context);
  final action = await showDialog<String>(
    context: context,
    builder: (dialogContext) => AlertDialog(
      scrollable: true,
      title: Text(context.tr('Emplacement indisponible')),
      content: Text(
        context.tr('Réessayez maintenant ou choisissez un autre emplacement.'),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop(),
          child: Text(context.tr('Annuler')),
        ),
        TextButton(
          onPressed: () => Navigator.of(dialogContext).pop('location'),
          child: Text(context.tr('Choisir un emplacement')),
        ),
        if (canRetry)
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop('retry'),
            child: Text(context.tr('Réessayer')),
          ),
      ],
    ),
  );
  if (action == null || !context.mounted) return;
  if (action == 'location') {
    controller.selectSection(AppSection.locations);
  } else if (action == 'retry') {
    await controller.retryConnection();
  }
}

final _activeSignInRequests = Expando<_SignInRequest>();

/// What the next sign-in dialog, or the one already open, has to say.
final _signInNotices = Expando<String>();

/// Nothing is left to do but sign in. An unreadable or refused saved session
/// may still come back: signing in again stays a choice then, and the form
/// can be left.
bool _signInRequired(AppController controller) =>
    controller.isInitialized &&
    controller.profile == null &&
    !controller.savedSessionVerificationPending &&
    !controller.runtimeVerificationPending &&
    !controller.requiresExplicitDisconnect &&
    !controller.runtimeOwnedByAnotherUser &&
    !controller.isConnectionBusy;

Future<void> _showSignInDialog(
  BuildContext context,
  AppController controller, {
  bool resumeConnection = false,
  bool authenticationRequired = false,
}) {
  if (controller.savedSessionVerificationPending &&
      !controller.savedSessionOffersSignIn) {
    return _retrySavedSession(context, controller);
  }
  authenticationRequired |= _signInRequired(controller);
  if (_activeSignInRequests[controller] case final request?) {
    request.merge(
      resumeConnection: resumeConnection,
      authenticationRequired: authenticationRequired,
    );
    return request.completion;
  }
  final request = _SignInRequest(
    resumeConnection: resumeConnection,
    authenticationRequired: authenticationRequired,
  );
  _activeSignInRequests[controller] = request;
  return request.completion = _presentSignInDialog(
    context,
    controller,
    request,
  );
}

Future<void> _presentSignInDialog(
  BuildContext context,
  AppController controller,
  _SignInRequest request,
) async {
  try {
    final navigator = Navigator.of(context, rootNavigator: true);
    final signedIn = await navigator.push<bool>(
      _SignInRoute(
        context: context,
        controller: controller,
        request: request,
        themes: InheritedTheme.capture(from: context, to: navigator.context),
      ),
    );
    if (identical(_activeSignInRequests[controller], request)) {
      _activeSignInRequests[controller] = null;
    }
    // The form also closes by itself once the account is back.
    if (signedIn == true || controller.profile != null) {
      _signInNotices[controller] = null;
    }
    if (signedIn == true && navigator.mounted) {
      showNotice(navigator.context, 'Vous êtes connecté à FuzeVPN.');
      if (request.resumeConnection) await controller.quickConnect();
    } else if (signedIn != true &&
        request.authenticationRequired &&
        navigator.mounted &&
        _needsRuntimeAction(controller)) {
      controller.selectSection(AppSection.connection);
    }
  } finally {
    if (identical(_activeSignInRequests[controller], request)) {
      _activeSignInRequests[controller] = null;
    }
  }
}

// A tunnel can become visible only after a sign-in attempt. The user must
// be able to leave the prompt to stop it or retry Windows verification.
bool _needsRuntimeAction(AppController controller) =>
    controller.requiresExplicitDisconnect ||
    controller.runtimeVerificationPending ||
    controller.runtimeOwnedByAnotherUser;

class _SignInRequest extends ChangeNotifier {
  _SignInRequest({
    required this.resumeConnection,
    required this.authenticationRequired,
  });

  bool resumeConnection;
  bool authenticationRequired;
  late Future<void> completion;

  void refresh() => notifyListeners();

  void merge({
    required bool resumeConnection,
    required bool authenticationRequired,
  }) {
    this.resumeConnection |= resumeConnection;
    if (authenticationRequired && !this.authenticationRequired) {
      this.authenticationRequired = true;
      notifyListeners();
    }
  }
}

class _SignInRoute extends DialogRoute<bool> {
  _SignInRoute({
    required super.context,
    required AppController controller,
    required this.request,
    required super.themes,
  }) : appController = controller,
       super(
         builder: (_) => ListenableBuilder(
           listenable: request,
           builder: (_, _) => _SignInDialog(
             controller: controller,
             authenticationRequired: request.authenticationRequired,
           ),
         ),
       ) {
    request.addListener(changedInternalState);
    appController.addListener(changedInternalState);
  }

  final _SignInRequest request;
  final AppController appController;

  @override
  bool get barrierDismissible =>
      (!request.authenticationRequired || _needsRuntimeAction(appController)) &&
      !appController.browserSignInBusy;

  @override
  void dispose() {
    request.removeListener(changedInternalState);
    appController.removeListener(changedInternalState);
    request.dispose();
    super.dispose();
  }
}

class _SignInDialog extends StatefulWidget {
  const _SignInDialog({
    required this.controller,
    required this.authenticationRequired,
  });

  final AppController controller;
  final bool authenticationRequired;

  @override
  State<_SignInDialog> createState() => _SignInDialogState();
}

class _SignInDialogState extends State<_SignInDialog> {
  final _emailController = TextEditingController();
  final _passwordController = TextEditingController();
  final _passwordFocus = FocusNode();
  final _submissionErrorKey = GlobalKey();
  bool _isSubmitting = false;
  bool _isBrowserSubmitting = false;
  bool _isReopeningBrowser = false;
  int _browserAttempt = 0;
  String? _submissionErrorMessage;
  int? _submissionAnswer;

  /// The password was refused under another dialog, which keeps the focus.
  bool _passwordRefusedBehind = false;

  bool get _browserActive =>
      _isBrowserSubmitting || widget.controller.browserSignInBusy;
  bool get _browserCommitting =>
      widget.controller.browserSignInStatus ==
      BrowserSignInStatus.completingSignIn;

  @override
  void initState() {
    super.initState();
    widget.controller.addListener(_closeOnceConfirmed);
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final shown = ModalRoute.of(context)?.isCurrent ?? false;
    if (shown && _passwordRefusedBehind) _selectPassword();
  }

  // The saved session was confirmed after all: nothing is left to sign in
  // to. Closing the form this way is no sign-in, and connects nothing.
  void _closeOnceConfirmed() {
    if (widget.controller.profile == null ||
        _isSubmitting ||
        _browserActive ||
        // An accepted sign-in still waits for the person's answer.
        widget.controller.canSignInWithNewIdentity) {
      return;
    }
    final route = ModalRoute.of(context);
    if (route != null && route.isActive) {
      Navigator.of(context).removeRoute(route);
    }
  }

  @override
  void dispose() {
    widget.controller.removeListener(_closeOnceConfirmed);
    _browserAttempt++;
    if (_isBrowserSubmitting) widget.controller.cancelBrowserSignIn();
    widget.controller.abandonSignInWithNewIdentity();
    _emailController.clear();
    _passwordController.clear();
    _emailController.dispose();
    _passwordController.dispose();
    _passwordFocus.dispose();
    super.dispose();
  }

  void _completeSignIn() {
    // Tray actions can cover this dialog while authentication is pending.
    // A successful login must never answer a different confirmation.
    final route = ModalRoute.of<bool>(context);
    if (route == null || !route.isActive) return;
    final navigator = Navigator.of(context);
    if (route.isCurrent) {
      navigator.pop(true);
    } else {
      navigator.removeRoute(route, true);
    }
  }

  Future<void> _submit() => _runSignIn(
    () => widget.controller.signIn(
      email: _emailController.text.trim(),
      password: _passwordController.text,
    ),
  );

  Future<void> _runSignIn(Future<bool> Function() signIn) async {
    if (_isSubmitting || _browserActive) return;
    setState(() {
      _isSubmitting = true;
      _submissionErrorMessage = null;
      _passwordRefusedBehind = false;
    });
    final success = await signIn();
    if (!mounted) return;
    if (success) {
      _completeSignIn();
    } else {
      setState(() {
        _isSubmitting = false;
        _submissionErrorMessage = widget.controller.errorMessage;
        _submissionAnswer = nextMoment();
      });
      _selectPassword();
      _revealSubmissionError();
    }
  }

  /// Enter and the disabled fields both dropped the focus: the next key
  /// replaces the refused password.
  void _selectPassword() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      // Never from a dialog opened over this one meanwhile: once it closes.
      _passwordRefusedBehind = ModalRoute.of(context)?.isCurrent != true;
      if (_passwordRefusedBehind) return;
      _passwordFocus.requestFocus();
      _passwordController.selection = TextSelection(
        baseOffset: 0,
        extentOffset: _passwordController.text.length,
      );
    });
  }

  void _revealSubmissionError() {
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      final errorContext = _submissionErrorKey.currentContext;
      if (errorContext != null) {
        unawaited(Scrollable.ensureVisible(errorContext, alignment: 0.5));
      }
    });
  }

  Future<void> _signInWithBrowser() async {
    if (_isSubmitting || _browserActive) return;
    final attempt = ++_browserAttempt;
    FocusManager.instance.primaryFocus?.unfocus();
    setState(() {
      _isBrowserSubmitting = true;
      _submissionErrorMessage = null;
    });
    var success = false;
    String? failure;
    try {
      success = await widget.controller.signInWithBrowser();
      failure = widget.controller.browserSignInErrorMessage;
    } catch (_) {
      failure =
          'La connexion par navigateur n’a pas pu être terminée. Réessayez.';
    }
    if (!mounted || attempt != _browserAttempt) return;
    if (success) {
      _isBrowserSubmitting = false;
      _completeSignIn();
    } else {
      setState(() {
        _isBrowserSubmitting = false;
        _submissionErrorMessage = failure;
        _submissionAnswer = nextMoment();
      });
      _revealSubmissionError();
    }
  }

  Future<void> _reopenBrowser() async {
    if (!_browserActive || _browserCommitting || _isReopeningBrowser) return;
    final attempt = _browserAttempt;
    setState(() => _isReopeningBrowser = true);
    try {
      await widget.controller.reopenBrowserSignIn();
    } catch (_) {
      if (mounted && attempt == _browserAttempt) {
        setState(() {
          _submissionErrorMessage = 'Le navigateur n’a pas pu être ouvert.';
        });
      }
    } finally {
      if (mounted && attempt == _browserAttempt) {
        setState(() {
          _isReopeningBrowser = false;
          _submissionAnswer = nextMoment();
        });
      }
    }
  }

  void _cancelBrowserSignIn() {
    if (_browserCommitting) return;
    _browserAttempt++;
    widget.controller.cancelBrowserSignIn();
    setState(() {
      _isBrowserSubmitting = false;
      _isReopeningBrowser = false;
      _submissionErrorMessage = null;
    });
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: widget.controller,
    builder: (context, _) => _buildDialog(context),
  );

  Widget _buildDialog(BuildContext context) {
    final busy = _isSubmitting || _browserActive;
    final canDismiss =
        !widget.authenticationRequired ||
        _needsRuntimeAction(widget.controller);
    final compact = MediaQuery.sizeOf(context).height < 700;
    final sectionGap = compact ? 12.0 : 18.0;
    return PopScope(
      canPop: canDismiss && !busy,
      child: AlertDialog(
        scrollable: true,
        titlePadding: compact ? const EdgeInsets.fromLTRB(24, 20, 24, 0) : null,
        contentPadding: compact
            ? const EdgeInsets.fromLTRB(24, 12, 24, 12)
            : null,
        actionsPadding: compact
            ? const EdgeInsets.fromLTRB(24, 0, 24, 16)
            : null,
        title: Row(
          children: [
            Container(
              padding: const EdgeInsets.all(9),
              decoration: BoxDecoration(
                color: Theme.of(context).colorScheme.primaryContainer,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Icon(
                Icons.login,
                size: 22,
                color: Theme.of(context).colorScheme.onPrimaryContainer,
              ),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: FocusTitle(
                child: Text(
                  context.tr('Se connecter'),
                  style: Theme.of(context).textTheme.titleLarge,
                ),
              ),
            ),
          ],
        ),
        content: SizedBox(
          width: 420,
          child: SingleChildScrollView(
            child: AutofillGroup(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (_signInNotices[widget.controller] case final notice?) ...[
                    Container(
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        border: Border.all(
                          color: Theme.of(context).colorScheme.outline,
                        ),
                        borderRadius: BorderRadius.circular(8),
                      ),
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          const Icon(Icons.info_outline, size: 22),
                          const SizedBox(width: 12),
                          Expanded(child: AnnouncedText(context.tr(notice))),
                        ],
                      ),
                    ),
                    SizedBox(height: sectionGap),
                  ],
                  Align(
                    alignment: AlignmentDirectional.centerStart,
                    child: Text(
                      context.tr(
                        'Utilisez votre compte FuzeVPN. La création de compte se fait sur le Web.',
                      ),
                      style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                        color: Theme.of(context).colorScheme.onSurfaceVariant,
                      ),
                    ),
                  ),
                  SizedBox(height: compact ? 12 : 20),
                  if (_browserActive)
                    _browserWaitingCard(context)
                  else ...[
                    SizedBox(
                      width: double.infinity,
                      child: OutlinedButton.icon(
                        key: const ValueKey('sign-in-browser'),
                        onPressed: busy ? null : _signInWithBrowser,
                        icon: const Icon(Icons.open_in_browser_outlined),
                        label: Text(context.tr('Continuer dans le navigateur')),
                      ),
                    ),
                    SizedBox(height: sectionGap),
                    Row(
                      children: [
                        const Expanded(child: Divider()),
                        const SizedBox(width: 12),
                        Flexible(
                          flex: 2,
                          fit: FlexFit.tight,
                          child: Text(
                            context.tr('ou par e-mail'),
                            textAlign: TextAlign.center,
                            style: Theme.of(context).textTheme.bodySmall
                                ?.copyWith(
                                  color: Theme.of(
                                    context,
                                  ).colorScheme.onSurfaceVariant,
                                ),
                          ),
                        ),
                        const SizedBox(width: 12),
                        const Expanded(child: Divider()),
                      ],
                    ),
                    SizedBox(height: sectionGap),
                    TextField(
                      controller: _emailController,
                      enabled: !busy,
                      textDirection: TextDirection.ltr,
                      keyboardType: TextInputType.emailAddress,
                      autofillHints: const [AutofillHints.email],
                      textInputAction: TextInputAction.next,
                      autofocus: true,
                      decoration: InputDecoration(
                        labelText: context.tr('Adresse e-mail'),
                        prefixIcon: const Icon(Icons.alternate_email),
                      ),
                    ),
                    SizedBox(height: compact ? 12 : 14),
                    TextField(
                      controller: _passwordController,
                      focusNode: _passwordFocus,
                      enabled: !busy,
                      obscureText: true,
                      enableSuggestions: false,
                      autocorrect: false,
                      autofillHints: const [AutofillHints.password],
                      onSubmitted: (_) => _submit(),
                      decoration: InputDecoration(
                        labelText: context.tr('Mot de passe'),
                        prefixIcon: const Icon(Icons.lock_outline),
                      ),
                    ),
                  ],
                  if (!_browserActive && _submissionErrorMessage != null) ...[
                    const SizedBox(height: 12),
                    Column(
                      key: _submissionErrorKey,
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Semantics(
                          key: const ValueKey('sign-in-submission-error'),
                          liveRegion: true,
                          child: AnnouncedText(
                            context.tr(_submissionErrorMessage!),
                            answer: _submissionAnswer,
                            style: TextStyle(
                              color: Theme.of(context).colorScheme.error,
                            ),
                          ),
                        ),
                        if (widget.controller.canSignInWithNewIdentity) ...[
                          const SizedBox(height: 12),
                          OutlinedButton(
                            key: const ValueKey('sign-in-new-identity'),
                            onPressed: () => _runSignIn(
                              widget.controller.signInWithNewIdentity,
                            ),
                            child: Text(
                              context.tr('Créer une nouvelle identité'),
                            ),
                          ),
                        ],
                      ],
                    ),
                  ],
                  SizedBox(height: sectionGap),
                  const Divider(),
                  SizedBox(height: compact ? 2 : 6),
                  Column(
                    children: [
                      TextButton(
                        onPressed: busy
                            ? null
                            : () => _openWebsite(
                                context,
                                BrandConfig.portalRegister,
                              ),
                        child: Text(context.tr('Créer un compte sur le Web')),
                      ),
                      Row(
                        children: [
                          Expanded(
                            child: TextButton(
                              onPressed: busy
                                  ? null
                                  : () => _showUpdatesDialog(
                                      context,
                                      widget.controller,
                                    ),
                              child: Text(
                                context.tr('Mises à jour'),
                                textAlign: TextAlign.center,
                              ),
                            ),
                          ),
                          Expanded(
                            child: TextButton(
                              onPressed: busy
                                  ? null
                                  : () => _showDiagnosticsDialog(
                                      context,
                                      widget.controller,
                                    ),
                              child: Text(
                                context.tr('Diagnostic local'),
                                textAlign: TextAlign.center,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ],
                  ),
                ],
              ),
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: busy
                ? null
                : () => requestAppExit(context, widget.controller),
            child: Text(context.tr('Quitter FuzeVPN')),
          ),
          if (canDismiss && !_browserActive)
            TextButton(
              onPressed: _isSubmitting
                  ? null
                  : () => Navigator.of(context).pop(),
              child: Text(context.tr('Annuler')),
            ),
          if (!_browserActive)
            FilledButton(
              onPressed: _isSubmitting ? null : _submit,
              child: Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (_isSubmitting) ...[
                    const SizedBox(
                      width: 14,
                      height: 14,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    ),
                    const SizedBox(width: 10),
                  ],
                  Flexible(
                    child: Text(
                      context.tr(_isSubmitting ? 'Connexion…' : 'Se connecter'),
                    ),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }

  Widget _browserWaitingCard(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final status = widget.controller.browserSignInStatus;
    final message =
        widget.controller.browserSignInErrorMessage ?? _submissionErrorMessage;
    final title = status == BrowserSignInStatus.openingBrowser
        ? 'Ouverture du navigateur…'
        : _browserCommitting
        ? 'Finalisation de la connexion…'
        : 'Connexion dans le navigateur';
    return Container(
      key: const ValueKey('sign-in-browser-waiting'),
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: scheme.primaryContainer.withValues(alpha: 0.55),
        border: Border.all(color: scheme.outlineVariant),
        borderRadius: BorderRadius.circular(14),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const SizedBox(
                width: 20,
                height: 20,
                child: CircularProgressIndicator(strokeWidth: 2),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Semantics(
                  liveRegion: true,
                  child: AnnouncedText(
                    context.tr(title),
                    style: Theme.of(context).textTheme.titleSmall,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            context.tr(
              _browserCommitting
                  ? 'Votre compte est en cours de vérification.'
                  : 'Terminez la connexion dans votre navigateur. FuzeVPN vous connectera automatiquement.',
            ),
            style: Theme.of(
              context,
            ).textTheme.bodyMedium?.copyWith(color: scheme.onSurfaceVariant),
          ),
          if (message != null) ...[
            const SizedBox(height: 12),
            Semantics(
              liveRegion: true,
              child: AnnouncedText(
                context.tr(message),
                answer: _submissionAnswer,
                style: TextStyle(color: scheme.error),
              ),
            ),
          ],
          if (!_browserCommitting) ...[
            const SizedBox(height: 16),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                OutlinedButton.icon(
                  key: const ValueKey('sign-in-browser-reopen'),
                  onPressed:
                      status == BrowserSignInStatus.openingBrowser ||
                          _isReopeningBrowser
                      ? null
                      : _reopenBrowser,
                  icon: const Icon(Icons.open_in_new, size: 18),
                  label: Text(context.tr('Ouvrir à nouveau le navigateur')),
                ),
                TextButton(
                  key: const ValueKey('sign-in-browser-cancel'),
                  onPressed: _cancelBrowserSignIn,
                  child: Text(context.tr('Annuler la connexion')),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}

Future<void> _openWebsite(BuildContext context, Uri url) async {
  var opened = false;
  try {
    opened = await launchUrl(url, mode: LaunchMode.externalApplication);
  } on PlatformException {
    // ShellExecute can report a policy/access error instead of returning false.
  }
  if (!opened && context.mounted) {
    showFailureNotice(context, 'Le navigateur n’a pas pu être ouvert.');
  }
}
