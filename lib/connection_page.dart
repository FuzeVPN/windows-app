// SPDX-License-Identifier: MPL-2.0
part of 'app_shell.dart';

class _ConnectionPage extends StatefulWidget {
  const _ConnectionPage({
    super.key,
    required this.controller,
    required this.onChooseProtocol,
  });

  final AppController controller;
  final VoidCallback onChooseProtocol;

  @override
  State<_ConnectionPage> createState() => _ConnectionPageState();
}

class _ConnectionPageState extends State<_ConnectionPage> {
  AppController get controller => widget.controller;

  @override
  Widget build(BuildContext context) {
    final subscriptionRequired = _showsSubscriptionRequiredHero(controller);
    final needsStealthUpdate =
        controller.errorMessage == stealthUpdateRequiredMessage;
    final switchingWhileBlocked = controller.canSwitchFromBlockedAmneziaWg;
    final availableLocations = switchingWhileBlocked
        ? [if (controller.selectedLocation case final location?) location]
        : controller.locations;
    final alternatives =
        (controller.protocolPreference == VpnProtocolPreference.amneziaWg ||
                switchingWhileBlocked) &&
            !controller.isConnectionBusy &&
            (!controller.requiresExplicitDisconnect || switchingWhileBlocked)
        ? {
            if (availableLocations.any(
              (location) =>
                  location.supportedProtocols.contains(VpnProtocol.wireGuard),
            ))
              VpnProtocolPreference.wireGuard: 'WireGuard',
            if (controller.openVpnRuntimeAvailable &&
                availableLocations.any(
                  (location) =>
                      location.supportedProtocols.contains(VpnProtocol.openVpn),
                ))
              VpnProtocolPreference.openVpn: 'OpenVPN',
          }
        : const <VpnProtocolPreference, String>{};
    final state = controller.runtimeVerificationPending
        ? _ConnectionState(
            label: context.tr('État VPN inconnu'),
            description: context.tr(
              'FuzeVPN ne peut pas vérifier l’état du VPN. Réessayez la vérification.',
            ),
            icon: Icons.help_outline,
            color: Theme.of(context).colorScheme.onSurfaceVariant,
          )
        : subscriptionRequired
        ? _ConnectionState(
            label: context.tr(controller.deviceEnrollmentIssue!.title),
            description: context.tr(controller.deviceEnrollmentIssue!.message),
            icon: Icons.workspace_premium_outlined,
            color: AppTheme.warningFor(context),
          )
        : _showsLiveConnectionState(controller)
        ? _connectionState(controller, context)
        : _ConnectionState(
            label: context.tr('Vérification de la protection…'),
            description: context.tr(
              'FuzeVPN vérifie le tunnel et le kill switch avant d’afficher votre état réseau.',
            ),
            icon: Icons.shield_outlined,
            color: Theme.of(context).colorScheme.onSurfaceVariant,
          );
    return _PageLayout(
      title: 'Connexion VPN',
      subtitle:
          controller.isInitialized &&
              !subscriptionRequired &&
              controller.vpnStatus == VpnStatus.disconnected
          ? 'Choisissez un emplacement et activez le VPN.'
          : null,
      maxWidth: 1040,
      centerContent: true,
      child: Column(
        children: [
          Announced(
            message: state.spoken(context),
            onAppear: false,
            child: _ConnectionHero(
              controller: controller,
              state: state,
              enabled:
                  controller.isInitialized &&
                  !controller.runtimeOwnedByAnotherUser,
            ),
          ),
          // Installed copy only: the service performs the release.
          if (controller.runtimeOwnedByAnotherUser &&
              controller.updates.canUseInstaller) ...[
            const SizedBox(height: 12),
            _AdministratorReleaseCard(controller: controller),
          ],
          if (controller.isLocationMigrationActive ||
              (controller.locationMigrationError != null &&
                  // The removal of this PC has its own notice below.
                  controller.locationMigrationError !=
                      controller.removedDeviceNotice)) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: controller.isLocationMigrationActive
                  ? Icons.sync_outlined
                  : Icons.info_outline,
              title: controller.isLocationMigrationActive
                  ? 'Changement de serveur…'
                  : 'Changement de serveur',
              message:
                  controller.locationMigrationMessage ??
                  controller.locationMigrationError ??
                  'Le changement de serveur est en cours.',
              detail:
                  controller.locationMigrationMessage != null &&
                      controller.locationMigrationError != null &&
                      controller.locationMigrationError !=
                          controller.locationMigrationMessage
                  ? context.tr(controller.locationMigrationError!)
                  : null,
              actionLabel:
                  controller.locationMigration != null &&
                      controller.locationMigrationError != null
                  ? 'Actualiser le suivi'
                  : null,
              onAction:
                  controller.locationMigration != null &&
                      controller.locationMigrationError != null &&
                      !controller.isConnectionBusy
                  ? controller.pollLocationMigrationNow
                  : null,
              waits: controller.answers.isAwaited(Asked.serverChange),
              answer: controller.answers[Asked.serverChange],
            ),
          ],
          // Its own card below already says so, with what to do.
          if (controller.removedDeviceNotice case final notice?
              when controller.deviceEnrollmentIssue?.kind !=
                  DeviceEnrollmentIssueKind.deviceRemoved) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: Icons.warning_amber_outlined,
              title: 'À vérifier',
              message: notice,
            ),
          ],
          if (controller.killSwitchNotice case final notice?) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: Icons.warning_amber_outlined,
              title: 'À vérifier',
              message: notice,
            ),
          ],
          if (controller.splitTunnelNotice case final notice?) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: Icons.warning_amber_outlined,
              title: 'À vérifier',
              message: notice,
            ),
          ],
          if (controller.deviceEnrollmentIssue != null &&
              !subscriptionRequired) ...[
            const SizedBox(height: 12),
            _DeviceEnrollmentIssueCard(
              controller: controller,
              issue: controller.deviceEnrollmentIssue!,
              onChooseProtocol: widget.onChooseProtocol,
            ),
          ] else if (!subscriptionRequired &&
              controller.errorMessage != null &&
              controller.errorMessage != controller.locationMigrationMessage &&
              controller.errorMessage != controller.locationMigrationError) ...[
            const SizedBox(height: 12),
            _NoticeCard(
              icon: _isInformationalNotice(controller)
                  ? Icons.info_outline
                  : Icons.error_outline,
              title: _isInformationalNotice(controller)
                  ? 'Information'
                  : 'À vérifier',
              message:
                  _isConnectionProgressMessage(controller) &&
                      controller.vpnStatus == VpnStatus.blocked &&
                      !controller.blockMayBePartial
                  ? 'La préparation continue. Internet reste bloqué jusqu’à la connexion ou à l’arrêt des protections.'
                  : controller.runtimeVerificationPending &&
                        controller.runtimeVerificationWindowsError != null
                  ? '${context.tr(controller.shownErrorMessage!)}\n${context.tr('Code Windows : {code}').replaceAll('{code}', controller.runtimeVerificationWindowsError.toString())}'
                  : controller.shownErrorMessage!,
              actionLabel: _isInformationalNotice(controller)
                  ? null
                  : needsStealthUpdate
                  ? 'Mises à jour'
                  : alternatives.isNotEmpty
                  ? 'Protocole VPN'
                  : 'Diagnostic',
              onAction: _isInformationalNotice(controller)
                  ? null
                  : needsStealthUpdate
                  ? () => _showUpdatesDialog(context, controller)
                  : alternatives.isNotEmpty
                  ? () => _selectAlternativeProtocol(context, alternatives)
                  : () => controller.selectSection(AppSection.help),
              answer: controller.answers[Asked.connection],
            ),
          ],
        ],
      ),
    );
  }

  Future<void> _selectAlternativeProtocol(
    BuildContext context,
    Map<VpnProtocolPreference, String> alternatives,
  ) async {
    context = windowContext(context);
    final selection = await showDialog<VpnProtocolPreference>(
      context: context,
      builder: (dialogContext) => SimpleDialog(
        title: Text(context.tr('Protocole VPN')),
        children: [
          for (final option in alternatives.entries)
            SimpleDialogOption(
              onPressed: () => Navigator.of(dialogContext).pop(option.key),
              child: Text(option.value),
            ),
        ],
      ),
    );
    if (selection != null && context.mounted) {
      await controller.chooseAmneziaWgAlternative(selection);
    }
  }
}

// The startup resume under a retained kill switch runs before the controller
// is initialized: its real state is shown, with the stop it can be given,
// rather than a verification notice nothing can act on.
bool _showsLiveConnectionState(AppController controller) =>
    controller.isInitialized ||
    controller.isConnectionCommandRunning ||
    controller.isStoppingVpn;

bool _showsSubscriptionRequiredHero(AppController controller) =>
    controller.isInitialized &&
    !controller.runtimeVerificationPending &&
    !controller.runtimeOwnedByAnotherUser &&
    !controller.requiresExplicitDisconnect &&
    !controller.isConnectionBusy &&
    controller.deviceEnrollmentIssue?.kind ==
        DeviceEnrollmentIssueKind.subscriptionRequired;

// These legacy controller messages describe pending work, not a failed action.
// Do not infer this from `blocked`: an actual failure can also retain protection.
bool _isConnectionProgressMessage(AppController controller) => const {
  'La préparation OpenVPN continue. Le kill switch bloque le trafic jusqu’à la connexion ou une déconnexion explicite.',
  'Le changement de serveur continue. Le kill switch bloque le trafic jusqu’à la reconnexion ou une déconnexion explicite.',
  'Changement de serveur en cours…',
}.contains(controller.errorMessage);

// A connect the user cancelled is no failure: its notice only says
// that a prepared kill switch still blocks traffic until Disconnect.
bool _isInformationalNotice(AppController controller) =>
    _isConnectionProgressMessage(controller) ||
    controller.errorMessage == connectionCancelledBlockedMessage;

// The card of these problems has the same retry as its own button.
bool _enrollmentIssueOffersRetry(AppController controller) => const {
  DeviceEnrollmentIssueKind.openVpnOperationPending,
  DeviceEnrollmentIssueKind.rateLimited,
  DeviceEnrollmentIssueKind.unknown,
}.contains(controller.deviceEnrollmentIssue?.kind);

class _ConnectionHero extends StatefulWidget {
  const _ConnectionHero({
    required this.controller,
    required this.state,
    required this.enabled,
  });

  final AppController controller;
  final _ConnectionState state;
  final bool enabled;

  @override
  State<_ConnectionHero> createState() => _ConnectionHeroState();
}

class _ConnectionHeroState extends State<_ConnectionHero> {
  AppController get controller => widget.controller;
  _ConnectionState get state => widget.state;
  bool get enabled => widget.enabled;

  final _primaryFocus = SteadyFocusNode();

  @override
  void dispose() {
    _primaryFocus.dispose();
    super.dispose();
  }

  /// The « Annuler » or « Déconnecter » beside the main button goes away at
  /// once and leaves it the keyboard focus. When it goes away by itself, the
  /// page title takes that focus: the main button does something else.
  void _stopFromBeside(FocusNode focus) {
    if (focus.hasFocus) _primaryFocus.requestFocus();
    unawaited(controller.disconnectVpn());
  }

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      final theme = Theme.of(context);
      final textScale = MediaQuery.textScalerOf(context).scale(14) / 14;
      final wide = constraints.maxWidth >= 700 * math.max(1, textScale);
      final subscriptionRequired = _showsSubscriptionRequiredHero(controller);
      final hasNotice = _heroHasNotice(
        controller,
        subscriptionRequired: subscriptionRequired,
      );
      final panelPadding = wide && !hasNotice ? 28.0 : 20.0;
      final statusColor = _heroStatusColor(
        controller,
        subscriptionRequired: subscriptionRequired,
      );
      final status = _status(
        context,
        color: statusColor,
        hasNotice: hasNotice,
        wide: wide,
      );
      final action = _primaryButton(
        context,
        subscriptionRequired: subscriptionRequired,
      );
      final secondAction = _secondAction(context);
      return Container(
        key: const ValueKey('connection-control-panel'),
        decoration: BoxDecoration(
          color: theme.colorScheme.surface,
          border: Border.all(color: theme.dividerColor),
          borderRadius: BorderRadius.circular(10),
        ),
        clipBehavior: Clip.antiAlias,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Container(
              color: AppTheme.network,
              padding: EdgeInsets.all(panelPadding),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.center,
                children: [
                  Expanded(
                    child: hasNotice && wide
                        ? status
                        : Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                              status,
                              const SizedBox(height: 24),
                              Align(
                                alignment: AlignmentDirectional.centerStart,
                                child: secondAction == null
                                    ? action
                                    : Wrap(
                                        spacing: 12,
                                        runSpacing: 10,
                                        children: [action, secondAction],
                                      ),
                              ),
                            ],
                          ),
                  ),
                  if (hasNotice && wide) ...[
                    const SizedBox(width: 24),
                    SizedBox(
                      width: 194,
                      child: secondAction == null
                          ? action
                          : Column(
                              mainAxisSize: MainAxisSize.min,
                              crossAxisAlignment: CrossAxisAlignment.stretch,
                              children: [
                                action,
                                const SizedBox(height: 10),
                                secondAction,
                              ],
                            ),
                    ),
                  ] else if (wide) ...[
                    const SizedBox(width: 28),
                    _TunnelIllustration(
                      icon: state.icon,
                      statusColor: statusColor,
                    ),
                  ],
                ],
              ),
            ),
            _ConnectionSummary(controller: controller, enabled: enabled),
          ],
        ),
      );
    },
  );

  Widget _status(
    BuildContext context, {
    required Color color,
    required bool hasNotice,
    required bool wide,
  }) {
    final theme = Theme.of(context);
    return Semantics(
      liveRegion: true,
      excludeSemantics: true,
      label: state.spoken(context),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(state.icon, color: color, size: 18),
              const SizedBox(width: 9),
              Expanded(
                child: Text(
                  context.tr('État du tunnel'),
                  style: theme.textTheme.labelMedium?.copyWith(
                    color: AppTheme.ivory.withValues(alpha: 0.76),
                    letterSpacing: AppTheme.tracking(context, 0.5),
                  ),
                ),
              ),
            ],
          ),
          SizedBox(height: hasNotice ? 10 : 16),
          Text(
            state.label,
            style: theme.textTheme.headlineLarge?.copyWith(
              color: color,
              fontSize: hasNotice ? 30 : (wide ? 38 : 32),
              fontWeight: FontWeight.w800,
              height: AppTheme.headingHeight(context, 1.08),
              letterSpacing: AppTheme.tracking(context, -1.1),
            ),
          ),
          SizedBox(height: hasNotice ? 8 : 12),
          Text(
            state.description,
            style: theme.textTheme.bodyMedium?.copyWith(
              color: AppTheme.ivory.withValues(alpha: 0.8),
              height: 1.5,
            ),
          ),
        ],
      ),
    );
  }

  Widget _primaryButton(
    BuildContext context, {
    required bool subscriptionRequired,
  }) {
    final face = _primaryFace(
      controller,
      subscriptionRequired: subscriptionRequired,
    );
    return FilledButton.icon(
      key: const ValueKey('connection-primary-action'),
      focusNode: _primaryFocus,
      style: FilledButton.styleFrom(
        backgroundColor: AppTheme.signal,
        foregroundColor: AppTheme.brand,
        disabledBackgroundColor: AppTheme.signal.withValues(alpha: 0.22),
        disabledForegroundColor: AppTheme.ivory.withValues(alpha: 0.58),
        minimumSize: const Size(0, 48),
        padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 15),
        textStyle: Theme.of(context).textTheme.labelLarge
            ?.copyWith(fontWeight: FontWeight.w700),
      ),
      // A running connection, reconnection or renewal can always be
      // stopped, also before the controller is initialized. Any other busy
      // cause (a disconnect in progress included) keeps the button off.
      onPressed:
          controller.canCancelConnection ||
              controller.canCancelPlannedConnection
          ? controller.disconnectVpn
          : !enabled ||
                controller.isConnectionBusy ||
                // The controller ignores Connect while an account sign-in
                // runs; a Disconnect stays available.
                (controller.isSigningIn &&
                    !controller.requiresExplicitDisconnect)
          ? null
          : subscriptionRequired
          ? () => _openAccountDestination(context, controller)
          : () => _requestConnection(context, controller),
      icon: Icon(face.icon),
      label: Text(context.tr(face.label), textAlign: TextAlign.center),
    );
  }

  /// What stands beside the main button. Never two of them: the retry needs a
  /// known state and a block, the last one a known state without any. Their
  /// keys keep the focus of one from passing to the next.
  Widget? _secondAction(BuildContext context) {
    // The runtime state is unknown: retrying stays passive, and this is
    // the explicit stop of whatever may still be running or blocking.
    if (controller.runtimeVerificationPending && controller.canDisconnectVpn) {
      return _stopButton(
        context,
        name: 'connection-force-disconnect',
        icon: Icons.lock_open_outlined,
        label: 'Déconnecter',
      );
    }
    // The primary button lifts the block: this one connects again under it.
    if (enabled &&
        controller.offersRetryWhileBlocked &&
        !_enrollmentIssueOffersRetry(controller)) {
      return OutlinedButton.icon(
        key: const ValueKey('connection-retry'),
        style: _secondActionStyle(context),
        onPressed: controller.retryConnection,
        icon: const Icon(Icons.refresh),
        label: Text(context.tr('Réessayer'), textAlign: TextAlign.center),
      );
    }
    // Nothing is up, but the VPN will connect by itself: the primary button
    // connects now, this one gives it up.
    if (controller.canCancelAutomaticConnection) {
      return _stopButton(
        context,
        name: 'connection-cancel-automatic',
        icon: Icons.close,
        label: 'Annuler',
      );
    }
    return null;
  }

  Widget _stopButton(
    BuildContext context, {
    required String name,
    required IconData icon,
    required String label,
  }) {
    final style = _secondActionStyle(context);
    return SteadyFocus(
      key: ValueKey('$name-focus'),
      builder: (node) => OutlinedButton.icon(
        key: ValueKey(name),
        focusNode: node,
        style: style,
        onPressed: () => _stopFromBeside(node),
        icon: Icon(icon),
        label: Text(context.tr(label), textAlign: TextAlign.center),
      ),
    );
  }

  ButtonStyle _secondActionStyle(BuildContext context) =>
      OutlinedButton.styleFrom(
        foregroundColor: AppTheme.ivory,
        minimumSize: const Size(0, 48),
        padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 15),
        textStyle: Theme.of(context).textTheme.labelLarge
            ?.copyWith(fontWeight: FontWeight.w700),
      ).copyWith(
        side: WidgetStateProperty.fromMap({
          WidgetState.focused: const BorderSide(
            color: AppTheme.ivory,
            width: 3,
          ),
          WidgetState.any: BorderSide(
            color: AppTheme.ivory.withValues(alpha: 0.6),
          ),
        }),
      );
}

bool _heroHasNotice(
  AppController controller, {
  required bool subscriptionRequired,
}) =>
    controller.isLocationMigrationActive ||
    controller.removedDeviceNotice != null ||
    controller.killSwitchNotice != null ||
    controller.splitTunnelNotice != null ||
    controller.locationMigrationError != null ||
    (controller.deviceEnrollmentIssue != null && !subscriptionRequired) ||
    (controller.errorMessage != null && !subscriptionRequired);

// This panel has a fixed dark surface in both themes. Its status colors
// therefore follow the dark palette independently of the app theme.
Color _heroStatusColor(
  AppController controller, {
  required bool subscriptionRequired,
}) => !_showsLiveConnectionState(controller)
    ? const Color(0xFFB8C4CC)
    : subscriptionRequired
    ? const Color(0xFFFFBE70)
    : switch (controller.vpnStatus) {
        VpnStatus.connected => const Color(0xFF66D9AA),
        VpnStatus.blocked => const Color(0xFFFFBE70),
        VpnStatus.error => const Color(0xFFFF8C85),
        _ => AppTheme.ivory,
      };

/// What the main button shows; [_ConnectionHeroState._primaryButton] decides
/// what it does.
({IconData icon, String label}) _primaryFace(
  AppController controller, {
  required bool subscriptionRequired,
}) {
  // The button stops the running command. While it is still preparing
  // or connecting with nothing armed, that only cancels it; in any other
  // case (a location change that begins by disconnecting, a renewal of a
  // tunnel that is up, a retained protection) it disconnects.
  final stopsOperation = controller.canCancelConnection;
  // Nothing runs, but a server change will connect once it ends.
  final cancelsBeforeProtection =
      controller.canCancelPlannedConnection ||
      (stopsOperation &&
          !controller.requiresExplicitDisconnect &&
          (controller.vpnStatus == VpnStatus.preparing ||
              controller.vpnStatus == VpnStatus.connecting ||
              controller.vpnStatus == VpnStatus.disconnected));
  if (controller.runtimeVerificationPending) {
    return (icon: Icons.refresh, label: 'Réessayer');
  }
  if (cancelsBeforeProtection) return (icon: Icons.close, label: 'Annuler');
  if (subscriptionRequired) {
    return (icon: Icons.account_circle_outlined, label: 'Mon compte');
  }
  if (stopsOperation || controller.requiresExplicitDisconnect) {
    return (icon: Icons.lock_open_outlined, label: 'Déconnecter');
  }
  final retrySession =
      controller.savedSessionVerificationPending &&
      !controller.savedSessionOffersSignIn &&
      !controller.canResumeOffline;
  return retrySession
      ? (icon: Icons.refresh, label: 'Réessayer')
      : (icon: Icons.power_settings_new, label: 'Connexion rapide');
}

// Abstract network geometry, never a map or a claim about a live endpoint.
// Keeping it static also respects reduced motion and widget-test settling.
class _TunnelIllustration extends StatelessWidget {
  const _TunnelIllustration({required this.icon, required this.statusColor});

  final IconData icon;
  final Color statusColor;

  @override
  Widget build(BuildContext context) => ExcludeSemantics(
    child: SizedBox(
      width: 240,
      height: 220,
      child: Stack(
        alignment: Alignment.center,
        children: [
          const Positioned.fill(
            child: CustomPaint(painter: _TunnelNetworkPainter()),
          ),
          Container(
            width: 96,
            height: 112,
            decoration: BoxDecoration(
              color: AppTheme.network,
              border: Border.all(color: AppTheme.ivory.withValues(alpha: 0.2)),
              borderRadius: BorderRadius.circular(12),
            ),
            child: Icon(icon, color: statusColor, size: 48),
          ),
        ],
      ),
    ),
  );
}

class _TunnelNetworkPainter extends CustomPainter {
  const _TunnelNetworkPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final line = Paint()
      ..color = AppTheme.ivory.withValues(alpha: 0.11)
      ..style = PaintingStyle.stroke
      ..strokeWidth = 1;
    final orbit = Rect.fromCenter(
      center: center,
      width: size.width * 0.89,
      height: size.height * 0.86,
    );
    canvas.drawOval(orbit, line);
    canvas.drawOval(orbit.deflate(25), line);
    final nodes = [
      Offset(size.width * 0.12, size.height * 0.27),
      Offset(size.width * 0.84, size.height * 0.18),
      Offset(size.width * 0.91, size.height * 0.69),
      Offset(size.width * 0.19, size.height * 0.83),
    ];
    for (final node in nodes) {
      canvas.drawLine(node, center, line);
      canvas.drawCircle(node, 9, Paint()..color = AppTheme.network);
      canvas.drawCircle(node, 9, line);
      canvas.drawCircle(
        node,
        3,
        Paint()..color = AppTheme.signal.withValues(alpha: 0.78),
      );
    }
    final crosshair = Paint()
      ..color = AppTheme.ivory.withValues(alpha: 0.2)
      ..strokeWidth = 1;
    for (final point in [
      Offset(size.width * 0.5, 8),
      Offset(size.width * 0.5, size.height - 8),
    ]) {
      canvas.drawLine(point.translate(-4, 0), point.translate(4, 0), crosshair);
      canvas.drawLine(point.translate(0, -4), point.translate(0, 4), crosshair);
    }
  }

  @override
  bool shouldRepaint(_TunnelNetworkPainter oldDelegate) => false;
}

class _ConnectionSummary extends StatefulWidget {
  const _ConnectionSummary({required this.controller, required this.enabled});

  final AppController controller;
  final bool enabled;

  @override
  State<_ConnectionSummary> createState() => _ConnectionSummaryState();
}

class _ConnectionSummaryState extends State<_ConnectionSummary> {
  Timer? _timer;
  // Nobody reads these figures while the window is hidden or minimized, and
  // each reading wakes the service up.
  late final AppLifecycleListener _visibility;
  // Counters read for the connection that started at [_trafficSession]. A
  // tunnel found already running when the window opened has no known start:
  // its counters are still the engine's own, so they are shown as well.
  TrafficStatistics? _traffic;
  DateTime? _trafficSession;
  bool _trafficRead = false;
  bool _trafficReading = false;

  @override
  void initState() {
    super.initState();
    _visibility = AppLifecycleListener(
      onHide: () => _timer?.cancel(),
      onShow: () {
        _startTimer();
        _update();
        unawaited(_refreshTraffic());
      },
    );
    final state = WidgetsBinding.instance.lifecycleState;
    if (state != AppLifecycleState.hidden &&
        state != AppLifecycleState.paused) {
      _startTimer();
    }
  }

  void _startTimer() {
    _timer?.cancel();
    _timer = Timer.periodic(const Duration(seconds: 1), (timer) {
      if (!mounted) return;
      _update();
      // Counters are read every 2 seconds, only while this page shows a
      // connected tunnel.
      if (timer.tick.isOdd) unawaited(_refreshTraffic());
    });
  }

  void _update() {
    if (widget.controller.vpnStatus != VpnStatus.connected) {
      _trafficRead = false;
    }
    if (widget.controller.connectedAt != null) setState(() {});
  }

  Future<void> _refreshTraffic() async {
    final controller = widget.controller;
    final session = controller.connectedAt;
    if (_trafficReading || controller.vpnStatus != VpnStatus.connected) {
      return;
    }
    _trafficReading = true;
    try {
      final traffic = await controller.trafficStatistics();
      if (!mounted ||
          controller.connectedAt != session ||
          controller.vpnStatus != VpnStatus.connected) {
        return;
      }
      setState(() {
        _traffic = traffic;
        _trafficSession = session;
        _trafficRead = true;
      });
    } finally {
      _trafficReading = false;
    }
  }

  @override
  void dispose() {
    _visibility.dispose();
    _timer?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final controller = widget.controller;
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final connected = controller.vpnStatus == VpnStatus.connected;
    final location = connected
        ? controller.tunnelLocation
        : controller.selectedLocation;
    final protocol = connected
        ? controller.activeProtocol ?? controller.vpnProtocol
        : controller.vpnProtocol;
    // With no attempt under way, the choice is shown. After a failure,
    // `vpnProtocol` is only the last step tried, or the default restored by
    // a change of preference. Blocked traffic is such a failure with the
    // kill switch holding: no tunnel is up to name either.
    final showAutomatic =
        (controller.vpnStatus == VpnStatus.disconnected ||
            controller.vpnStatus == VpnStatus.error ||
            controller.vpnStatus == VpnStatus.blocked) &&
        controller.protocolPreference == VpnProtocolPreference.automatic;
    final traffic =
        connected && _trafficRead && _trafficSession == controller.connectedAt
        ? _traffic
        : null;
    final locationInfo = Row(
      children: [
        Container(
          width: 52,
          height: 52,
          alignment: Alignment.center,
          decoration: BoxDecoration(
            color: colors.surfaceContainerHighest.withValues(alpha: 0.42),
            border: Border.all(color: theme.dividerColor),
            borderRadius: BorderRadius.circular(8),
          ),
          child: location != null
              ? _CountryFlag(
                  countryCode: location.countryCode,
                  width: 34,
                  height: 23,
                )
              : Icon(
                  Icons.location_on_outlined,
                  color: colors.onSurfaceVariant,
                ),
        ),
        const SizedBox(width: 14),
        Expanded(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                context.tr('Emplacement sélectionné'),
                style: theme.textTheme.labelMedium?.copyWith(
                  color: colors.onSurfaceVariant,
                ),
              ),
              const SizedBox(height: 5),
              Text(
                location?.displayName ??
                    context.tr(
                      connected
                          ? 'Emplacement du tunnel non confirmé'
                          : 'Aucun emplacement disponible',
                    ),
                style: theme.textTheme.titleMedium?.copyWith(
                  fontWeight: FontWeight.w700,
                  fontSize: 19,
                  letterSpacing: AppTheme.tracking(context, -0.25),
                ),
              ),
            ],
          ),
        ),
      ],
    );
    final chooseLocation = OutlinedButton.icon(
      key: const ValueKey('connection-location-action'),
      onPressed: widget.enabled
          ? () => controller.selectSection(AppSection.locations)
          : null,
      icon: const Icon(Icons.swap_horiz, size: 19),
      label: Text(
        context.tr('Choisir un emplacement'),
        textAlign: TextAlign.center,
      ),
    );
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 20),
          child: LayoutBuilder(
            builder: (context, constraints) {
              final textScale = MediaQuery.textScalerOf(context).scale(14) / 14;
              final wide = constraints.maxWidth >= 620 * math.max(1, textScale);
              return wide
                  ? Row(
                      children: [
                        Expanded(child: locationInfo),
                        const SizedBox(width: 24),
                        SizedBox(width: 236, child: chooseLocation),
                      ],
                    )
                  : Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        locationInfo,
                        const SizedBox(height: 16),
                        chooseLocation,
                      ],
                    );
            },
          ),
        ),
        Container(
          padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 14),
          decoration: BoxDecoration(
            color: colors.surfaceContainerHighest.withValues(alpha: 0.22),
            border: Border(top: BorderSide(color: theme.dividerColor)),
          ),
          child: Wrap(
            spacing: 28,
            runSpacing: 10,
            children: [
              _ConnectionDetail(
                icon: Icons.vpn_key_outlined,
                label: context.tr('Protocole VPN'),
                value: showAutomatic
                    ? context.tr('Automatique')
                    : switch (protocol) {
                        VpnProtocol.wireGuard => 'WireGuard',
                        VpnProtocol.openVpn => 'OpenVPN',
                        VpnProtocol.amneziaWg => 'AmneziaWG',
                        VpnProtocol.stealth => context.tr('Furtif'),
                      },
              ),
              if (connected && controller.connectedAt != null)
                _ConnectionDetail(
                  icon: Icons.schedule_outlined,
                  label: context.tr('Durée de connexion'),
                  value: _formatDuration(controller.connectedDuration),
                ),
              if (traffic != null) ...[
                _ConnectionDetail(
                  key: const ValueKey('connection-traffic-received'),
                  icon: Icons.arrow_downward_rounded,
                  label: context.tr('Reçu'),
                  value: formatByteCount(
                    traffic.received,
                    Localizations.localeOf(context),
                    context.tr,
                  ),
                ),
                _ConnectionDetail(
                  key: const ValueKey('connection-traffic-sent'),
                  icon: Icons.arrow_upward_rounded,
                  label: context.tr('Envoyé'),
                  value: formatByteCount(
                    traffic.sent,
                    Localizations.localeOf(context),
                    context.tr,
                  ),
                ),
              ],
            ],
          ),
        ),
      ],
    );
  }
}

class _ConnectionDetail extends StatelessWidget {
  const _ConnectionDetail({
    super.key,
    required this.icon,
    required this.label,
    required this.value,
  });

  final IconData icon;
  final String label;
  final String value;

  @override
  Widget build(BuildContext context) => Row(
    mainAxisSize: MainAxisSize.min,
    children: [
      Icon(
        icon,
        size: 17,
        color: Theme.of(context).colorScheme.onSurfaceVariant,
      ),
      const SizedBox(width: 8),
      Flexible(
        child: Text(
          context
              .tr('{label} : {value}')
              .replaceAll('{label}', label)
              .replaceAll('{value}', value),
          style: Theme.of(context).textTheme.bodySmall
              ?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant),
        ),
      ),
    ],
  );
}

/// Offered while another Windows account's VPN runtime holds this PC:
/// an administrator can release it, which disconnects that account's VPN
/// and removes its kill switch.
class _AdministratorReleaseCard extends StatefulWidget {
  const _AdministratorReleaseCard({required this.controller});

  final AppController controller;

  @override
  State<_AdministratorReleaseCard> createState() =>
      _AdministratorReleaseCardState();
}

class _AdministratorReleaseCardState extends State<_AdministratorReleaseCard> {
  bool _running = false;

  Future<void> _release() async {
    setState(() => _running = true);
    RuntimeReleaseStatus status;
    try {
      status = await widget.controller.releaseRuntimeAsAdministrator();
    } catch (_) {
      status = RuntimeReleaseStatus.failed;
    }
    if (!mounted) return;
    setState(() => _running = false);
    final message = switch (status) {
      RuntimeReleaseStatus.released =>
        'Le VPN de l’autre compte Windows a été libéré.',
      RuntimeReleaseStatus.cancelled =>
        'La demande d’administrateur a été annulée. Rien n’a été modifié.',
      RuntimeReleaseStatus.refused => 'Ces identifiants ne sont pas ceux d’un administrateur de ce PC. Rien n’a été modifié.',
      RuntimeReleaseStatus.unsupported =>
        'La libération par un administrateur n’est pas disponible ici.',
      RuntimeReleaseStatus.failed => 'Le service VPN n’a pas pu libérer le VPN de l’autre compte. Réessayez.',
    };
    showNotice(
      context,
      message,
      lasting: status != RuntimeReleaseStatus.released,
    );
  }

  @override
  Widget build(BuildContext context) => KeyedSubtree(
    key: const ValueKey('administrator-release'),
    child: _NoticeCard(
      icon: Icons.admin_panel_settings_outlined,
      title: 'Action requise',
      message: 'Un administrateur de ce PC peut libérer le VPN laissé actif par un autre compte Windows. Cela déconnecte le VPN de cet autre compte et retire son kill switch.',
      actionLabel: 'Libérer en tant qu’administrateur',
      onAction: _running ? null : _release,
    ),
  );
}
