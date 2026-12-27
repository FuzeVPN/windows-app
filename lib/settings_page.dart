// SPDX-License-Identifier: MPL-2.0
part of 'app_shell.dart';

enum _SettingsCategory { general, connection, privacy, updates }

class _SettingsPage extends StatefulWidget {
  const _SettingsPage({
    super.key,
    required this.controller,
    required this.openProtocolSettings,
  });

  final AppController controller;
  final bool openProtocolSettings;

  @override
  State<_SettingsPage> createState() => _SettingsPageState();
}

class _SettingsPageState extends State<_SettingsPage> {
  late _SettingsCategory _category = widget.openProtocolSettings
      ? _SettingsCategory.connection
      : _SettingsCategory.general;
  final _panelsKey = GlobalKey();
  final _languageFieldKey = GlobalKey<FormFieldState<AppLanguage>>();
  bool _restoringLanguageSelection = false;
  late final AppLifecycleListener _lifecycle;
  AppController get controller => widget.controller;

  @override
  void initState() {
    super.initState();
    // Windows has its own switch for the startup apps: read it again on
    // opening this page and on coming back to the window.
    _lifecycle = AppLifecycleListener(
      onResume: () => unawaited(controller.refreshLaunchWithWindows()),
    );
    unawaited(controller.refreshLaunchWithWindows());
  }

  @override
  void dispose() {
    _lifecycle.dispose();
    super.dispose();
  }

  Future<void> _selectLanguage(AppLanguage? value) async {
    if (value == null || _restoringLanguageSelection) return;
    await controller.setLanguage(value);
    if (!mounted) return;
    final field = _languageFieldKey.currentState;
    if (field != null && field.value != controller.language) {
      // A failed save leaves the controller's persisted language unchanged.
      // didChange also invokes onChanged; restoring must not enqueue a retry.
      _restoringLanguageSelection = true;
      try {
        field.didChange(controller.language);
      } finally {
        _restoringLanguageSelection = false;
      }
    }
  }

  @override
  Widget build(BuildContext context) => SafeArea(
    child: LayoutBuilder(
      builder: (context, constraints) {
        final general = <Widget>[
          _SettingsPanel(
            icon: Icons.palette_outlined,
            title: 'Général',
            subtitle: 'Apparence, langue et intégration à Windows.',
            children: [
              Text(
                context.tr('Apparence'),
                style: Theme.of(context).textTheme.titleMedium,
              ),
              const SizedBox(height: 12),
              _SettingsSegmentedControl<ThemeMode>(
                segments: [
                  ButtonSegment(
                    value: ThemeMode.light,
                    icon: const Icon(Icons.light_mode_outlined),
                    label: Text(context.tr('Clair')),
                  ),
                  ButtonSegment(
                    value: ThemeMode.dark,
                    icon: const Icon(Icons.dark_mode_outlined),
                    label: Text(context.tr('Sombre')),
                  ),
                  ButtonSegment(
                    value: ThemeMode.system,
                    icon: const Icon(Icons.settings_brightness_outlined),
                    label: Text(context.tr('Système')),
                  ),
                ],
                selected: {controller.themeMode},
                onSelectionChanged: (value) => controller.setTheme(value.first),
              ),
              const SizedBox(height: 20),
              DropdownButtonFormField<AppLanguage>(
                key: _languageFieldKey,
                initialValue: controller.language,
                isExpanded: true,
                itemHeight: null,
                menuMaxHeight: 440,
                decoration: InputDecoration(
                  labelText: context.tr('Langue'),
                  prefixIcon: const Icon(Icons.language_outlined),
                ),
                items: AppLanguage.sortedValues
                    .map(
                      (value) => DropdownMenuItem(
                        value: value,
                        child: Row(
                          children: [
                            FocusOutline(
                              child: value == AppLanguage.system
                                  ? const Icon(
                                      Icons.language_outlined,
                                      size: 24,
                                    )
                                  : _CountryFlag(
                                      countryCode: value.flagCountryCode!,
                                      width: 24,
                                      height: 16,
                                    ),
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Text(
                                AppLocalizations.of(context).strings
                                    .languageName(value),
                                maxLines: 1,
                                overflow: TextOverflow.ellipsis,
                                textDirection: value == AppLanguage.system
                                    ? Directionality.of(context)
                                    : value.isRightToLeft
                                    ? TextDirection.rtl
                                    : TextDirection.ltr,
                              ),
                            ),
                          ],
                        ),
                      ),
                    )
                    .toList(growable: false),
                onChanged: _selectLanguage,
              ),
            ],
          ),
          _SettingsPanel(
            icon: Icons.window_outlined,
            title: 'Windows',
            subtitle: 'Démarrage et notifications.',
            edgeToEdge: true,
            children: [
              SwitchListTile(
                secondary: const Icon(Icons.power_settings_new_outlined),
                title: FocusOutline(
                  child: Text(context.tr('Lancer avec Windows')),
                ),
                subtitle: Text(
                  context.tr(
                    'Démarre discrètement près de l’horloge, sans ouvrir la fenêtre.',
                  ),
                ),
                value: controller.launchWithWindows,
                onChanged: controller.setLaunchWithWindows,
              ),
              if (controller.otherCopyLaunchesWithWindows)
                Padding(
                  padding: const EdgeInsets.fromLTRB(20, 4, 20, 12),
                  child: Text(
                    context.tr(
                      'Une autre copie de FuzeVPN se lance avec Windows. Activez cette option pour lancer celle-ci à la place.',
                    ),
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.onSurfaceVariant,
                    ),
                  ),
                ),
              if (controller.launchBlockedByWindows)
                Padding(
                  padding: const EdgeInsets.fromLTRB(20, 4, 20, 12),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      AnnouncedText(
                        context.tr(
                          'Windows bloque ce lancement. Pour l’autoriser, activez FuzeVPN dans les paramètres de Windows : Applications, puis Démarrage.',
                        ),
                        style: TextStyle(
                          color: Theme.of(context).colorScheme.error,
                        ),
                      ),
                      const SizedBox(height: 8),
                      OutlinedButton.icon(
                        key: const ValueKey('open-windows-startup-apps'),
                        onPressed: controller.openWindowsStartupApps,
                        icon: const Icon(Icons.open_in_new),
                        label: Text(
                          context.tr('Ouvrir les paramètres de Windows'),
                        ),
                      ),
                    ],
                  ),
                ),
              const Divider(height: 1),
              SwitchListTile(
                secondary: const Icon(Icons.notifications_none_outlined),
                title: FocusOutline(
                  child: Text(context.tr('Notifications Windows')),
                ),
                subtitle: Text(
                  context.tr(
                    'Affiche uniquement les connexions, interruptions inattendues et erreurs importantes.',
                  ),
                ),
                value: controller.windowsNotificationsEnabled,
                onChanged: controller.setWindowsNotifications,
              ),
              if (controller.settingsPageError case final error?)
                Padding(
                  padding: const EdgeInsets.all(20),
                  child: AnnouncedText(
                    context.tr(error),
                    answer: controller.answers[Asked.settings],
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
            ],
          ),
        ];

        final privacy = <Widget>[
          _SettingsPanel(
            icon: Icons.shield_outlined,
            title: 'Sécurité',
            subtitle: 'Protections appliquées à votre ordinateur.',
            edgeToEdge: true,
            children: [
              SwitchListTile(
                secondary: const Icon(Icons.shield_outlined),
                title: FocusOutline(child: Text(context.tr('Kill switch'))),
                subtitle: Text(
                  context.tr(
                    controller.splitTunnel.isActive
                        // AmneziaWG, which confines its attempts without the
                        // kill switch too, has no split tunnel.
                        ? 'Avec le tunnel fractionné, le kill switch bloque le trafic destiné au VPN pendant la connexion, la reconnexion et après une coupure. Le trafic laissé hors du VPN n’est pas bloqué, sauf après un plantage ou un redémarrage. Sans kill switch, rien n’est bloqué hors connexion.'
                        : 'Connecté, votre trafic reste toujours dans le tunnel. Le kill switch bloque aussi Internet pendant la connexion, la reconnexion, après une coupure, un plantage ou un redémarrage. Sans lui, Internet reste accessible hors connexion, sauf le temps qu’une connexion AmneziaWG s’établisse.',
                  ),
                ),
                value: controller.killSwitchEnabled,
                onChanged: controller.canChangeNetworkProtection
                    ? controller.setKillSwitch
                    : null,
              ),
              const Divider(height: 1),
              SwitchListTile(
                secondary: const Icon(Icons.dns_outlined),
                title: FocusOutline(child: Text(context.tr('Protection DNS'))),
                subtitle: Text(
                  context.tr(
                    'Connecté, le DNS hors du tunnel est toujours bloqué, que ce réglage soit activé ou non.',
                  ),
                ),
                value: controller.dnsProtectionEnabled,
                onChanged: controller.canChangeNetworkProtection
                    ? controller.setDnsProtection
                    : null,
              ),
              const Divider(height: 1),
              SwitchListTile(
                secondary: const Icon(Icons.public_outlined),
                title: FocusOutline(
                  child: Text(context.tr('Protection WebRTC')),
                ),
                subtitle: Text(
                  context.tr(
                    'Connecté, tout le trafic UDP et TCP hors du tunnel est bloqué, WebRTC compris, que ce réglage soit activé ou non.',
                  ),
                ),
                value: controller.webRtcProtectionEnabled,
                onChanged: controller.canChangeNetworkProtection
                    ? controller.setWebRtcProtection
                    : null,
              ),
              const Divider(height: 1),
              // The guarantees above stop where split tunneling sends
              // traffic outside the VPN (exclusions, or everything not
              // listed in inclusion mode), WebRTC included.
              Padding(
                key: const ValueKey('settings-split-tunnel-exception'),
                padding: const EdgeInsets.fromLTRB(20, 16, 20, 0),
                child: Text(
                  context.tr(
                    'Exception : le trafic que le tunnel fractionné fait passer hors du VPN utilise votre connexion habituelle, sans ces protections, WebRTC compris.',
                  ),
                  style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                  ),
                ),
              ),
              // Connected, everything outside the tunnel is blocked, the
              // local network included, unless split tunneling exempts it.
              Padding(
                key: const ValueKey('settings-local-network-note'),
                padding: const EdgeInsets.fromLTRB(20, 16, 20, 16),
                child: Text(
                  context.tr(
                    'Connecté, le réseau local (imprimantes, NAS, machines virtuelles) est injoignable. Pour y accéder, utilisez le tunnel fractionné en mode exclusion avec « Accès au réseau local ». Si une machine virtuelle ou un partage de connexion démarré pendant le VPN n’obtient pas d’adresse, reconnectez le VPN ou utilisez ce même réglage.',
                  ),
                  style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                  ),
                ),
              ),
              const Divider(height: 1),
              SwitchListTile(
                secondary: const Icon(Icons.block_outlined),
                title: FocusOutline(child: Text(context.tr('IPv4 uniquement'))),
                subtitle: Text(context.tr('Bloque l’IPv6 pendant le VPN.')),
                value: controller.ipv4OnlyEnabled,
                onChanged: controller.canChangeNetworkProtection
                    ? controller.setIpv4Only
                    : null,
              ),
              if (!controller.canChangeNetworkProtection)
                Padding(
                  padding: const EdgeInsets.all(20),
                  child: Text(
                    context.tr(
                      // Only that account can disconnect its VPN.
                      controller.runtimeOwnedByAnotherUser
                          ? otherSessionMessage
                          : controller.networkProtectionVerificationNotice ??
                                controller.killSwitchNotice ??
                                'Déconnectez le VPN pour modifier ces protections.',
                    ),
                  ),
                ),
              if (controller.securitySettingsError case final error?)
                Padding(
                  padding: const EdgeInsets.all(20),
                  child: AnnouncedText(
                    context.tr(error),
                    answer: controller.answers[Asked.security],
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
              const Divider(height: 1),
              _AdBlockerSwitch(controller: controller),
            ],
          ),
          _SplitTunnelPanel(controller: controller),
        ];

        final amneziaWgAvailable = controller.amneziaWgAvailable;
        final stealthAvailable = controller.stealthAvailable;
        final preference = controller.protocolPreference;
        // Stealth is always offered. AmneziaWG is offered where a server
        // and this build support it.
        final choiceAvailable =
            preference != VpnProtocolPreference.amneziaWg || amneziaWgAvailable;
        // What each choice is for, never how it works.
        final protocolDescription = switch (preference) {
          VpnProtocolPreference.automatic => 'Recommandé. FuzeVPN utilise la connexion la plus rapide et ne change de protocole que si votre réseau la bloque. Vous n’avez rien à régler.',
          VpnProtocolPreference.wireGuard => 'Le plus rapide. Connexion quasi instantanée et débits élevés, avec un chiffrement moderne : le bon choix au quotidien, pour le streaming et les jeux.',
          VpnProtocolPreference.openVpn => 'La valeur sûre. Un protocole éprouvé depuis plus de vingt ans, audité à plusieurs reprises et reconnu pour sa fiabilité.',
          VpnProtocolPreference.amneziaWg => 'Pour les réseaux qui bloquent WireGuard. À choisir seulement si la connexion échoue autrement : le tunnel fractionné n’y est pas disponible.',
          VpnProtocolPreference.stealth => 'En dernier recours, pour les réseaux qui bloquent tous les VPN. Plus lent que les autres protocoles : à utiliser seulement si aucun autre ne se connecte.',
        };
        final protocolNotice = switch (preference) {
          VpnProtocolPreference.amneziaWg
              when !amneziaWgAvailable &&
                  !(controller.isLoadingLocations &&
                      controller.locations.isEmpty) =>
            controller.noCompatibleLocationReason,
          VpnProtocolPreference.stealth
              when !stealthAvailable &&
                  !controller.stealthUpdateRequired &&
                  !controller.stealthUnverified =>
            'Le mode furtif est indisponible.',
          _ => null,
        };
        final connection = <Widget>[
          _SettingsPanel(
            icon: Icons.sync_outlined,
            title: 'Connexion',
            subtitle: 'Connexion et reconnexion automatiques.',
            edgeToEdge: true,
            children: [
              SwitchListTile(
                secondary: const Icon(Icons.login_outlined),
                title: FocusOutline(
                  child: Text(context.tr('Connexion au démarrage')),
                ),
                subtitle: Text(
                  context.tr(
                    'Se connecte automatiquement au dernier emplacement utilisé.',
                  ),
                ),
                value: controller.autoConnectOnLaunch,
                onChanged: controller.setAutoConnectOnLaunch,
              ),
              const Divider(height: 1),
              SwitchListTile(
                secondary: const Icon(Icons.sync_outlined),
                title: FocusOutline(
                  child: Text(context.tr('Reconnexion automatique')),
                ),
                subtitle: Text(
                  context.tr(
                    'Rétablit le VPN après une sortie de veille ou un changement de réseau.',
                  ),
                ),
                value: controller.automaticReconnectEnabled,
                onChanged: controller.setAutomaticReconnect,
              ),
              if (controller.settingsPageError case final error?)
                Padding(
                  padding: const EdgeInsets.all(20),
                  child: AnnouncedText(
                    context.tr(error),
                    answer: controller.answers[Asked.settings],
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
              if (controller.securitySettingsError case final error?)
                Padding(
                  padding: const EdgeInsets.all(20),
                  child: AnnouncedText(
                    context.tr(error),
                    answer: controller.answers[Asked.security],
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                ),
            ],
          ),
          _SettingsPanel(
            icon: Icons.tune_outlined,
            title: 'Protocole VPN',
            subtitle: 'Choisissez le moteur VPN utilisé.',
            children: [
              _SettingsSegmentedControl<VpnProtocolPreference>(
                segments: [
                  ButtonSegment(
                    value: VpnProtocolPreference.automatic,
                    label: Text(context.tr('Automatique')),
                  ),
                  const ButtonSegment(
                    value: VpnProtocolPreference.wireGuard,
                    label: Text('WireGuard'),
                  ),
                  const ButtonSegment(
                    value: VpnProtocolPreference.openVpn,
                    label: Text('OpenVPN'),
                  ),
                  if (amneziaWgAvailable)
                    const ButtonSegment(
                      value: VpnProtocolPreference.amneziaWg,
                      label: Text('AmneziaWG'),
                    ),
                  ButtonSegment(
                    value: VpnProtocolPreference.stealth,
                    label: Text(context.tr('Furtif')),
                  ),
                ],
                selected: {if (choiceAvailable) preference},
                onSelectionChanged: controller.canChangeNetworkProtection
                    ? (value) => controller.setProtocolPreference(value.first)
                    : null,
              ),
              if (!controller.canChangeNetworkProtection) ...[
                const SizedBox(height: 16),
                Text(
                  context.tr(
                    controller.runtimeOwnedByAnotherUser
                        ? otherSessionMessage
                        : controller.networkProtectionVerificationNotice ??
                              'Déconnectez-vous avant de modifier le protocole VPN.',
                  ),
                ),
              ],
              if (choiceAvailable) ...[
                const SizedBox(height: 16),
                Text(
                  context.tr(protocolDescription),
                  key: const ValueKey('protocol-description'),
                  style: TextStyle(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                  ),
                ),
              ],
              if (protocolNotice != null) ...[
                const SizedBox(height: 16),
                Text(
                  context.tr(protocolNotice),
                  key: const ValueKey('protocol-notice'),
                  style: TextStyle(
                    color: Theme.of(context).colorScheme.onSurfaceVariant,
                  ),
                ),
              ],
              if (controller.stealthUpdateRequired) ...[
                const SizedBox(height: 16),
                Text(context.tr(stealthUpdateRequiredMessage)),
                Align(
                  alignment: AlignmentDirectional.centerStart,
                  child: TextButton.icon(
                    key: const ValueKey('stealth-show-updates'),
                    onPressed: () => _showUpdatesDialog(context, controller),
                    icon: const Icon(Icons.system_update_alt),
                    label: Text(context.tr('Mises à jour')),
                  ),
                ),
              ],
            ],
          ),
        ];

        final panels = switch (_category) {
          _SettingsCategory.general => general,
          _SettingsCategory.connection => connection,
          _SettingsCategory.privacy => privacy,
          _SettingsCategory.updates => <Widget>[
            WindowsUpdatePanel(
              controller: controller.updates,
              networkBlocker: controller.updateNetworkBlocker,
              installationBlocker: controller.updateInstallationBlocker,
              installationError: controller.updateInstallationError,
              onInstall: controller.installPreparedUpdate,
            ),
          ],
        };
        final wide =
            constraints.maxWidth >= 960 &&
            MediaQuery.textScalerOf(context).scale(14) <= 18;
        // A chip keeps its label on one line, and fades what does not fit.
        final categoryWidth = MediaQuery.textScalerOf(context).scale(126);
        final compactCategories =
            constraints.maxWidth < 620 ||
            MediaQuery.textScalerOf(context).scale(14) > 18;
        String categoryLabel(_SettingsCategory category) =>
            context.tr(switch (category) {
              _SettingsCategory.general => 'Général',
              _SettingsCategory.connection => 'Connexion',
              _SettingsCategory.privacy => 'Sécurité',
              _SettingsCategory.updates => 'Mises à jour',
            });
        IconData categoryIcon(_SettingsCategory category) => switch (category) {
          _SettingsCategory.general => Icons.palette_outlined,
          _SettingsCategory.connection => Icons.sync_outlined,
          _SettingsCategory.privacy => Icons.shield_outlined,
          _SettingsCategory.updates => Icons.system_update_alt,
        };
        final panelList = Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            for (var index = 0; index < panels.length; index++) ...[
              if (index > 0) const SizedBox(height: 20),
              panels[index],
            ],
          ],
        );
        final scrollingPanels = KeyedSubtree(
          key: _panelsKey,
          child: SingleChildScrollView(
            key: ValueKey('settings-content-${_category.name}'),
            padding: const EdgeInsets.only(bottom: 24),
            child: panelList,
          ),
        );
        return Padding(
          padding: EdgeInsets.fromLTRB(
            constraints.maxWidth >= 760 ? 24 : 16,
            constraints.maxWidth >= 760 ? 24 : 16,
            constraints.maxWidth >= 760 ? 24 : 16,
            0,
          ),
          child: Align(
            alignment: Alignment.topCenter,
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 1040),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const _PageHeading(title: 'Réglages'),
                  const SizedBox(height: 20),
                  if (wide)
                    Expanded(
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          SizedBox(
                            width: categoryWidth + 82,
                            child: SingleChildScrollView(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.stretch,
                                children: [
                                  for (final category
                                      in _SettingsCategory.values)
                                    Padding(
                                      padding: const EdgeInsets.only(bottom: 4),
                                      child: ChoiceChip(
                                        key: ValueKey(
                                          'settings-category-${category.name}',
                                        ),
                                        avatar: Icon(
                                          categoryIcon(category),
                                          size: 18,
                                          color: _category == category
                                              ? Theme.of(context)
                                                    .colorScheme
                                                    .onSecondaryContainer
                                              : Theme.of(context)
                                                    .colorScheme
                                                    .primary,
                                        ),
                                        label: SizedBox(
                                          width: categoryWidth,
                                          child: Text(categoryLabel(category)),
                                        ),
                                        showCheckmark: false,
                                        // Focused, the theme's outline.
                                        side: WidgetStateBorderSide.fromMap({
                                          ~WidgetState.focused: BorderSide(
                                            color: _category == category
                                                ? Theme.of(context)
                                                      .colorScheme
                                                      .outlineVariant
                                                : Colors.transparent,
                                          ),
                                        }),
                                        shape: RoundedRectangleBorder(
                                          borderRadius: BorderRadius.circular(
                                            12,
                                          ),
                                        ),
                                        padding: const EdgeInsets.symmetric(
                                          horizontal: 12,
                                          vertical: 10,
                                        ),
                                        backgroundColor: Colors.transparent,
                                        selectedColor: Theme.of(context)
                                            .colorScheme
                                            .surface,
                                        selected: _category == category,
                                        onSelected: (selected) {
                                          if (selected) {
                                            setState(
                                              () => _category = category,
                                            );
                                          }
                                        },
                                      ),
                                    ),
                                ],
                              ),
                            ),
                          ),
                          const SizedBox(width: 32),
                          Expanded(child: scrollingPanels),
                        ],
                      ),
                    )
                  else ...[
                    if (compactCategories)
                      Semantics(
                        label: context.tr('Réglages'),
                        child: DropdownButtonFormField<_SettingsCategory>(
                          key: const ValueKey('settings-category-selector'),
                          initialValue: _category,
                          isExpanded: true,
                          itemHeight: null,
                          decoration: const InputDecoration(
                            prefixIcon: Icon(Icons.tune_outlined),
                          ),
                          items: [
                            for (final category in _SettingsCategory.values)
                              DropdownMenuItem(
                                value: category,
                                child: FocusOutline(
                                  child: Text(categoryLabel(category)),
                                ),
                              ),
                          ],
                          onChanged: (category) {
                            if (category != null) {
                              setState(() => _category = category);
                            }
                          },
                        ),
                      )
                    else
                      Wrap(
                        spacing: 8,
                        runSpacing: 8,
                        children: [
                          for (final category in _SettingsCategory.values)
                            ChoiceChip(
                              key: ValueKey(
                                'settings-category-${category.name}',
                              ),
                              // A category keeps its emblem when selected.
                              // Material 3 otherwise paints an animated check
                              // and selection scrim over this avatar.
                              showCheckmark: false,
                              avatar: Icon(
                                categoryIcon(category),
                                size: 18,
                                color: _category == category
                                    ? Theme.of(context)
                                          .colorScheme
                                          .onSecondaryContainer
                                    : Theme.of(context).colorScheme.primary,
                              ),
                              label: Text(categoryLabel(category)),
                              selected: _category == category,
                              onSelected: (selected) {
                                if (selected) {
                                  setState(() => _category = category);
                                }
                              },
                            ),
                        ],
                      ),
                    const SizedBox(height: 16),
                    Expanded(child: scrollingPanels),
                  ],
                ],
              ),
            ),
          ),
        );
      },
    ),
  );
}

class _SettingsPanel extends StatelessWidget {
  const _SettingsPanel({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.children,
    this.edgeToEdge = false,
  });

  final IconData icon;
  final String title;
  final String subtitle;
  final List<Widget> children;
  final bool edgeToEdge;

  @override
  Widget build(BuildContext context) => Card(
    clipBehavior: Clip.antiAlias,
    child: ListTileTheme(
      data: ListTileTheme.of(context).copyWith(
        contentPadding: const EdgeInsets.symmetric(horizontal: 22, vertical: 8),
        minVerticalPadding: 10,
        iconColor: Theme.of(context).colorScheme.onSurfaceVariant,
        titleTextStyle: Theme.of(context).textTheme.titleSmall,
        subtitleTextStyle: Theme.of(context).textTheme.bodyMedium
            ?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.all(22),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Container(
                  width: 40,
                  height: 40,
                  decoration: BoxDecoration(
                    color: AppTheme.signal.withValues(alpha: 0.18),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: Icon(icon, size: 20),
                ),
                const SizedBox(width: 14),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        context.tr(title),
                        style: Theme.of(context).textTheme.titleLarge,
                      ),
                      const SizedBox(height: 6),
                      Text(
                        context.tr(subtitle),
                        style: Theme.of(context).textTheme.bodyMedium?.copyWith(
                          color: Theme.of(context).colorScheme.onSurfaceVariant,
                          height: 1.4,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
          const Divider(height: 1),
          if (edgeToEdge)
            Padding(
              padding: const EdgeInsets.only(bottom: 4),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: children,
              ),
            )
          else
            Padding(
              padding: const EdgeInsets.all(22),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: children,
              ),
            ),
        ],
      ),
    ),
  );
}

class _SettingsSegmentedControl<T> extends StatelessWidget {
  const _SettingsSegmentedControl({
    required this.segments,
    required this.selected,
    required this.onSelectionChanged,
    this.showSelectedIcon = false,
  });

  final List<ButtonSegment<T>> segments;
  final Set<T> selected;
  final ValueChanged<Set<T>>? onSelectionChanged;

  /// Replaces the selected segment's icon with a check mark.
  final bool showSelectedIcon;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, constraints) {
      final painter = TextPainter(
        textDirection: Directionality.of(context),
        textScaler: MediaQuery.textScalerOf(context),
        maxLines: 1,
      );
      var segmentWidth = 0.0;
      for (final segment in segments) {
        final label = segment.label;
        painter.text = TextSpan(
          text: label is Text ? label.data ?? '' : '',
          style: Theme.of(context).textTheme.labelLarge,
        );
        painter.layout();
        segmentWidth = math.max(
          segmentWidth,
          painter.width + (segment.icon == null ? 0 : 32) + 40,
        );
      }
      painter.dispose();
      final vertical = constraints.maxWidth < segmentWidth * segments.length;
      final direction = Directionality.of(context);
      // Flutter stacks the choices of a right-to-left language from the last
      // one: only what each of them shows follows that direction then.
      final fromTheRight = vertical && direction == TextDirection.rtl;
      final control = SegmentedButton<T>(
        // Flutter caches the expansion mode on the render object. A vertical
        // control inside the scroll view must not keep horizontal expansion.
        key: ValueKey(vertical),
        emptySelectionAllowed: selected.isEmpty,
        showSelectedIcon: showSelectedIcon,
        direction: vertical ? Axis.vertical : Axis.horizontal,
        expandedInsets: vertical ? null : EdgeInsets.zero,
        // The default half circles, meant for one row, would turn stacked
        // choices into an oval that cuts the first and the last one.
        style: vertical
            ? const ButtonStyle(
                shape: WidgetStatePropertyAll(
                  RoundedRectangleBorder(
                    borderRadius: BorderRadius.all(Radius.circular(20)),
                  ),
                ),
              )
            : null,
        segments: [
          for (final segment in segments)
            ButtonSegment(
              value: segment.value,
              icon: segment.icon,
              tooltip: switch (segment.tooltip) {
                final tooltip? when fromTheRight => '\u2067$tooltip\u2069',
                final tooltip => tooltip,
              },
              // The rounded ends of the control would cut an outline along
              // the edges of the segment.
              label: Directionality(
                textDirection: direction,
                child: FocusOutline(
                  inset: 7,
                  radius: 100,
                  child: segment.label!,
                ),
              ),
            ),
        ],
        selected: selected,
        onSelectionChanged: onSelectionChanged,
      );
      if (!fromTheRight) return control;
      return Directionality(
        textDirection: TextDirection.ltr,
        child: TextButtonTheme(
          data: const TextButtonThemeData(
            style: ButtonStyle(iconAlignment: IconAlignment.end),
          ),
          child: control,
        ),
      );
    },
  );
}

/// The account's DNS ad blocker. Unlike the protections above it, the
/// servers apply it within seconds, so it stays editable while connected.
class _AdBlockerSwitch extends StatefulWidget {
  const _AdBlockerSwitch({required this.controller});

  final AppController controller;

  @override
  State<_AdBlockerSwitch> createState() => _AdBlockerSwitchState();
}

class _AdBlockerSwitchState extends State<_AdBlockerSwitch> {
  final _switchFocus = SteadyFocusNode();
  final _retryFocus = SteadyFocusNode();

  /// Keeps the button that was pressed until the new reading ends.
  bool _retrying = false;

  @override
  void initState() {
    super.initState();
    // Another device may have changed the choice: read it each time the
    // switch appears.
    _readAfterFrame();
  }

  @override
  void didUpdateWidget(covariant _AdBlockerSwitch oldWidget) {
    super.didUpdateWidget(oldWidget);
    final controller = widget.controller;
    // The account was verified, or signed in, while this page was open.
    if (controller.profile != null &&
        controller.dnsFilter == null &&
        controller.dnsFilterErrorMessage == null &&
        !controller.isLoadingDnsFilter) {
      _readAfterFrame();
    }
  }

  void _readAfterFrame() => WidgetsBinding.instance.addPostFrameCallback((_) {
    if (mounted) unawaited(widget.controller.refreshDnsFilter());
  });

  @override
  void dispose() {
    _switchFocus.dispose();
    _retryFocus.dispose();
    super.dispose();
  }

  Future<void> _retry() async {
    setState(() => _retrying = true);
    await widget.controller.retryDnsFilter();
    if (!mounted) return;
    setState(() => _retrying = false);
    if (!_retryFocus.hasFocus ||
        widget.controller.dnsFilterErrorMessage != null) {
      return;
    }
    // The button goes away: the focus goes to its switch, usable by then.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _switchFocus.requestFocus();
    });
  }

  @override
  Widget build(BuildContext context) {
    final controller = widget.controller;
    final settings = controller.dnsFilter;
    final busy = controller.isLoadingDnsFilter || controller.isSavingDnsFilter;
    final error = controller.dnsFilterErrorMessage;
    final note = controller.profile == null
        ? controller.savedSessionVerificationPending
              ? 'Votre compte est en cours de vérification.'
              : 'Connectez-vous à votre compte pour régler ce bloqueur.'
        : settings != null && !settings.available
        ? 'Le bloqueur de pub est momentanément indisponible. Votre choix est conservé.'
        : null;
    final muted = Theme.of(context).textTheme.bodyMedium
        ?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        SwitchListTile(
          key: const ValueKey('ad-blocker-enabled'),
          focusNode: _switchFocus,
          secondary: const Icon(Icons.block_outlined),
          title: FocusOutline(
            child: Text(context.tr('Bloquer la pub et le pistage')),
          ),
          subtitle: Text(
            context.tr(
              'Bloque les domaines de publicité et de pistage connus.',
            ),
          ),
          value: controller.adBlockingShown,
          onChanged: settings == null || busy ? null : controller.setAdBlocking,
        ),
        if (note != null)
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 4, 20, 16),
            child: Text(context.tr(note), style: muted),
          ),
        if (error != null || _retrying)
          Padding(
            padding: const EdgeInsets.fromLTRB(20, 4, 12, 12),
            child: Row(
              children: [
                Expanded(
                  child: error == null
                      ? const SizedBox.shrink()
                      : AnnouncedText(
                          context.tr(error),
                          answer: controller.answers[Asked.adBlocker],
                          style: TextStyle(
                            color: Theme.of(context).colorScheme.error,
                          ),
                        ),
                ),
                const SizedBox(width: 12),
                TextButton(
                  key: const ValueKey('ad-blocker-retry'),
                  focusNode: _retryFocus,
                  onPressed: busy ? null : _retry,
                  child: Text(context.tr('Réessayer')),
                ),
              ],
            ),
          ),
      ],
    );
  }
}

class _SplitTunnelPanel extends StatefulWidget {
  const _SplitTunnelPanel({required this.controller});

  final AppController controller;

  @override
  State<_SplitTunnelPanel> createState() => _SplitTunnelPanelState();
}

class _SplitTunnelPanelState extends State<_SplitTunnelPanel> {
  final _rangeController = TextEditingController();
  String? _rangeError;
  int? _rangeAnswer;
  String? _appError;
  int? _appAnswer;
  bool _picking = false;
  var _apps = SplitTunnelAppsAvailability.unknown;

  /// The entries shown, in order: the applications, then the addresses.
  late List<List<String>> _entries;
  final _landings = <String, FocusNode>{};

  AppController get _controller => widget.controller;

  static String _appEntry(SplitTunnelApp app) =>
      'split-tunnel-app-${app.path.toLowerCase()}';
  static String _rangeEntry(SplitTunnelRange range) =>
      'split-tunnel-range-${range.cidr}';
  static String _domainEntry(SplitTunnelDomain domain) =>
      'split-tunnel-domain-${domain.name}';

  List<List<String>> _shownEntries() {
    final settings = _controller.splitTunnel;
    return [
      settings.excludedApps.map(_appEntry).toList(),
      [
        ...settings.ranges.map(_rangeEntry),
        ...settings.domains.map(_domainEntry),
      ],
    ];
  }

  FocusNode _landing(String name) => _landings.putIfAbsent(name, FocusNode.new);

  /// What stands for the list at [index] once it is empty.
  FocusNode _emptyLanding(int index) => _landing('split-tunnel-empty-$index');

  @override
  void initState() {
    super.initState();
    _entries = _shownEntries();
    unawaited(_refreshAppsAvailability());
  }

  Future<void> _refreshAppsAvailability() async {
    final availability = await _controller.splitTunnelAppsAvailability();
    if (mounted) setState(() => _apps = availability);
  }

  @override
  void didUpdateWidget(covariant _SplitTunnelPanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    final before = _entries;
    _entries = _shownEntries();
    for (final (list, left) in _entries.indexed) {
      final removed = before[list].indexWhere(
        (entry) => !left.contains(entry) && _landing(entry).hasFocus,
      );
      if (removed < 0) continue;
      // To the entry that takes its place, never to its button: a second
      // press would remove that entry too.
      (left.isEmpty
              ? _emptyLanding(list)
              : _landing(left[math.min(removed, left.length - 1)]))
          .requestFocus();
    }
  }

  @override
  void dispose() {
    for (final node in _landings.values) {
      node.dispose();
    }
    _rangeController.dispose();
    super.dispose();
  }

  /// Unknown means not reported: the service still decides at connection.
  bool get _appsBlocked =>
      _apps.status != SplitTunnelAppsStatus.available &&
      _apps.status != SplitTunnelAppsStatus.unknown;

  Future<void> _addApp() async {
    if (_picking) return;
    final title = context.tr('Ajouter une application');
    setState(() => _picking = true);
    String? path;
    String? error;
    try {
      path = await _controller.pickSplitTunnelApplication(title: title);
    } on Exception {
      // PlatformException, or a channel without handler: the button must
      // come back either way.
      error = SplitTunnelApp.invalidError;
    }
    if (!mounted) return;
    final next = path == null
        ? null
        : _controller.splitTunnel.withAddedApp(
            path,
            error: (value) => error = value,
          );
    setState(() {
      _picking = false;
      _appError = error;
      _appAnswer = nextMoment();
    });
    if (next != null) unawaited(_controller.setSplitTunnel(next));
  }

  List<Widget> _appsSection(
    BuildContext context,
    SplitTunnelSettings settings,
    bool editable,
    TextStyle? muted,
  ) {
    final theme = Theme.of(context);
    final reason = switch (_apps.status) {
      SplitTunnelAppsStatus.portable =>
        'Indisponible dans la version portable : installez FuzeVPN pour exclure des applications.',
      SplitTunnelAppsStatus.conflict =>
        'Un autre logiciel utilise déjà le pilote nécessaire. Désinstallez-le pour exclure des applications.',
      SplitTunnelAppsStatus.restartRequired =>
        'Redémarrez Windows pour exclure à nouveau des applications.',
      SplitTunnelAppsStatus.notBundled =>
        'Composant manquant : réinstallez FuzeVPN pour exclure des applications.',
      SplitTunnelAppsStatus.available || SplitTunnelAppsStatus.unknown => null,
    };
    return [
      Padding(
        padding: const EdgeInsets.fromLTRB(22, 16, 22, 4),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            FocusLanding(
              node: _emptyLanding(0),
              child: Text(
                context.tr('Applications exclues'),
                style: theme.textTheme.titleSmall,
              ),
            ),
            const SizedBox(height: 6),
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Icon(
                  Icons.warning_amber_outlined,
                  size: 18,
                  color: theme.colorScheme.error,
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    '${context.tr('Ces applications contournent le VPN et le kill switch : leur trafic n’est pas protégé.')} '
                    '${context.tr('Les programmes qu’elles lancent, comme un navigateur ouvert depuis un lien, ne sont pas protégés non plus.')}',
                    style: muted,
                  ),
                ),
              ],
            ),
            if (reason != null) ...[
              const SizedBox(height: 8),
              Text(
                context.tr(reason),
                key: const ValueKey('split-tunnel-apps-unavailable'),
                style: muted?.copyWith(color: theme.colorScheme.error),
              ),
              for (final product in _apps.products)
                Padding(
                  padding: const EdgeInsets.only(top: 4),
                  child: Text('• $product', style: muted),
                ),
            ],
          ],
        ),
      ),
      for (final app in settings.excludedApps)
        FocusLanding(
          key: ValueKey(_appEntry(app)),
          node: _landing(_appEntry(app)),
          child: ListTile(
            leading: const Icon(Icons.apps_outlined),
            title: Text(app.fileName, textDirection: TextDirection.ltr),
            subtitle: Text(
              app.path,
              textDirection: TextDirection.ltr,
              overflow: TextOverflow.ellipsis,
            ),
            trailing: editable
                ? _RowAction(
                    action: 'Retirer',
                    // Two applications can have the same file name.
                    target: '${app.fileName}, ${app.path}',
                    icon: Icons.close,
                    onPressed: () {
                      setState(() => _appError = null);
                      _save(settings.withoutApp(app));
                    },
                  )
                : null,
          ),
        ),
      if (editable)
        Padding(
          padding: const EdgeInsets.fromLTRB(22, 8, 22, 12),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              OutlinedButton.icon(
                key: const ValueKey('split-tunnel-add-app'),
                onPressed: _appsBlocked || _picking ? null : _addApp,
                icon: const Icon(Icons.add),
                label: Text(context.tr('Ajouter une application')),
              ),
              if (_appError != null)
                Padding(
                  padding: const EdgeInsets.only(top: 8),
                  child: AnnouncedText(
                    context.tr(_appError!),
                    answer: _appAnswer,
                    style: muted?.copyWith(color: theme.colorScheme.error),
                  ),
                ),
            ],
          ),
        ),
    ];
  }

  /// A change made while another is being written starts from the settings
  /// before it and would undo it: that press is ignored.
  void _save(SplitTunnelSettings next) {
    if (_controller.isSavingNetworkProtection) return;
    unawaited(_controller.setSplitTunnel(next));
  }

  void _addEntry() {
    // The text stays in the field for the next press.
    if (_controller.isSavingNetworkProtection) return;
    String? error;
    final next = _controller.splitTunnel.withAddedEntry(
      _rangeController.text,
      error: (value) => error = value,
    );
    setState(() {
      _rangeError = error;
      _rangeAnswer = nextMoment();
    });
    if (next == null) return;
    _rangeController.clear();
    _save(next);
  }

  @override
  Widget build(BuildContext context) {
    final settings = _controller.splitTunnel;
    final editable = _controller.canChangeNetworkProtection;
    final exclude = settings.mode == SplitTunnelMode.exclude;
    final muted = Theme.of(context).textTheme.bodyMedium?.copyWith(
      color: Theme.of(context).colorScheme.onSurfaceVariant,
      height: 1.4,
    );
    return _SettingsPanel(
      icon: Icons.call_split_outlined,
      title: 'Tunnel fractionné',
      subtitle: 'Choisissez les adresses qui passent par le VPN ou en dehors.',
      edgeToEdge: true,
      children: [
        SwitchListTile(
          key: const ValueKey('split-tunnel-enabled'),
          secondary: const Icon(Icons.call_split_outlined),
          title: FocusOutline(
            child: Text(context.tr('Activer le tunnel fractionné')),
          ),
          subtitle: settings.enabled
              ? null
              : Text(context.tr('Désactivé, tout le trafic passe par le VPN.')),
          value: settings.enabled,
          onChanged: editable
              ? (value) => _save(settings.copyWith(enabled: value))
              : null,
        ),
        if (settings.enabled) ...[
          const Divider(height: 1),
          Padding(
            padding: const EdgeInsets.fromLTRB(22, 16, 22, 8),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                _SettingsSegmentedControl<SplitTunnelMode>(
                  segments: [
                    ButtonSegment(
                      value: SplitTunnelMode.exclude,
                      label: Text(context.tr('Exclure du VPN')),
                    ),
                    ButtonSegment(
                      value: SplitTunnelMode.include,
                      label: Text(context.tr('Seulement via le VPN')),
                    ),
                  ],
                  selected: {settings.mode},
                  onSelectionChanged: editable
                      ? (value) => _save(settings.copyWith(mode: value.first))
                      : null,
                ),
                const SizedBox(height: 12),
                Text(
                  context.tr(
                    exclude
                        ? 'Tout passe par le VPN, sauf les adresses de la liste.'
                        : 'Seules les adresses de la liste passent par le VPN. Le reste utilise votre connexion habituelle. Sans kill switch, les adresses de la liste peuvent sortir hors du VPN pendant une coupure ou une reconnexion. Si l’emplacement ne transporte pas l’IPv6, les plages IPv6 de la liste restent bloquées.',
                  ),
                  style: muted,
                ),
              ],
            ),
          ),
          if (exclude) ...[
            const Divider(height: 1),
            SwitchListTile(
              key: const ValueKey('split-tunnel-lan'),
              secondary: const Icon(Icons.lan_outlined),
              title: FocusOutline(
                child: Text(context.tr('Accès au réseau local')),
              ),
              subtitle: Text(
                context.tr(
                  'Imprimantes, NAS et appareils de la maison restent joignables hors du VPN.',
                ),
              ),
              value: settings.allowLocalNetwork,
              onChanged: editable
                  ? (value) =>
                        _save(settings.copyWith(allowLocalNetwork: value))
                  : null,
            ),
            const Divider(height: 1),
            ..._appsSection(context, settings, editable, muted),
          ],
          const Divider(height: 1),
          if (settings.ranges.isEmpty && settings.domains.isEmpty)
            Padding(
              padding: const EdgeInsets.fromLTRB(22, 16, 22, 4),
              child: FocusLanding(
                node: _emptyLanding(1),
                child: Text(
                  context.tr(
                    exclude ? 'Aucune adresse exclue pour l’instant.' : 'Ajoutez au moins une adresse : sinon, tout le trafic passe par le VPN.',
                  ),
                  style: muted,
                ),
              ),
            )
          else ...[
            for (final range in settings.ranges)
              FocusLanding(
                key: ValueKey(_rangeEntry(range)),
                node: _landing(_rangeEntry(range)),
                child: ListTile(
                  leading: const Icon(Icons.router_outlined),
                  title: Text(
                    range.toString(),
                    textDirection: TextDirection.ltr,
                  ),
                  // While locked, the list is shown without any edit control.
                  trailing: editable
                      ? _RowAction(
                          action: 'Retirer',
                          target: range.toString(),
                          icon: Icons.close,
                          onPressed: () => _save(settings.withoutRange(range)),
                        )
                      : null,
                ),
              ),
            for (final domain in settings.domains)
              FocusLanding(
                key: ValueKey(_domainEntry(domain)),
                node: _landing(_domainEntry(domain)),
                child: ListTile(
                  leading: const Icon(Icons.language_outlined),
                  title: Text(
                    domain.displayName,
                    textDirection: TextDirection.ltr,
                  ),
                  subtitle: Text(context.tr('Ce domaine et ses sous-domaines')),
                  trailing: editable
                      ? _RowAction(
                          action: 'Retirer',
                          target: domain.displayName,
                          icon: Icons.close,
                          onPressed: () =>
                              _save(settings.withoutDomain(domain)),
                        )
                      : null,
                ),
              ),
          ],
          if (editable)
            Padding(
              // Keeps the field, and its focus, when the list above changes.
              key: const ValueKey('split-tunnel-add-entry'),
              padding: const EdgeInsets.fromLTRB(22, 12, 22, 8),
              child: Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Expanded(
                    child: TextField(
                      key: const ValueKey('split-tunnel-range-field'),
                      controller: _rangeController,
                      textDirection: TextDirection.ltr,
                      decoration: InputDecoration(
                        labelText: context.tr(
                          'Adresse IP, plage CIDR ou domaine',
                        ),
                        hintText: '192.168.1.0/24, example.com',
                        error: _rangeError == null
                            ? null
                            : AnnouncedText(
                                context.tr(_rangeError!),
                                answer: _rangeAnswer,
                              ),
                      ),
                      // Enter adds the entry and keeps the focus here.
                      onEditingComplete: _rangeController.clearComposing,
                      onSubmitted: (_) => _addEntry(),
                    ),
                  ),
                  const SizedBox(width: 12),
                  Padding(
                    padding: const EdgeInsets.only(top: 6),
                    child: FilledButton.tonal(
                      key: const ValueKey('split-tunnel-add'),
                      onPressed: _addEntry,
                      child: Text(context.tr('Ajouter')),
                    ),
                  ),
                ],
              ),
            ),
          // Only routes send an included domain to the VPN: its addresses are
          // blocked outside the tunnel by the kill switch alone.
          if (!exclude &&
              settings.domains.isNotEmpty &&
              !_controller.killSwitchEnabled)
            Padding(
              key: const ValueKey('split-tunnel-open-domain-note'),
              padding: const EdgeInsets.fromLTRB(22, 8, 22, 0),
              child: Text(
                context.tr(
                  'Sans kill switch, certains programmes peuvent joindre les domaines de la liste hors du VPN, même quand il est connecté. Activez le kill switch pour l’empêcher.',
                ),
                style: muted,
              ),
            ),
          if (settings.domains.isNotEmpty)
            Padding(
              padding: const EdgeInsets.fromLTRB(22, 8, 22, 0),
              child: Text(
                context.tr(
                  'Les sites hébergés sur les mêmes adresses IP qu’un domaine de la liste suivent la même règle.',
                ),
                style: muted,
              ),
            ),
          // A domain never opens the local network by itself: its address
          // comes from the VPN's DNS.
          if (exclude &&
              settings.domains.isNotEmpty &&
              !settings.allowLocalNetwork)
            Padding(
              key: const ValueKey('split-tunnel-local-domain-note'),
              padding: const EdgeInsets.fromLTRB(22, 8, 22, 0),
              child: Text(
                context.tr(
                  'Si un domaine de la liste mène à un appareil de votre réseau local, activez « Accès au réseau local » pour le joindre.',
                ),
                style: muted,
              ),
            ),
          Padding(
            padding: const EdgeInsets.fromLTRB(22, 8, 22, 16),
            child: Text(
              context.tr(
                exclude
                    ? 'Quand le VPN est connecté, les requêtes DNS de Windows passent par le tunnel. Les applications exclues peuvent utiliser leur propre DNS hors du VPN. Avec le kill switch, ces exceptions restent actives si le VPN se coupe.'
                    : 'Quand le VPN est connecté, les requêtes DNS de Windows passent par le tunnel. Avec le kill switch, les adresses de la liste restent bloquées si le VPN se coupe.',
              ),
              style: muted,
            ),
          ),
        ],
        if (!editable)
          Padding(
            padding: const EdgeInsets.all(20),
            child: Text(
              context.tr(
                _controller.runtimeOwnedByAnotherUser
                    ? otherSessionMessage
                    : _controller.networkProtectionVerificationNotice ?? 'Déconnectez le VPN pour modifier le tunnel fractionné.',
              ),
            ),
          ),
        if (_controller.splitTunnelSettingsError case final error?)
          Padding(
            padding: const EdgeInsets.all(20),
            child: AnnouncedText(
              context.tr(error),
              answer: _controller.answers[Asked.splitTunnel],
              style: TextStyle(color: Theme.of(context).colorScheme.error),
            ),
          ),
      ],
    );
  }
}
