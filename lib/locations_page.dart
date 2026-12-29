// SPDX-License-Identifier: MPL-2.0
part of 'app_shell.dart';

class _LocationsPage extends StatefulWidget {
  const _LocationsPage({
    super.key,
    required this.controller,
    required this.searchRequest,
    required this.onChooseProtocol,
  });

  final AppController controller;
  final Object? searchRequest;
  final VoidCallback onChooseProtocol;

  @override
  State<_LocationsPage> createState() => _LocationsPageState();
}

/// One list filter at a time; a server can still match several of them.
enum _LocationFilter { all, favorites, p2p }

typedef _DirectoryView = ({
  List<CountryLocationGroup> countries,
  CountryLocationGroup? country,
  CityLocationGroup? city,
  bool searching,
  bool filtering,
  List<Location> matches,
});

class _LocationsPageState extends State<_LocationsPage> {
  final _searchController = TextEditingController();
  final _searchFocus = FocusNode();
  Object? _handledSearchRequest;
  final _scrollController = ScrollController();
  String _query = '';
  _LocationFilter _filter = _LocationFilter.all;
  String? _countryCode;
  String? _city;

  List<Location> get _offeredLocations {
    final controller = widget.controller;
    if (controller.apiReachable) return controller.orderedLocations;
    // A previous catalogue may still be in memory. Only the selected
    // activation can be reused without contacting the service.
    final cached = controller.selectedLocation;
    return cached != null && controller.canResumeOffline ? [cached] : const [];
  }

  @override
  void didUpdateWidget(covariant _LocationsPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    // A refreshed catalogue may remove the last available server in a city
    // or country. Return to the closest remaining level, never a stale row.
    final country = buildLocationDirectory(_offeredLocations)
        .where((group) => group.countryCode == _countryCode)
        .firstOrNull;
    if (country == null) {
      _countryCode = null;
      _city = null;
    } else if (!country.cities.any((group) => _cityKey(group) == _city)) {
      _city = null;
    }
  }

  @override
  void dispose() {
    _searchController.dispose();
    _searchFocus.dispose();
    _scrollController.dispose();
    super.dispose();
  }

  String _cityKey(CityLocationGroup city) => city.city.toLowerCase();

  void _navigate({String? countryCode, String? city}) {
    setState(() {
      _countryCode = countryCode;
      _city = city;
    });
    _scrollToTop();
  }

  void _scrollToTop() {
    if (_scrollController.hasClients) _scrollController.jumpTo(0);
  }

  void _focusSearchIfRequested() {
    final request = widget.searchRequest;
    if (request == null || request == _handledSearchRequest) return;
    _handledSearchRequest = request;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted ||
          widget.controller.section != AppSection.locations ||
          request != widget.searchRequest) {
        return;
      }
      _scrollToTop();
      _searchFocus.requestFocus();
      _searchController.selection = TextSelection(
        baseOffset: 0,
        extentOffset: _searchController.text.length,
      );
    });
  }

  /// How well [location] answers the search: lower is better, null is no.
  int? _searchRank(AppStrings strings, Location location, String query) {
    final ranks = [
      ?matchRank(foldText(location.displayName), query),
      ?matchRank(foldText(location.city), query),
      ?strings.countryRank(location.countryCode, query),
    ]..sort();
    return ranks.firstOrNull;
  }

  static List<T> _sorted<T>(Iterable<T> items, String Function(T) keyOf) {
    final keys = {for (final item in items) item: keyOf(item)};
    return keys.keys.toList()..sort((a, b) => keys[a]!.compareTo(keys[b]!));
  }

  Location? _candidate(List<Location> locations) =>
      widget.controller.preferredLocation(locations);

  String _unavailableReason(List<Location> locations) =>
      context.tr('Aucun serveur compatible avec le protocole choisi.');

  VoidCallback? _select(Location? location) =>
      location == null || widget.controller.isConnectionBusy
      ? null
      : () => unawaited(
          _requestLocationChange(context, widget.controller, location),
        );

  Widget _server(Location location, {String? cityTitle, Key? key}) {
    final controller = widget.controller;
    final candidate = _candidate([location]);
    return _LocationRow(
      key: key ?? ValueKey('location-server-${location.id}'),
      location: location,
      title: cityTitle,
      unavailableReason: candidate == null
          ? _unavailableReason([location])
          : null,
      selected: location.id == controller.selectedLocation?.id,
      favorite: controller.isFavoriteLocation(location),
      recent: controller.isRecentLocation(location),
      onTap: _select(candidate),
      onToggleFavorite: () => controller.toggleFavoriteLocation(location),
    );
  }

  Widget _group({
    required String keySuffix,
    required String name,
    required String countryCode,
    required List<Location> locations,
    required String count,
    required String openLabel,
    required String openTooltip,
    required VoidCallback onOpen,
  }) {
    final candidate = _candidate(locations);
    final selected =
        candidate != null &&
        candidate.id == widget.controller.selectedLocation?.id;
    return _LocationGroupRow(
      selectionKey: ValueKey('location-select-$keySuffix'),
      expansionKey: ValueKey('location-open-$keySuffix'),
      countryCode: countryCode,
      name: name,
      count: count,
      candidateLabel: candidate == null
          ? _unavailableReason(locations)
          : context
                .tr(selected ? 'Sélectionné : {server}' : 'Choisir : {server}')
                .replaceAll('{server}', candidate.displayName),
      selected: selected,
      p2pAllowed: candidate?.p2pAllowed ?? false,
      onSelect: _select(candidate),
      selectionLabel: context
          .tr('Sélectionner {name}')
          .replaceAll('{name}', name),
      openLabel: context.tr(openLabel),
      openTooltip: openTooltip,
      onOpen: onOpen,
    );
  }

  @override
  Widget build(BuildContext context) {
    final controller = widget.controller;
    final ordered = _offeredLocations;
    return _PageLayout(
      scrollController: _scrollController,
      title: 'Emplacements',
      notice: _notices(context),
      subtitle: controller.isLocationMigrationActive
          ? (controller.locationMigrationMessage ??
                'Changement de serveur en cours…')
          : controller.vpnStatus == VpnStatus.connected &&
                !controller.runtimeOwnedByAnotherUser
          ? 'Changer d’emplacement interrompra le VPN pendant la reconnexion.'
          : 'Choisissez un emplacement pour votre prochaine connexion.',
      action: SteadyFocus(
        builder: (node) => IconButton(
          focusNode: node,
          tooltip: context.tr('Actualiser les emplacements'),
          onPressed: controller.isLoadingLocations
              ? null
              : controller.reloadLocations,
          icon: const Icon(Icons.refresh),
        ),
      ),
      child: controller.isLoadingLocations
          ? const Center(
              child: Padding(
                padding: EdgeInsets.all(72),
                child: CircularProgressIndicator(),
              ),
            )
          : !controller.apiReachable && ordered.isEmpty
          ? _NoticeCard(
              icon: Icons.cloud_off_outlined,
              title: 'Service indisponible',
              message: 'La liste des emplacements ne peut pas être chargée pour le moment.',
              actionLabel: 'Réessayer',
              onAction: controller.reloadLocations,
              answer: controller.answers[Asked.locations],
            )
          : ordered.isEmpty && controller.locations.isEmpty
          ? _NoticeCard(
              icon: Icons.public_off_outlined,
              title: 'Aucun emplacement disponible',
              message:
                  'Revenez dans quelques instants ou contactez l’assistance.',
              answer: controller.answers[Asked.locations],
            )
          : ordered.isEmpty
          ? _noCompatibleLocation()
          : _directory(context, ordered),
    );
  }

  Widget _noCompatibleLocation() => _NoticeCard(
    icon: Icons.tune_outlined,
    title: 'Protocole VPN',
    message: widget.controller.noCompatibleLocationReason,
    actionLabel: 'Réglages',
    onAction: widget.onChooseProtocol,
    answer: widget.controller.answers[Asked.locations],
  );

  Widget? _notices(BuildContext context) {
    final controller = widget.controller;
    final choiceError = controller.locationChoiceError;
    final migrationError = controller.locationMigrationError;
    if (choiceError == null && migrationError == null) return null;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      spacing: 12,
      children: [
        if (choiceError != null)
          _NoticeCard(
            icon: Icons.error_outline,
            title: 'À vérifier',
            message: choiceError,
            answer: controller.answers[Asked.connection],
          ),
        if (migrationError != null)
          _NoticeCard(
            icon: Icons.info_outline,
            title: 'Changement de serveur',
            message: migrationError,
            // A refused change can leave the VPN down, which only the
            // connection page says otherwise.
            detail:
                controller.vpnStatus != VpnStatus.connected &&
                    controller.errorMessage != null &&
                    controller.errorMessage !=
                        controller.locationMigrationMessage &&
                    controller.errorMessage != migrationError &&
                    controller.errorMessage != choiceError
                ? context.tr(controller.shownErrorMessage!)
                : null,
            answer: controller.answers[Asked.connection],
          ),
      ],
    );
  }

  /// The filtered servers, or the chosen level of the country > city > server
  /// directory.
  _DirectoryView _view(AppStrings strings, List<Location> ordered) {
    final countries = _sorted(
      buildLocationDirectory(ordered),
      (group) => strings.sortKey(strings.countryName(group.countryCode)),
    );
    final country = countries
        .where((group) => group.countryCode == _countryCode)
        .firstOrNull;
    final city = country?.cities
        .where((group) => _cityKey(group) == _city)
        .firstOrNull;
    final query = foldText(_query).trim();
    final searching = query.isNotEmpty;
    final filtering = searching || _filter != _LocationFilter.all;
    return (
      countries: countries,
      country: country,
      city: city,
      searching: searching,
      filtering: filtering,
      matches: filtering ? _matches(strings, ordered, query) : const [],
    );
  }

  List<Location> _matches(
    AppStrings strings,
    List<Location> ordered,
    String query,
  ) {
    final controller = widget.controller;
    // The best answers first; equal ones keep the order of the list.
    final answers = <int, List<Location>>{};
    for (final location in ordered) {
      final listed = switch (_filter) {
        _LocationFilter.all => true,
        _LocationFilter.favorites => controller.isFavoriteLocation(location),
        _LocationFilter.p2p => location.p2pAllowed,
      };
      final rank = !listed
          ? null
          : query.isNotEmpty
          ? _searchRank(strings, location, query)
          : 0;
      if (rank != null) (answers[rank] ??= []).add(location);
    }
    return [
      for (final rank in answers.keys.toList()..sort()) ...answers[rank]!,
    ];
  }

  Widget _directory(BuildContext context, List<Location> ordered) {
    final controller = widget.controller;
    final view = _view(AppLocalizations.of(context).strings, ordered);
    final rows = _rows(context, view);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (controller.preferredLocation(ordered) == null) ...[
          _noCompatibleLocation(),
          const SizedBox(height: 12),
        ],
        _searchAndFilters(context, ordered),
        const SizedBox(height: 24),
        if (controller.locationSettingsError case final error?) ...[
          _NoticeCard(
            icon: Icons.error_outline,
            title: 'À vérifier',
            message: error,
            answer: controller.answers[Asked.locationSettings],
          ),
          const SizedBox(height: 12),
        ],
        if (!view.filtering)
          if (view.country case final country?) ...[
            _breadcrumb(context, country, view.city),
            const SizedBox(height: 12),
          ],
        _listHeading(context, view, ordered),
        const SizedBox(height: 12),
        if (rows.isEmpty)
          _NoticeCard(
            icon: Icons.search_off_outlined,
            title: 'Aucun emplacement trouvé',
            message: 'Essayez une autre ville, un autre pays ou un autre nom de serveur.',
            actionLabel: _filter == _LocationFilter.all ? null : 'Tous',
            onAction: _filter == _LocationFilter.all
                ? null
                : () {
                    setState(() => _filter = _LocationFilter.all);
                    _scrollToTop();
                  },
          )
        else
          _rowList(context, rows),
      ],
    );
  }

  Widget _searchAndFilters(BuildContext context, List<Location> ordered) {
    final scheme = Theme.of(context).colorScheme;
    final total = ordered.length;
    final favoriteCount = ordered
        .where(widget.controller.isFavoriteLocation)
        .length;
    final p2pCount = ordered.where((location) => location.p2pAllowed).length;
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: scheme.surface,
        border: Border.all(color: scheme.outlineVariant),
        borderRadius: BorderRadius.circular(12),
      ),
      child: Builder(
        builder: (context) {
          // Wait until the catalogue is displayed, even if it
          // was still loading when Ctrl+F was pressed.
          _focusSearchIfRequested();
          return Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              _searchField(context),
              const SizedBox(height: 12),
              _filters(
                context,
                total: total,
                favoriteCount: favoriteCount,
                p2pCount: p2pCount,
              ),
            ],
          );
        },
      ),
    );
  }

  Widget _searchField(BuildContext context) => TextField(
    key: const ValueKey('location-search'),
    controller: _searchController,
    focusNode: _searchFocus,
    onChanged: (value) {
      setState(() => _query = value);
      _scrollToTop();
    },
    decoration: InputDecoration(
      labelText: context.tr('Rechercher un emplacement'),
      hintText: context.tr('Ville, pays ou serveur'),
      prefixIcon: const Icon(Icons.search),
      suffixIcon: _query.isEmpty
          ? null
          : IconButton(
              tooltip: context.tr('Effacer la recherche'),
              onPressed: () {
                _searchController.clear();
                setState(() => _query = '');
                _scrollToTop();
              },
              icon: const Icon(Icons.close),
            ),
    ),
  );

  Widget _filters(
    BuildContext context, {
    required int total,
    required int favoriteCount,
    required int p2pCount,
  }) => _SettingsSegmentedControl<_LocationFilter>(
    segments: [
      ButtonSegment(
        value: _LocationFilter.all,
        icon: const Icon(Icons.public, size: 18),
        label: Text(
          '${context.tr('Tous')} · $total',
          key: const ValueKey('location-filter-all'),
        ),
      ),
      ButtonSegment(
        value: _LocationFilter.favorites,
        icon: const Icon(Icons.star_outline, size: 18),
        label: Text(
          '${context.tr('Favoris')} · $favoriteCount',
          key: const ValueKey('location-filter-favorites'),
        ),
      ),
      ButtonSegment(
        value: _LocationFilter.p2p,
        tooltip: context.tr('P2P autorisé'),
        icon: Icon(
          Icons.swap_vert,
          size: 18,
          color: AppTheme.premiumFor(context),
        ),
        label: Text(
          'P2P · $p2pCount',
          key: const ValueKey('location-filter-p2p'),
        ),
      ),
    ],
    selected: {_filter},
    showSelectedIcon: true,
    onSelectionChanged: (selection) {
      setState(() {
        _filter = selection.single;
        // A filter lists servers of every country, so
        // returning to Tous starts from all countries.
        _countryCode = null;
        _city = null;
      });
      _scrollToTop();
    },
  );

  Widget _breadcrumb(
    BuildContext context,
    CountryLocationGroup country,
    CityLocationGroup? city,
  ) => Wrap(
    spacing: 4,
    runSpacing: 4,
    crossAxisAlignment: WrapCrossAlignment.center,
    children: [
      TextButton.icon(
        key: const ValueKey('location-back-countries'),
        onPressed: () => _navigate(),
        // Icons.arrow_back mirrors itself in RTL
        // (matchTextDirection): never swap it by hand.
        icon: const Icon(Icons.arrow_back, size: 18),
        label: Text(context.tr('Tous les pays')),
      ),
      if (city != null)
        TextButton(
          key: const ValueKey('location-back-cities'),
          onPressed: () => _navigate(countryCode: country.countryCode),
          child: Text(_countryName(context, country.countryCode)),
        ),
      Text(
        city?.city ?? _countryName(context, country.countryCode),
        style: Theme.of(context).textTheme.titleMedium
            ?.copyWith(fontWeight: FontWeight.w700),
      ),
    ],
  );

  Widget _listHeading(
    BuildContext context,
    _DirectoryView view,
    List<Location> ordered,
  ) {
    final theme = Theme.of(context);
    final visibleLocations = view.filtering
        ? view.matches
        : view.city?.locations ?? view.country?.locations ?? ordered;
    return Padding(
      padding: const EdgeInsetsDirectional.only(start: 4, end: 4),
      child: Wrap(
        spacing: 16,
        runSpacing: 8,
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          Text(
            _listTitle(context, view),
            key: const ValueKey('location-list-title'),
            style: theme.textTheme.titleSmall?.copyWith(
              fontWeight: FontWeight.w700,
            ),
          ),
          Text(
            AppLocalizations.of(context).strings
                .serverCount(visibleLocations.length),
            style: theme.textTheme.bodySmall?.copyWith(
              color: theme.colorScheme.onSurfaceVariant,
            ),
          ),
        ],
      ),
    );
  }

  // The title names what the list shows: the chosen filter (a search with
  // Tous covers every country) or the current level of the country > city >
  // server directory.
  String _listTitle(BuildContext context, _DirectoryView view) {
    if (_filter == _LocationFilter.favorites) return context.tr('Favoris');
    if (_filter == _LocationFilter.p2p) return 'P2P';
    if (view.searching) return context.tr('Tous les pays');
    if (view.city case final city?) {
      return context.tr('Serveurs à {name}').replaceAll('{name}', city.city);
    }
    return context.tr(view.country != null ? 'Villes' : 'Tous les pays');
  }

  List<Widget> _rows(BuildContext context, _DirectoryView view) {
    if (view.filtering) {
      return view.matches.map((location) => _server(location)).toList();
    }
    if (view.city case final city?) {
      return city.locations.map((location) => _server(location)).toList();
    }
    if (view.country case final country?) {
      final strings = AppLocalizations.of(context).strings;
      return _sorted(
        country.cities,
        (group) => strings.sortKey(group.city),
      ).map((group) => _cityRow(context, country, group)).toList();
    }
    return view.countries.map((group) => _countryRow(context, group)).toList();
  }

  Widget _cityRow(
    BuildContext context,
    CountryLocationGroup country,
    CityLocationGroup group,
  ) {
    final keySuffix = 'city-${country.countryCode}-${_cityKey(group)}';
    if (group.locations.length == 1) {
      return _server(
        group.locations.single,
        cityTitle: group.city,
        key: ValueKey('location-select-$keySuffix'),
      );
    }
    return _group(
      keySuffix: keySuffix,
      name: group.city,
      countryCode: country.countryCode,
      locations: group.locations,
      count: AppLocalizations.of(context).strings
          .serverCount(group.locations.length),
      openLabel: 'Serveurs',
      openTooltip: context
          .tr('Serveurs à {name}')
          .replaceAll('{name}', group.city),
      onOpen: () =>
          _navigate(countryCode: country.countryCode, city: _cityKey(group)),
    );
  }

  Widget _countryRow(BuildContext context, CountryLocationGroup group) {
    final name = _countryName(context, group.countryCode);
    return _group(
      keySuffix: 'country-${group.countryCode}',
      name: name,
      countryCode: group.countryCode,
      locations: group.locations,
      count:
          '${AppLocalizations.of(context).strings.cityCount(group.cities.length)} · ${AppLocalizations.of(context).strings.serverCount(group.locations.length)}',
      openLabel: 'Villes',
      openTooltip: context.tr('Villes de {name}').replaceAll('{name}', name),
      onOpen: () => _navigate(countryCode: group.countryCode),
    );
  }

  Widget _rowList(BuildContext context, List<Widget> rows) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      decoration: BoxDecoration(
        color: scheme.surface,
        border: Border.all(color: scheme.outlineVariant),
        borderRadius: BorderRadius.circular(10),
      ),
      clipBehavior: Clip.antiAlias,
      child: ListView.separated(
        shrinkWrap: true,
        physics: const NeverScrollableScrollPhysics(),
        itemCount: rows.length,
        separatorBuilder: (_, _) => const Divider(height: 1),
        itemBuilder: (_, index) => rows[index],
      ),
    );
  }
}

/// Two independent controls: selecting never drills down, opening never
/// changes the selected server or starts a VPN operation.
class _LocationGroupRow extends StatelessWidget {
  const _LocationGroupRow({
    required this.selectionKey,
    required this.expansionKey,
    required this.countryCode,
    required this.name,
    required this.count,
    required this.candidateLabel,
    required this.selected,
    required this.p2pAllowed,
    required this.onSelect,
    required this.selectionLabel,
    required this.openLabel,
    required this.openTooltip,
    required this.onOpen,
  });

  final Key selectionKey;
  final Key expansionKey;
  final String countryCode;
  final String name;
  final String count;
  final String candidateLabel;
  final bool selected;

  /// Whether the server this row selects allows P2P traffic.
  final bool p2pAllowed;
  final VoidCallback? onSelect;
  final String selectionLabel;
  final String openLabel;
  final String openTooltip;
  final VoidCallback onOpen;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    return LayoutBuilder(
      builder: (context, constraints) {
        final compact =
            constraints.maxWidth < 600 ||
            MediaQuery.textScalerOf(context).scale(14) > 18;
        final countLabel = Text(
          count,
          style: theme.textTheme.bodySmall?.copyWith(
            color: scheme.onSurfaceVariant,
          ),
        );
        // The badge follows the last word when a long name wraps.
        final nameLabel = Text.rich(
          TextSpan(
            text: name,
            children: [
              if (p2pAllowed)
                const WidgetSpan(
                  alignment: PlaceholderAlignment.middle,
                  child: Padding(
                    padding: EdgeInsetsDirectional.only(start: 8),
                    child: _P2pBadge(),
                  ),
                ),
            ],
          ),
          style: theme.textTheme.titleMedium?.copyWith(
            fontWeight: FontWeight.w700,
          ),
        );
        return IntrinsicHeight(
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Expanded(
                child: Semantics(
                  button: true,
                  enabled: onSelect != null,
                  selected: selected,
                  label:
                      '$selectionLabel, $candidateLabel${p2pAllowed ? ', ${context.tr('P2P autorisé')}' : ''}, $count',
                  child: Material(
                    color: selected
                        ? scheme.primaryContainer
                        : Colors.transparent,
                    child: DecoratedBox(
                      decoration: BoxDecoration(
                        border: BorderDirectional(
                          start: BorderSide(
                            color: selected
                                ? AppTheme.signal
                                : Colors.transparent,
                            width: 3,
                          ),
                        ),
                      ),
                      child: InkWell(
                        key: selectionKey,
                        onTap: onSelect,
                        // Only these texts, which the label already says:
                        // Windows announces a row by the focus it reports.
                        child: ExcludeSemantics(
                          child: Padding(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 16,
                              vertical: 16,
                            ),
                            child: Row(
                              children: [
                                FocusOutline(
                                  child: _CountryFlag(
                                    countryCode: countryCode,
                                    width: 36,
                                    height: 24,
                                  ),
                                ),
                                const SizedBox(width: 12),
                                Expanded(
                                  child: Column(
                                    mainAxisAlignment: MainAxisAlignment.center,
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    children: [
                                      if (compact) ...[
                                        nameLabel,
                                        const SizedBox(height: 4),
                                        countLabel,
                                      ] else
                                        Row(
                                          children: [
                                            Expanded(child: nameLabel),
                                            const SizedBox(width: 12),
                                            Flexible(child: countLabel),
                                          ],
                                        ),
                                      const SizedBox(height: 8),
                                      Text(
                                        candidateLabel,
                                        style: theme.textTheme.bodySmall
                                            ?.copyWith(
                                              color: scheme.onSurfaceVariant,
                                            ),
                                      ),
                                    ],
                                  ),
                                ),
                                const SizedBox(width: 8),
                                // The slot stays reserved so the count column
                                // lines up on selected and unselected rows.
                                if (selected)
                                  Icon(
                                    Icons.check_circle,
                                    size: 20,
                                    color: scheme.onPrimaryContainer,
                                  )
                                else
                                  const SizedBox(width: 20),
                              ],
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
              VerticalDivider(
                width: 1,
                thickness: 1,
                color: scheme.outlineVariant,
              ),
              if (compact)
                Padding(
                  padding: const EdgeInsets.all(8),
                  child: IconButton(
                    key: expansionKey,
                    tooltip: openTooltip,
                    onPressed: onOpen,
                    // Mirrored in RTL by matchTextDirection.
                    icon: const Icon(Icons.chevron_right, size: 20),
                  ),
                )
              else
                SizedBox(
                  width: 124,
                  child: Tooltip(
                    message: openTooltip,
                    child: TextButton(
                      key: expansionKey,
                      onPressed: onOpen,
                      style: TextButton.styleFrom(
                        minimumSize: const Size(48, 56),
                        padding: const EdgeInsets.all(12),
                        shape: const RoundedRectangleBorder(),
                      ),
                      child: Row(
                        mainAxisAlignment: MainAxisAlignment.center,
                        children: [
                          Flexible(
                            child: Text(openLabel, textAlign: TextAlign.center),
                          ),
                          const SizedBox(width: 4),
                          // Mirrored in RTL by matchTextDirection.
                          const Icon(Icons.chevron_right, size: 20),
                        ],
                      ),
                    ),
                  ),
                ),
            ],
          ),
        );
      },
    );
  }
}
