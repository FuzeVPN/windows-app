// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:typed_data';

import 'windows_idna.dart';

/// Which traffic the listed ranges select.
enum SplitTunnelMode {
  /// Everything uses the VPN except the listed ranges (and, optionally, the
  /// local network).
  exclude,

  /// Only the listed ranges use the VPN.
  include,
}

/// An IPv4 or IPv6 network prefix, normalized so that host bits are zero.
class SplitTunnelRange {
  const SplitTunnelRange._(this.bytes, this.length);

  /// 4 bytes for IPv4, 16 for IPv6, network byte order.
  final Uint8List bytes;
  final int length;

  bool get isIpv6 => bytes.length == 16;
  int get _bits => bytes.length * 8;

  /// Maximum number of ranges per list, matching the native boundary.
  static const maximumCount = 16;

  /// Error keys are French catalogue keys; callers translate them.
  static const invalidError =
      'Saisissez une adresse IP ou une plage CIDR valide.';
  static const reservedError =
      'Cette plage est réservée (boucle locale, multidiffusion ou adresse non routable).';
  static const duplicateError = 'Cette plage figure déjà dans la liste.';
  static const limitError = 'La liste est limitée à 16 plages.';

  /// Parses `address` or `address/length`, zeroing host bits. Returns null
  /// with [error] set to a catalogue key when the text cannot be used.
  static SplitTunnelRange? tryParse(
    String input, {
    void Function(String)? error,
  }) {
    final text = input.trim();
    final slash = text.indexOf('/');
    final addressText = slash < 0 ? text : text.substring(0, slash);
    final lengthText = slash < 0 ? null : text.substring(slash + 1);
    Uint8List? bytes;
    if (addressText.isNotEmpty &&
        !addressText.contains('%') &&
        RegExp(r'^[0-9A-Fa-f:.]+$').hasMatch(addressText)) {
      try {
        bytes = Uint8List.fromList(
          addressText.contains(':')
              ? Uri.parseIPv6Address(addressText)
              : Uri.parseIPv4Address(addressText),
        );
      } on FormatException {
        bytes = null;
      }
    }
    if (bytes == null) {
      error?.call(invalidError);
      return null;
    }
    final bits = bytes.length * 8;
    var length = bits;
    if (lengthText != null) {
      final parsed = RegExp(r'^\d{1,3}$').hasMatch(lengthText)
          ? int.parse(lengthText)
          : null;
      if (parsed == null || parsed > bits) {
        error?.call(invalidError);
        return null;
      }
      length = parsed;
    }
    for (var bit = length; bit < bits; bit++) {
      bytes[bit ~/ 8] &= ~(0x80 >> (bit % 8)) & 0xff;
    }
    final range = SplitTunnelRange._(bytes, length);
    if (length == 0 || _forbidden.any(range.overlaps)) {
      error?.call(reservedError);
      return null;
    }
    return range;
  }

  static final List<SplitTunnelRange> _forbidden = [
    for (final text in const [
      '0.0.0.0/8',
      '127.0.0.0/8',
      '224.0.0.0/4',
      '240.0.0.0/4',
      '::/128',
      '::1/128',
      '::ffff:0:0/96',
      'ff00::/8',
    ])
      _unchecked(text),
  ];

  static SplitTunnelRange _unchecked(String text) {
    final slash = text.indexOf('/');
    final address = text.substring(0, slash);
    return SplitTunnelRange._(
      Uint8List.fromList(
        address.contains(':')
            ? Uri.parseIPv6Address(address)
            : Uri.parseIPv4Address(address),
      ),
      int.parse(text.substring(slash + 1)),
    );
  }

  bool _bit(int index) => (bytes[index ~/ 8] >> (7 - index % 8)) & 1 == 1;

  bool contains(SplitTunnelRange other) {
    if (isIpv6 != other.isIpv6 || length > other.length) return false;
    for (var index = 0; index < length; index++) {
      if (_bit(index) != other._bit(index)) return false;
    }
    return true;
  }

  bool overlaps(SplitTunnelRange other) =>
      contains(other) || other.contains(this);

  /// Canonical text: dotted IPv4, RFC 5952 IPv6, `/length` omitted for hosts.
  @override
  String toString() {
    final address = isIpv6 ? _formatIpv6() : bytes.join('.');
    return length == _bits ? address : '$address/$length';
  }

  /// Always carries the prefix length, as the native boundary expects.
  String get cidr {
    final address = isIpv6 ? _formatIpv6() : bytes.join('.');
    return '$address/$length';
  }

  String _formatIpv6() {
    final groups = [
      for (var index = 0; index < 8; index++)
        (bytes[index * 2] << 8) | bytes[index * 2 + 1],
    ];
    var bestStart = -1;
    var bestLength = 0;
    for (var index = 0; index < 8;) {
      if (groups[index] != 0) {
        index++;
        continue;
      }
      var end = index;
      while (end < 8 && groups[end] == 0) {
        end++;
      }
      if (end - index > bestLength && end - index >= 2) {
        bestStart = index;
        bestLength = end - index;
      }
      index = end;
    }
    final buffer = StringBuffer();
    for (var index = 0; index < 8;) {
      if (index == bestStart) {
        buffer.write('::');
        index += bestLength;
        continue;
      }
      final text = buffer.toString();
      if (text.isNotEmpty && !text.endsWith(':')) buffer.write(':');
      buffer.write(groups[index].toRadixString(16));
      index++;
    }
    return buffer.toString();
  }

  @override
  bool operator ==(Object other) =>
      other is SplitTunnelRange &&
      other.length == length &&
      other.bytes.length == bytes.length &&
      _sameBytes(other.bytes, bytes);

  static bool _sameBytes(Uint8List left, Uint8List right) {
    for (var index = 0; index < left.length; index++) {
      if (left[index] != right[index]) return false;
    }
    return true;
  }

  @override
  int get hashCode => Object.hash(length, Object.hashAll(bytes));
}

/// A domain name; it always covers its subdomains. Kept in the canonical
/// ASCII form the native boundary accepts: lowercase, internationalized
/// labels as `xn--` A-labels, no trailing dot.
class SplitTunnelDomain {
  const SplitTunnelDomain._(this.name);

  final String name;

  /// Maximum number of domains per list, matching the native boundary.
  static const maximumCount = 16;

  /// The entry field accepts addresses, ranges and domains alike.
  static const invalidError =
      'Saisissez une adresse IP, une plage CIDR ou un nom de domaine valide.';
  static const reservedError =
      'Ce nom de domaine est réservé à un usage local.';
  static const duplicateError =
      'Ce domaine, ou un domaine parent, figure déjà dans la liste.';
  static const limitError = 'La liste est limitée à 16 domaines.';

  /// Names resolved locally or never on the Internet (RFC 6761, 6762, 7686,
  /// 8375): the native policy refuses them too.
  static const _reserved = ['localhost', 'local', 'invalid', 'arpa', 'onion'];

  /// Accepts a name, a `*.` wildcard or a pasted address such as
  /// `https://www.example.com:8443/page`. Returns null with [error] set to a
  /// catalogue key when the text is not a usable public name.
  static SplitTunnelDomain? tryParse(
    String input, {
    void Function(String)? error,
  }) {
    var text = input.trim();
    final scheme = text.indexOf('://');
    if (scheme >= 0) text = text.substring(scheme + 3);
    final end = text.indexOf(RegExp(r'[/?#]'));
    if (end >= 0) text = text.substring(0, end);
    final port = RegExp(r':\d{1,5}$').firstMatch(text);
    if (port != null) text = text.substring(0, port.start);
    // Ideographic and fullwidth full stops separate labels too (IDNA).
    text = text.replaceAll(RegExp('[。．｡]'), '.');
    if (text.startsWith('*.')) text = text.substring(2);
    if (text.endsWith('.')) text = text.substring(0, text.length - 1);
    final labels = <String>[];
    for (final label in text.split('.')) {
      // Let UTS #46 handle Unicode case mapping, including expansions.
      final ascii = WindowsIdna.canonical(label);
      if (ascii == null) {
        error?.call(invalidError);
        return null;
      }
      labels.add(ascii);
    }
    final name = labels.join('.');
    if (!_isCanonical(name)) {
      error?.call(invalidError);
      return null;
    }
    final domain = SplitTunnelDomain._(name);
    if (_reserved.any(
      (reserved) => SplitTunnelDomain._(reserved).covers(domain),
    )) {
      error?.call(reservedError);
      return null;
    }
    return domain;
  }

  static bool _isCanonical(String name) {
    if (name.isEmpty || name.length > 253) return false;
    final labels = name.split('.');
    if (labels.length < 2) return false;
    final label = RegExp(r'^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$');
    if (!labels.every(label.hasMatch)) return false;
    // A numeric top-level label would make an IPv4 literal look like a name.
    return !RegExp(r'^\d+$').hasMatch(labels.last);
  }

  /// This domain is [other] or one of its parents.
  bool covers(SplitTunnelDomain other) =>
      other.name == name || other.name.endsWith('.$name');

  /// Unicode form, for display only.
  String get displayName => [
    for (final label in name.split('.'))
      if (label.startsWith('xn--'))
        WindowsIdna.decode(label) ?? label
      else
        label,
  ].join('.');

  @override
  String toString() => name;

  @override
  bool operator ==(Object other) =>
      other is SplitTunnelDomain && other.name == name;

  @override
  int get hashCode => name.hashCode;
}

/// An application excluded from the tunnel (exclusion mode only): the
/// absolute path of its executable, as the Windows file picker returns it.
/// The VPN service checks it again, resolves it, and has the split tunnel
/// driver exempt every process started from it, and their children, from the
/// tunnel and the kill switch.
class SplitTunnelApp {
  const SplitTunnelApp._(this.path);

  final String path;

  /// Matching the native boundary (windows/runner/split_tunnel_apps.h).
  static const maximumCount = 16;
  static const maximumLength = 1024;

  /// Error keys are French catalogue keys; callers translate them.
  static const invalidError = 'Cette application ne peut pas être exclue.';
  static const duplicateError = 'Cette application figure déjà dans la liste.';
  static const limitError = 'La liste est limitée à 16 applications.';

  /// Executables whose exclusion would take Windows itself (its services,
  /// sessions and shell, which every started program inherits), the
  /// command-line shells and terminals (FuzeVPN can be started from them) or
  /// FuzeVPN out of the tunnel. The service refuses them too
  /// (split_tunnel_apps.h).
  static const _forbidden = {
    'svchost.exe',
    'services.exe',
    'lsass.exe',
    'csrss.exe',
    'wininit.exe',
    'winlogon.exe',
    'smss.exe',
    'explorer.exe',
    'cmd.exe',
    'powershell.exe',
    'powershell_ise.exe',
    'pwsh.exe',
    'windowsterminal.exe',
    'wt.exe',
    'openconsole.exe',
    'conhost.exe',
    'fuzevpn_windows.exe',
    'fuzevpn-service.exe',
    'fuzevpn-runtime.exe',
    'fuzevpn-tunnel.exe',
    'fuzevpn-amneziawg.exe',
    'fuzevpn-update.exe',
  };

  /// The executable's file name, as shown in the list.
  String get fileName => path.substring(path.lastIndexOf(r'\') + 1);

  /// Null with [error] set to a catalogue key unless [input] is a local
  /// absolute path ("C:\dir\app.exe") of an executable that may be excluded.
  static SplitTunnelApp? tryParse(
    String input, {
    void Function(String)? error,
  }) {
    SplitTunnelApp? reject() {
      error?.call(invalidError);
      return null;
    }

    final path = input;
    if (path.length < 8 || path.length > maximumLength) return reject();
    if (!RegExp(r'^[A-Za-z]:\\').hasMatch(path)) return reject();
    final components = path.substring(3).split(r'\');
    for (final component in components) {
      if (component.isEmpty ||
          component == '.' ||
          component == '..' ||
          component.endsWith('.') ||
          component.endsWith(' ') ||
          component.codeUnits.any((unit) => unit < 0x20) ||
          RegExp(r'[/:*?"<>|]').hasMatch(component)) {
        return reject();
      }
    }
    final name = components.last.toLowerCase();
    if (name.length <= 4 || !name.endsWith('.exe')) return reject();
    if (_forbidden.contains(name)) return reject();
    return SplitTunnelApp._(path);
  }

  /// Windows compares file names without regard to case.
  @override
  bool operator ==(Object other) =>
      other is SplitTunnelApp && other.path.toLowerCase() == path.toLowerCase();

  @override
  int get hashCode => path.toLowerCase().hashCode;

  @override
  String toString() => path;
}

/// User split-tunnel preferences. Disabled by default: nothing leaves the
/// tunnel until the user explicitly chooses it.
class SplitTunnelSettings {
  const SplitTunnelSettings({
    required this.enabled,
    required this.mode,
    required this.excludedRanges,
    required this.includedRanges,
    required this.allowLocalNetwork,
    this.excludedDomains = const [],
    this.includedDomains = const [],
    this.excludedApps = const [],
  });

  static const disabled = SplitTunnelSettings(
    enabled: false,
    mode: SplitTunnelMode.exclude,
    excludedRanges: [],
    includedRanges: [],
    allowLocalNetwork: false,
  );

  final bool enabled;
  final SplitTunnelMode mode;
  final List<SplitTunnelRange> excludedRanges;
  final List<SplitTunnelRange> includedRanges;
  final bool allowLocalNetwork;

  /// Resolved by the VPN service while connected; each covers its subdomains.
  final List<SplitTunnelDomain> excludedDomains;
  final List<SplitTunnelDomain> includedDomains;

  /// Applications that bypass the tunnel and the kill switch (exclusion
  /// mode only; the inclusion mode has no application list).
  final List<SplitTunnelApp> excludedApps;

  List<SplitTunnelRange> get ranges =>
      mode == SplitTunnelMode.exclude ? excludedRanges : includedRanges;

  List<SplitTunnelDomain> get domains =>
      mode == SplitTunnelMode.exclude ? excludedDomains : includedDomains;

  /// The mode the native engines actually apply. An inclusion list that is
  /// empty, or an exclusion with nothing excluded, changes no traffic.
  String get effectiveMode {
    if (!enabled) return 'off';
    return switch (mode) {
      SplitTunnelMode.exclude =>
        excludedRanges.isNotEmpty ||
                excludedDomains.isNotEmpty ||
                excludedApps.isNotEmpty ||
                allowLocalNetwork
            ? 'exclude'
            : 'off',
      SplitTunnelMode.include =>
        includedRanges.isNotEmpty || includedDomains.isNotEmpty
            ? 'include'
            : 'off',
    };
  }

  bool get isActive => effectiveMode != 'off';

  /// Arguments shared by both engines' prepare and connect calls. They must
  /// be identical for both calls: the native policy refuses to promote a
  /// prepared policy whose split settings differ. Empty when inactive, which
  /// the native boundary reads as "off". Domains and applications are sent
  /// only when listed.
  Map<String, Object> get channelArguments {
    final active = effectiveMode;
    if (active == 'off') return const {};
    return {
      'splitTunnelMode': active,
      'splitTunnelRoutes': [for (final range in ranges) range.cidr],
      if (domains.isNotEmpty)
        'splitTunnelDomains': [for (final domain in domains) domain.name],
      'splitTunnelLan': active == 'exclude' && allowLocalNetwork,
      if (active == 'exclude' && excludedApps.isNotEmpty)
        'splitTunnelApps': [for (final app in excludedApps) app.path],
    };
  }

  SplitTunnelSettings copyWith({
    bool? enabled,
    SplitTunnelMode? mode,
    List<SplitTunnelRange>? excludedRanges,
    List<SplitTunnelRange>? includedRanges,
    bool? allowLocalNetwork,
    List<SplitTunnelDomain>? excludedDomains,
    List<SplitTunnelDomain>? includedDomains,
    List<SplitTunnelApp>? excludedApps,
  }) => SplitTunnelSettings(
    enabled: enabled ?? this.enabled,
    mode: mode ?? this.mode,
    excludedRanges: excludedRanges ?? this.excludedRanges,
    includedRanges: includedRanges ?? this.includedRanges,
    allowLocalNetwork: allowLocalNetwork ?? this.allowLocalNetwork,
    excludedDomains: excludedDomains ?? this.excludedDomains,
    includedDomains: includedDomains ?? this.includedDomains,
    excludedApps: excludedApps ?? this.excludedApps,
  );

  /// Returns the settings with [path] excluded, or null with [error] set.
  SplitTunnelSettings? withAddedApp(
    String path, {
    required void Function(String) error,
  }) {
    final app = SplitTunnelApp.tryParse(path, error: error);
    if (app == null) return null;
    if (excludedApps.contains(app)) {
      error(SplitTunnelApp.duplicateError);
      return null;
    }
    if (excludedApps.length >= SplitTunnelApp.maximumCount) {
      error(SplitTunnelApp.limitError);
      return null;
    }
    return copyWith(excludedApps: List.unmodifiable([...excludedApps, app]));
  }

  SplitTunnelSettings withoutApp(SplitTunnelApp app) => copyWith(
    excludedApps: List.unmodifiable(excludedApps.where((item) => item != app)),
  );

  /// An address or range when the text looks like one, a domain otherwise.
  /// Returns the updated settings, or null with [error] set.
  SplitTunnelSettings? withAddedEntry(
    String input, {
    required void Function(String) error,
  }) {
    final text = input.trim();
    // An IPv6 address has two colons or more; a single one precedes a port, as
    // in `cafe.be:8443`.
    final address =
        RegExp(r'^[0-9./]+$').hasMatch(text) ||
        (':'.allMatches(text).length >= 2 &&
            !text.contains('://') &&
            RegExp(r'^[0-9A-Fa-f:./%]+$').hasMatch(text));
    if (address) {
      return withAddedRange(
        text,
        error: (value) => error(
          value == SplitTunnelRange.invalidError
              ? SplitTunnelDomain.invalidError
              : value,
        ),
      );
    }
    return withAddedDomain(text, error: error);
  }

  /// Returns the updated list for the current mode, or null with [error] set.
  SplitTunnelSettings? withAddedDomain(
    String input, {
    required void Function(String) error,
  }) {
    final domain = SplitTunnelDomain.tryParse(input, error: error);
    if (domain == null) return null;
    if (domains.any((known) => known.covers(domain))) {
      error(SplitTunnelDomain.duplicateError);
      return null;
    }
    // A parent replaces the subdomains it now covers.
    final kept = [
      for (final known in domains)
        if (!domain.covers(known)) known,
    ];
    if (kept.length >= SplitTunnelDomain.maximumCount) {
      error(SplitTunnelDomain.limitError);
      return null;
    }
    final next = List<SplitTunnelDomain>.unmodifiable([...kept, domain]);
    return mode == SplitTunnelMode.exclude
        ? copyWith(excludedDomains: next)
        : copyWith(includedDomains: next);
  }

  SplitTunnelSettings withoutDomain(SplitTunnelDomain domain) {
    final next = List<SplitTunnelDomain>.unmodifiable(
      domains.where((item) => item != domain),
    );
    return mode == SplitTunnelMode.exclude
        ? copyWith(excludedDomains: next)
        : copyWith(includedDomains: next);
  }

  /// Returns the updated list for the current mode, or null with [error] set.
  SplitTunnelSettings? withAddedRange(
    String input, {
    required void Function(String) error,
  }) {
    final range = SplitTunnelRange.tryParse(input, error: error);
    if (range == null) return null;
    if (ranges.contains(range)) {
      error(SplitTunnelRange.duplicateError);
      return null;
    }
    if (ranges.length >= SplitTunnelRange.maximumCount) {
      error(SplitTunnelRange.limitError);
      return null;
    }
    final next = [...ranges, range];
    return mode == SplitTunnelMode.exclude
        ? copyWith(excludedRanges: List.unmodifiable(next))
        : copyWith(includedRanges: List.unmodifiable(next));
  }

  SplitTunnelSettings withoutRange(SplitTunnelRange range) {
    final next = List<SplitTunnelRange>.unmodifiable(
      ranges.where((item) => item != range),
    );
    return mode == SplitTunnelMode.exclude
        ? copyWith(excludedRanges: next)
        : copyWith(includedRanges: next);
  }

  /// Version 1 until a domain is listed and 3 once an application is, so
  /// an earlier build still reads a record that does not need them.
  String toStorageValue() {
    final withApps = excludedApps.isNotEmpty;
    final withDomains =
        withApps || excludedDomains.isNotEmpty || includedDomains.isNotEmpty;
    return jsonEncode({
      'v': withApps ? 3 : (withDomains ? 2 : 1),
      'enabled': enabled,
      'mode': mode.name,
      'exclude': [for (final range in excludedRanges) range.cidr],
      'include': [for (final range in includedRanges) range.cidr],
      'lan': allowLocalNetwork,
      if (withDomains) ...{
        'excludeDomains': [for (final domain in excludedDomains) domain.name],
        'includeDomains': [for (final domain in includedDomains) domain.name],
      },
      if (withApps) 'excludeApps': [for (final app in excludedApps) app.path],
    });
  }

  /// Never restore a truncated inclusion list: that would silently send
  /// traffic outside the tunnel. A malformed exclusion can be dropped.
  static SplitTunnelSettings? tryParse(String value) {
    final Object? decoded;
    try {
      decoded = jsonDecode(value);
    } on FormatException {
      return null;
    }
    if (decoded is! Map) return null;
    final version = decoded['v'];
    if (version != 1 && version != 2 && version != 3) return null;
    final enabled = decoded['enabled'];
    final lan = decoded['lan'];
    final mode = switch (decoded['mode']) {
      'exclude' => SplitTunnelMode.exclude,
      'include' => SplitTunnelMode.include,
      _ => null,
    };
    if (enabled is! bool || lan is! bool || mode == null) return null;
    List<SplitTunnelRange>? ranges(Object? items, {bool include = false}) {
      if (items is! List) return null;
      final result = <SplitTunnelRange>[];
      for (final item in items) {
        final range = item is String ? SplitTunnelRange.tryParse(item) : null;
        if (range != null && result.contains(range)) continue;
        if (include &&
            range != null &&
            result.length >= SplitTunnelRange.maximumCount) {
          if (result.any((known) => known.contains(range))) continue;
          result.removeWhere(range.contains);
        }
        if (range == null || result.length >= SplitTunnelRange.maximumCount) {
          if (include) return null;
          continue;
        }
        result.add(range);
      }
      return List.unmodifiable(result);
    }

    List<SplitTunnelDomain>? domains(Object? items, {bool include = false}) {
      if (items is! List) return null;
      final result = <SplitTunnelDomain>[];
      for (final item in items) {
        final domain = item is String ? SplitTunnelDomain.tryParse(item) : null;
        if (domain == null || domain.name != item) {
          if (include) return null;
          continue;
        }
        if (result.any((known) => known.covers(domain))) continue;
        result.removeWhere(domain.covers);
        if (result.length >= SplitTunnelDomain.maximumCount) {
          if (include) return null;
          continue;
        }
        result.add(domain);
      }
      return List.unmodifiable(result);
    }

    final excluded = ranges(decoded['exclude']);
    final included = ranges(decoded['include'], include: true);
    if (excluded == null || included == null) return null;
    List<SplitTunnelApp>? apps(Object? items) {
      if (items is! List) return null;
      final result = <SplitTunnelApp>[];
      for (final item in items) {
        if (item is! String) continue;
        final app = SplitTunnelApp.tryParse(item);
        if (app != null &&
            !result.contains(app) &&
            result.length < SplitTunnelApp.maximumCount) {
          result.add(app);
        }
      }
      return List.unmodifiable(result);
    }

    final excludedNames = version != 1
        ? domains(decoded['excludeDomains'])
        : const <SplitTunnelDomain>[];
    final includedNames = version != 1
        ? domains(decoded['includeDomains'], include: true)
        : const <SplitTunnelDomain>[];
    final excludedApps = version == 3
        ? apps(decoded['excludeApps'])
        : const <SplitTunnelApp>[];
    if (excludedNames == null ||
        includedNames == null ||
        excludedApps == null) {
      return null;
    }
    return SplitTunnelSettings(
      enabled: enabled,
      mode: mode,
      excludedRanges: excluded,
      includedRanges: included,
      allowLocalNetwork: lan,
      excludedDomains: excludedNames,
      includedDomains: includedNames,
      excludedApps: excludedApps,
    );
  }
}

/// Stable code a native engine reports in its connect reply when included
/// ranges of an address family the tunnel does not carry get no route.
const splitTunnelRangesUnroutedCode = 'split_tunnel_ranges_unrouted';

/// Effective policy state, separate from the installed driver's availability.
enum SplitAppsState {
  applied,
  partial,
  unavailable,
  unknown;

  static SplitAppsState? fromReply(Map<Object?, Object?> reply) =>
      switch (reply['splitTunnelAppsState']) {
        'applied' => applied,
        'partial' => partial,
        'unavailable' => unavailable,
        null => reply['splitTunnelAppsUnavailable'] == true ? unknown : null,
        _ => unknown,
      };
}

bool splitTunnelAppsUnavailableFromReply(Object? reply) {
  if (reply is! Map) return false;
  final state = SplitAppsState.fromReply(reply);
  return state != null && state != SplitAppsState.applied;
}

/// Whether applications can be excluded on this computer, as the UI reads it
/// (no privilege needed). The service decides again at every connection.
enum SplitTunnelAppsStatus {
  available,

  /// The driver is missing from this installation.
  notBundled,

  /// The portable version never loads a kernel driver.
  portable,

  /// Another product has loaded the same driver: only one can use it.
  conflict,

  /// The driver could not be reset; Windows must restart first.
  restartRequired,

  /// Not reported (older service, other platform, failure).
  unknown,
}

class SplitTunnelAppsAvailability {
  const SplitTunnelAppsAvailability(this.status, [this.products = const []]);

  static const unknown = SplitTunnelAppsAvailability(
    SplitTunnelAppsStatus.unknown,
  );

  final SplitTunnelAppsStatus status;

  /// For [SplitTunnelAppsStatus.conflict]: the products to uninstall, as
  /// Windows names them (never translated). May be empty.
  final List<String> products;

  bool get available => status == SplitTunnelAppsStatus.available;

  static SplitTunnelAppsAvailability fromReply(Object? reply) {
    if (reply is! Map) return unknown;
    final status = switch (reply['status']) {
      'available' => SplitTunnelAppsStatus.available,
      'not_bundled' => SplitTunnelAppsStatus.notBundled,
      'portable' => SplitTunnelAppsStatus.portable,
      'conflict' => SplitTunnelAppsStatus.conflict,
      'restart_required' => SplitTunnelAppsStatus.restartRequired,
      _ => SplitTunnelAppsStatus.unknown,
    };
    final products = reply['products'];
    return SplitTunnelAppsAvailability(
      status,
      products is List
          ? List.unmodifiable(
              products
                  .whereType<String>()
                  .where((name) => name.isNotEmpty && name.length <= 256)
                  .take(8),
            )
          : const [],
    );
  }
}

/// The unrouted ranges of a native connect reply, or an empty list. The
/// native side keeps them blocked outside the tunnel: this is a notice, not
/// a failure.
List<String> unroutedSplitTunnelRangesFromReply(Object? reply) {
  if (reply is! Map || reply['code'] != splitTunnelRangesUnroutedCode) {
    return const [];
  }
  return splitTunnelRangesFromReply(reply) ?? const [];
}

/// The ranges without a route that a connect reply or a protection status
/// lists; null when it does not say.
List<String>? splitTunnelRangesFromReply(Map<Object?, Object?> reply) {
  final ranges = reply['splitTunnelUnroutedRanges'];
  if (ranges is! List) return null;
  return List.unmodifiable(
    ranges.whereType<String>().where((range) => range.length <= 64).take(256),
  );
}
