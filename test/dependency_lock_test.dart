// SPDX-License-Identifier: MPL-2.0
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('verrouille le graphe natif et OpenSSL 3.5.10', () {
    final manifest = jsonDecode(
      File('third_party/openvpn3-core/vcpkg.json').readAsStringSync(),
    ) as Map<String, dynamic>;
    expect(
      manifest['builtin-baseline'],
      '7e43e0768a5af180a9cf75d87d692dce1b9da34f',
    );

    final overrides = {
      for (final dependency in manifest['overrides'] as List<dynamic>)
        (dependency as Map<String, dynamic>)['name'] as String: dependency,
    };
    expect(overrides['openssl']?['version'], '3.5.10');
    expect(overrides['asio']?['version'], '1.36.0');
    expect(
      overrides.keys,
      containsAll(<String>[
        'asio',
        'fmt',
        'gtest',
        'jsoncpp',
        'lz4',
        'openssl',
        'tap-windows6',
        'xxhash',
      ]),
    );

    final opensslOverlay = jsonDecode(
      File(
        'third_party/openvpn3-core/fuzevpn-vcpkg-overlays/openssl/vcpkg.json',
      ).readAsStringSync(),
    ) as Map<String, dynamic>;
    expect(opensslOverlay['version'], '3.5.10');
    final opensslPort = File(
      'third_party/openvpn3-core/fuzevpn-vcpkg-overlays/openssl/portfile.cmake',
    ).readAsStringSync();
    expect(opensslPort, contains('openssl-3.5.10.tar.gz'));
    expect(
      opensslPort,
      contains(
        'SHA512 49493c3a39e46275140dba404d6f0130a5c9a55523284ac2982954fb4797eeb0'
        '4ae5bccd01efc86f97444cff2416b3a1f684a664be8d7ca098455d9a741987dd',
      ),
    );

    expect(
      _unconditionalConfigureOptions(opensslPort),
      contains('no-autoload-config'),
      reason:
          'OpenSSL runs in the SYSTEM service: no-autoload-config must be '
          'passed for every triplet and feature set, outside any if() block',
    );
    final strippedPort = _stripCMakeComments(opensslPort);
    final autoloadIndex = strippedPort.indexOf(
      'vcpkg_list(APPEND CONFIGURE_OPTIONS no-autoload-config)',
    );
    expect(autoloadIndex, greaterThanOrEqualTo(0));
    for (final platform in const ['windows', 'unix']) {
      final include = strippedPort.indexOf('/$platform/portfile.cmake")');
      expect(
        include,
        greaterThan(autoloadIndex),
        reason: 'the option must be set before the $platform recipe runs',
      );
    }
    const opensslOverlayRoot =
        'third_party/openvpn3-core/fuzevpn-vcpkg-overlays/openssl';
    for (final file
        in Directory(opensslOverlayRoot)
            .listSync(recursive: true)
            .whereType<File>()
            .where((file) => file.path.endsWith('.cmake'))) {
      final text = _stripCMakeComments(file.readAsStringSync());
      expect(
        text,
        isNot(contains('enable-autoload-config')),
        reason: '${file.path} must not re-enable config autoloading',
      );
      expect(
        RegExp(
          r'(REMOVE_ITEM|FILTER)[^)]*CONFIGURE_OPTIONS',
          caseSensitive: false,
        ).hasMatch(text),
        isFalse,
        reason: '${file.path} must not drop entries from CONFIGURE_OPTIONS',
      );
    }
    // Both platform recipes hand the accumulated options to Configure.
    for (final platform in const ['windows', 'unix']) {
      final recipe = _stripCMakeComments(
        File('$opensslOverlayRoot/$platform/portfile.cmake').readAsStringSync(),
      );
      expect(recipe, contains(r'${CONFIGURE_OPTIONS}'));
      expect(
        _resetsConfigureOptions(recipe),
        isFalse,
        reason: '$platform/portfile.cmake must not reset CONFIGURE_OPTIONS',
      );
    }
    // Self-checks of the scanner: every reset form is detected, and a
    // multi-line bracket comment is not scanned as code.
    for (final reset in const [
      'vcpkg_list(SET CONFIGURE_OPTIONS a)',
      'set(CONFIGURE_OPTIONS a)',
      'SET ( CONFIGURE_OPTIONS )',
      'unset(CONFIGURE_OPTIONS)',
    ]) {
      expect(
        _resetsConfigureOptions(_stripCMakeComments(reset)),
        isTrue,
        reason: 'self-check: $reset resets the options',
      );
    }
    expect(
      _resetsConfigureOptions(
        _stripCMakeComments(
          '#[==[ first line\nset(CONFIGURE_OPTIONS a)\n]==]\n'
          'vcpkg_list(APPEND CONFIGURE_OPTIONS b) # set(CONFIGURE_OPTIONS c)\n',
        ),
      ),
      isFalse,
      reason: 'self-check: commented resets are ignored',
    );
    expect(
      _stripCMakeComments('#[[ a\nenable-autoload-config\n]] x\n'),
      ' x\n',
      reason: 'self-check: a bracket comment ends at its closing bracket',
    );
    expect(
      _unconditionalConfigureOptions(
        'vcpkg_list(SET CONFIGURE_OPTIONS a)\n'
        'if(X)\n  vcpkg_list(APPEND CONFIGURE_OPTIONS no-autoload-config)\n'
        'endif()\n',
      ),
      isNot(contains('no-autoload-config')),
      reason: 'self-check: a conditional option is not unconditional',
    );

    final overlay = File(
      'third_party/openvpn3-core/fuzevpn-vcpkg-overlays/asio/portfile.cmake',
    ).readAsStringSync();
    expect(overlay, contains('REF "asio-1-36-0"'));
    expect(overlay, contains('SHA512 d44b35d9'));
  });

  // The archive of corresponding sources ships this file with every package.
  test('AUDIT151-65 la provenance OpenVPN ne renvoie pas à une ancienne version', () {
    final provenance = File(
      'third_party/openvpn3-core/FUZEVPN-PINNED-VERSION.txt',
    ).readAsStringSync();
    expect(provenance, isNot(matches(RegExp(r'FuzeVPN \d+\.\d+'))));
    expect(provenance, isNot(contains('build/release-')));
    expect(provenance, contains('arm64-windows'));
  });

  // CI sets FUZEVPN_REQUIRE_NATIVE_DEPENDENCIES to the triplet its native job
  // just built (x64-windows or arm64-windows): the check then never skips and
  // a missing tree fails. Without it (Flutter-only checkouts) the check runs
  // whenever the x64 bootstrap output is present.
  final requiredTriplet =
      Platform.environment['FUZEVPN_REQUIRE_NATIVE_DEPENDENCIES'];
  final nativeRoot = Directory(
    'third_party/openvpn3-core/vcpkg_installed/${requiredTriplet ?? 'x64-windows'}',
  );
  test(
    'vérifie les versions des dépendances natives compilées',
    () {
      expect(
        requiredTriplet == null ||
            const {'x64-windows', 'arm64-windows'}.contains(requiredTriplet),
        isTrue,
        reason: 'unexpected FUZEVPN_REQUIRE_NATIVE_DEPENDENCIES value',
      );
      expect(nativeRoot.existsSync(), isTrue);
      final opensslVersion = File(
        '${nativeRoot.path}/share/openssl/OpenSSLConfigVersion.cmake',
      ).readAsStringSync();
      expect(opensslVersion, contains('set(PACKAGE_VERSION 3.5.10)'));
      // The built library really was configured with no-autoload-config.
      final opensslConfiguration = File(
        '${nativeRoot.path}/include/openssl/configuration.h',
      ).readAsStringSync();
      expect(
        opensslConfiguration,
        contains('#  define OPENSSL_NO_AUTOLOAD_CONFIG'),
      );
      final asioVersion = File('${nativeRoot.path}/include/asio/version.hpp')
          .readAsStringSync();
      expect(asioVersion, contains('#define ASIO_VERSION 103600'));
    },
    skip: requiredTriplet != null || nativeRoot.existsSync()
        ? false
        : 'Run the native dependency bootstrap to check built artifacts '
              '(CI runs this check after building them).',
  );

  test('la CI et la charge utile du pilote suivent dependency-pins.json', () {
    final pins = jsonDecode(
      File('tools/dependency-pins.json').readAsStringSync(),
    ) as Map<String, dynamic>;
    final flutter = pins['flutter'] as Map<String, dynamic>;
    final ci = File('.github/workflows/ci.yml').readAsStringSync();
    expect(ci, contains('--branch ${flutter['tag']} '));
    expect(ci, contains("'${flutter['commit']}'"));

    final dco = pins['openvpn_dco'] as Map<String, dynamic>;
    final directory = dco['directory'] as String;
    expect(directory, 'third_party/openvpn-dco/${dco['version']}');
    expect(Directory(directory).existsSync(), isTrue);
    // The application bundle, and therefore the MSI payload, copies the
    // driver from the pinned directory instead of a hard-coded version.
    final runner = File('windows/runner/CMakeLists.txt').readAsStringSync();
    expect(
      runner,
      contains('GET "\${FUZEVPN_DEPENDENCY_PINS}" openvpn_dco directory'),
    );
    expect(runner, isNot(contains('third_party/openvpn-dco/2.')));
    // The uninstaller keeps a newer driver package: it is not FuzeVPN's.
    final version = (dco['version'] as String).split('.');
    expect(
      File(
        'windows/runner/openvpn_driver_version.h',
      ).readAsStringSync().replaceAll(RegExp(r'\s+'), ' '),
      contains(
        'kBundledOpenVpnDriverVersion = '
        '(std::uint64_t{${version[0]}} << 48) | '
        '(std::uint64_t{${version[1]}} << 32) | '
        '(std::uint64_t{${version[2]}} << 16);',
      ),
    );
  });

  test('AUDIT151-73 aucun script de test n’est oublié', () {
    // The packaging test of the built MSI existed without any caller.
    final callers = [
      for (final file in Directory('.github/workflows').listSync())
        if (file is File) file.readAsStringSync(),
      File('installer/CMakeLists.txt').readAsStringSync(),
      File('windows/runner/CMakeLists.txt').readAsStringSync(),
      File('docs/releasing.md').readAsStringSync(),
    ].join('\n');
    final scripts = [
      for (final directory in const ['installer/tests', 'tools/tests'])
        for (final file in Directory(directory).listSync())
          if (RegExp(r'[-_]test\.ps1$').hasMatch(file.path))
            file.uri.pathSegments.last,
    ];
    expect(scripts, contains('installer_msi_platform_test.ps1'));
    expect([
      for (final script in scripts)
        if (!callers.contains(script)) script,
    ], isEmpty);
  });

  test('AUDIT8516-361 : le cache natif de la CI suit les triplets vcpkg', () {
    // bootstrap-windows.ps1 builds every library with these triplets. A cache
    // key that ignores them restores an outdated cache and never saves the
    // rebuilt libraries.
    expect(
      File('tools/bootstrap-windows.ps1').readAsStringSync(),
      contains("--overlay-triplets=\$(Join-Path \$root 'tools/vcpkg-triplets')"),
    );
    final keys = [
      for (final name in const ['ci', 'fuzz', 'installer-lifecycle'])
        ...RegExp(r'^\s*key:.*hashFiles\((.*)\).*$', multiLine: true)
            .allMatches(File('.github/workflows/$name.yml').readAsStringSync())
            .map((match) => match.group(1)!),
    ];
    expect(keys, hasLength(4));
    for (final key in keys) {
      expect(key, contains("'tools/vcpkg-triplets/**'"));
      expect(key, keys.first, reason: 'the native cache keys must not diverge');
    }
  });

  test('AUDIT8516-357 : le paquet portable passe le contrôle de l\'éditeur', () {
    const program = 'fuzevpn_portable_production_test';
    expect(
      File('windows/runner/CMakeLists.txt').readAsStringSync(),
      contains('fuzevpn_add_native_test(portable_runtime_production $program'),
    );
    final ci = File('.github/workflows/ci.yml').readAsStringSync();
    expect(ci, contains('native-tests/Release/$program.exe'));
    expect(ci, contains(r"& $check --reject-unsigned-bundle"));
    final verifier = File(
      'tools/verify-windows-release.ps1',
    ).readAsStringSync();
    expect(verifier, contains('native-tests/Release/$program.exe'));
    expect(verifier, contains(r'& $publisherCheck --bundle $taskStaging'));
    expect(
      File('docs/releasing.md').readAsStringSync(),
      contains("'--target', '$program'"),
    );
  });

  test('AUDIT8516-356 : chaque analyseur écrit à la main est fuzzé en CI', () {
    final harnesses = {
      for (final match in RegExp(
        r'fuzevpn_add_fuzzer\((\w+)\s+SOURCES "(\w+_fuzzer\.cpp)"',
      ).allMatches(File('windows/fuzz/CMakeLists.txt').readAsStringSync()))
        match.group(1)!: match.group(2)!,
    };
    final matrix = RegExp(r'^          - (\w+)\s*$', multiLine: true)
        .allMatches(File('.github/workflows/fuzz.yml').readAsStringSync())
        .map((match) => match.group(1)!)
        .toList();
    // A harness missing from the matrix only gets the 60 s of the smoke run.
    expect(matrix, unorderedEquals(harnesses.keys));
    final sources = [
      for (final file in harnesses.values)
        File('windows/fuzz/$file').readAsStringSync(),
    ].join();
    // Headers of the privileged code that parse a text or a message received
    // from the interface, from a local program, from a helper or from the
    // network.
    for (final header in const [
      'amneziawg_process.h',
      'broker_protocol.h',
      'direct_dns_lookup.h',
      'portable_update.h',
      'server_authorization.h',
      'split_tunnel_apps.h',
      'split_tunnel_dns.h',
      'split_tunnel_policy.h',
      'stealth_profile.h',
      'tls_trust.h',
      'wireguard_endpoint.h',
    ]) {
      expect(sources, contains('#include "$header"'), reason: header);
    }
  });

  test('AUDIT8516-360 : CodeQL analyse le moteur Go avec le SDK figé', () {
    final workflow = File('.github/workflows/codeql.yml')
        .readAsStringSync()
        .replaceAll('\r\n', '\n');
    final languages = {
      for (final entry in RegExp(
        r'- language: (\S+)\n\s+build-mode: (\S+)\n\s+runner: (\S+)\n',
      ).allMatches(workflow))
        entry.group(1)!: (entry.group(2)!, entry.group(3)!),
    };
    expect(languages['c-cpp'], ('none', 'windows-latest'));
    expect(languages['actions'], ('none', 'ubuntu-latest'));
    // Go cannot be analysed without a build, and every file of the module is
    // Windows-only: on another runner nothing would be analysed.
    expect(languages['go'], ('autobuild', 'windows-latest'));
    expect(workflow, contains(r'build-mode: ${{ matrix.build-mode }}'));
    final pins = jsonDecode(
      File('tools/dependency-pins.json').readAsStringSync(),
    ) as Map<String, dynamic>;
    final go = (pins['go'] as Map<String, dynamic>)['version'];
    expect(workflow, contains('GOTOOLCHAIN: go$go\n'));
  });

  test('épingle les actions GitHub par SHA, suivies par Dependabot', () {
    final workflows = Directory('.github/workflows')
        .listSync()
        .whereType<File>()
        .where((file) => RegExp(r'\.ya?ml$').hasMatch(file.path))
        .toList();
    expect(workflows, isNotEmpty);
    final uses = RegExp(r'^\s*(?:-\s*)?uses:\s*(\S+)(.*)$', multiLine: true);
    var count = 0;
    for (final workflow in workflows) {
      for (final match in uses.allMatches(workflow.readAsStringSync())) {
        count++;
        final reference = match.group(1)!;
        // Local actions (./) and docker:// images are not used; an action
        // reference must be owner/repo[/path]@<40-hex SHA> # <version>.
        expect(
          RegExp(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$')
              .hasMatch(reference),
          isTrue,
          reason: '${workflow.path}: $reference is not pinned to a commit SHA',
        );
        expect(
          match.group(2),
          matches(RegExp(r'^\s+#\s*v\d')),
          reason: '${workflow.path}: $reference needs a # vX version comment',
        );
      }
    }
    expect(count, greaterThan(0));

    // Windows checkouts may convert line endings.
    final dependabot = File('.github/dependabot.yml')
        .readAsStringSync()
        .replaceAll('\r\n', '\n');
    expect(dependabot, contains('version: 2'));
    final actions = RegExp(
      r'- package-ecosystem: github-actions\n(?:    .*\n|\n)*?(?=  - |$)',
    ).firstMatch(dependabot)?.group(0);
    expect(actions, isNotNull);
    expect(actions, contains('directory: /'));
    expect(actions, matches(RegExp(r'cooldown:\n\s+default-days: [1-9]')));
    final pub = RegExp(r'- package-ecosystem: pub\n(?:    .*\n|\n)*?(?=  - |$)')
        .firstMatch(dependabot)
        ?.group(0);
    expect(pub, isNotNull);
    // Exact pins: only security updates, never routine version bumps.
    expect(pub, contains('open-pull-requests-limit: 0'));
    final go = RegExp(
      r'- package-ecosystem: gomod\n(?:    .*\n|\n)*?(?=  - |$)',
    ).firstMatch(dependabot)?.group(0);
    expect(go, contains('directory: /windows/amneziawg\n'));
    expect(go, contains('interval: weekly'));
    expect(go, contains('default-days: 7'));
    expect(File('windows/amneziawg/go.mod').existsSync(), isTrue);
  });

  test('verrouille les dépendances et le SDK Flutter', () {
    final pubspec = File('pubspec.yaml').readAsStringSync();
    expect(pubspec, contains("sdk: '>=3.13.7 <3.14.0'"));
    expect(pubspec, contains("flutter: '>=3.47.8 <3.48.0'"));
    expect(pubspec, contains('tray_manager: 0.5.3'));
    expect(pubspec, contains('url_launcher: 6.3.2'));
    expect(pubspec, contains('flutter_lints: 5.0.0'));
    expect(File('pubspec.lock').existsSync(), isTrue);
  });
}

/// Removes CMake line comments (`# ...`) outside quoted and bracket arguments.
String _stripCMakeComments(String source) {
  final output = StringBuffer();
  var quoted = false;
  var bracketEnd = '';
  for (var i = 0; i < source.length; i++) {
    final c = source[i];
    if (bracketEnd.isNotEmpty) {
      if (source.startsWith(bracketEnd, i)) {
        output.write(bracketEnd);
        i += bracketEnd.length - 1;
        bracketEnd = '';
      } else {
        output.write(c);
      }
      continue;
    }
    if (quoted) {
      output.write(c);
      if (c == r'\' && i + 1 < source.length) {
        output.write(source[++i]);
      } else if (c == '"') {
        quoted = false;
      }
      continue;
    }
    final bracket = RegExp(r'\[(=*)\[').matchAsPrefix(source, i);
    if (bracket != null) {
      bracketEnd = ']${bracket.group(1)}]';
      output.write(bracket.group(0));
      i += bracket.group(0)!.length - 1;
    } else if (c == '"') {
      quoted = true;
      output.write(c);
    } else if (c == '#') {
      // `#[[ ... ]]` / `#[==[ ... ]==]` is a bracket comment that may span
      // lines; anything else runs to the end of the line.
      final bracketComment = RegExp(r'#\[(=*)\[').matchAsPrefix(source, i);
      final end = bracketComment != null
          ? source.indexOf(
              ']${bracketComment.group(1)}]',
              i + bracketComment.group(0)!.length,
            )
          : source.indexOf('\n', i);
      if (end < 0) break;
      i = bracketComment != null
          ? end + bracketComment.group(1)!.length + 1
          : end - 1;
    } else {
      output.write(c);
    }
  }
  return output.toString();
}

/// Whether comment-stripped CMake text replaces or clears CONFIGURE_OPTIONS
/// (CMake command names are case-insensitive).
bool _resetsConfigureOptions(String source) => RegExp(
  r'\b(?:vcpkg_list\s*\(\s*SET\s+|set\s*\(\s*|unset\s*\(\s*)CONFIGURE_OPTIONS\b',
  caseSensitive: false,
).hasMatch(source);

/// Returns the CONFIGURE_OPTIONS entries a portfile sets or appends at top
/// level (outside if/foreach/while/function/macro/block), in source order;
/// a top-level `vcpkg_list(SET CONFIGURE_OPTIONS ...)` or `set(...)` resets
/// the list. Arguments with nested parentheses are matched as balanced.
List<String> _unconditionalConfigureOptions(String portfile) {
  final source = _stripCMakeComments(portfile);
  const openers = {'if', 'foreach', 'while', 'function', 'macro', 'block'};
  const closers = {
    'endif',
    'endforeach',
    'endwhile',
    'endfunction',
    'endmacro',
    'endblock',
  };
  final command = RegExp(r'([A-Za-z_][A-Za-z0-9_]*)\s*\(');
  final options = <String>[];
  var depth = 0;
  var position = 0;
  while (true) {
    final match = command.firstMatch(source.substring(position));
    if (match == null) break;
    final name = match.group(1)!.toLowerCase();
    final argumentsStart = position + match.end;
    var nesting = 1;
    var quoted = false;
    var end = argumentsStart;
    for (; end < source.length && nesting > 0; end++) {
      final c = source[end];
      if (quoted) {
        if (c == r'\') {
          end++;
        } else if (c == '"') {
          quoted = false;
        }
      } else if (c == '"') {
        quoted = true;
      } else if (c == '(') {
        nesting++;
      } else if (c == ')') {
        nesting--;
      }
    }
    if (nesting != 0) {
      throw FormatException('Unbalanced CMake command: $name');
    }
    final arguments = source
        .substring(argumentsStart, end - 1)
        .split(RegExp(r'\s+'))
        .where((argument) => argument.isNotEmpty)
        .toList();
    if (openers.contains(name)) {
      depth++;
    } else if (closers.contains(name)) {
      depth--;
      if (depth < 0) throw const FormatException('Unbalanced CMake blocks');
    } else if (depth == 0 && arguments.isNotEmpty) {
      if (name == 'vcpkg_list' &&
          arguments.length >= 2 &&
          arguments[1] == 'CONFIGURE_OPTIONS') {
        if (arguments[0] == 'SET') options.clear();
        if (arguments[0] == 'SET' || arguments[0] == 'APPEND') {
          options.addAll(arguments.skip(2));
        } else {
          // Any other list operation could remove an entry: be conservative.
          options.clear();
        }
      } else if ((name == 'set' || name == 'unset') &&
          arguments[0] == 'CONFIGURE_OPTIONS') {
        options
          ..clear()
          ..addAll(name == 'set' ? arguments.skip(1) : const <String>[]);
      } else if (name == 'list' &&
          arguments.length >= 2 &&
          arguments[1] == 'CONFIGURE_OPTIONS') {
        if (arguments[0] == 'APPEND') {
          options.addAll(arguments.skip(2));
        } else {
          options.clear();
        }
      }
    }
    position = end;
  }
  if (depth != 0) throw const FormatException('Unbalanced CMake blocks');
  return options;
}
