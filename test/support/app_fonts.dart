// SPDX-License-Identifier: MPL-2.0
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

/// Loads the fonts of the application, for the tests that measure what fits:
/// the squares of the test font are twice as wide as a letter. Call it from
/// `setUpAll`.
Future<void> loadAppFonts() async {
  TestWidgetsFlutterBinding.ensureInitialized();
  for (final MapEntry(key: family, value: path) in const {
    'Archivo': 'assets/fonts/Archivo-Variable.ttf',
    'Segoe UI': 'C:/Windows/Fonts/segoeui.ttf',
    'MaterialIcons': '.toolchain/flutter/bin/cache/artifacts/material_fonts/MaterialIcons-Regular.otf',
  }.entries) {
    final file = File(path);
    if (!file.existsSync()) continue;
    final bytes = ByteData.sublistView(file.readAsBytesSync());
    await (FontLoader(family)..addFont(Future.value(bytes))).load();
  }
}
