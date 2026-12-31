// SPDX-License-Identifier: MPL-2.0
import 'dart:async';

import 'package:fuzevpn_windows/core/diagnostic_log.dart';

/// Flutter runs every test file of this folder through this function. Without
/// it, their lines replace those of the application installed on this PC. No
/// file has an empty path: the log only stays in memory.
Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  DiagnosticLog.debugFilePathOverride = '';
  await testMain();
}
