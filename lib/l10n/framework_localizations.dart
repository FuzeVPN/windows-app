// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/cupertino.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:intl/intl.dart' as intl;

import 'app_localizations.dart';
import 'framework_editing_labels.dart';

/// Keep the application's locale even where Flutter has no framework catalog.
/// Supported Flutter translations remain authoritative for standard controls.
const appFrameworkLocalizationsDelegates = <LocalizationsDelegate<dynamic>>[
  _MaterialDelegate(),
  _WidgetsDelegate(),
  _CupertinoDelegate(),
];

class _MaterialDelegate extends LocalizationsDelegate<MaterialLocalizations> {
  const _MaterialDelegate();
  @override
  bool isSupported(Locale locale) =>
      AppLocalizations.delegate.isSupported(locale);
  @override
  Future<MaterialLocalizations> load(Locale locale) {
    if (!GlobalMaterialLocalizations.delegate.isSupported(locale)) {
      return SynchronousFuture(_AppMaterialLocalizations(locale));
    }
    final standard = GlobalMaterialLocalizations.delegate.load(locale);
    // Loading the standard catalog also loads the date symbols used here.
    return locale.languageCode == 'ps'
        ? standard.then((_) => _PashtoMaterialLocalizations())
        : standard;
  }

  @override
  bool shouldReload(_MaterialDelegate old) => false;
}

class _AppMaterialLocalizations extends DefaultMaterialLocalizations
    with _MaterialLabels {
  _AppMaterialLocalizations(Locale locale)
    : strings = AppStrings.forLanguage(AppLanguageLocale.fromLocale(locale)),
      editing = frameworkEditingLabels[locale.languageCode]!,
      controls = frameworkControlLabels[locale.languageCode]!;
  @override
  final AppStrings strings;
  @override
  final List<String> editing;
  @override
  final List<String> controls;
}

/// Flutter's Pashto catalog leaves many controls in English, or translates
/// them wrongly. Its dates, numbers and text geometry are still used.
class _PashtoMaterialLocalizations extends MaterialLocalizationPs
    with _MaterialLabels {
  _PashtoMaterialLocalizations()
    : super(
        fullYearFormat: intl.DateFormat.y('ps'),
        compactDateFormat: intl.DateFormat.yMd('ps'),
        shortDateFormat: intl.DateFormat.yMMMd('ps'),
        mediumDateFormat: intl.DateFormat.MMMEd('ps'),
        longDateFormat: intl.DateFormat.yMMMMEEEEd('ps'),
        yearMonthFormat: intl.DateFormat.yMMMM('ps'),
        shortMonthDayFormat: intl.DateFormat.MMMd('ps'),
        decimalFormat: intl.NumberFormat.decimalPattern('ps'),
        twoDigitZeroPaddedFormat: intl.NumberFormat('00', 'ps'),
      );
  @override
  AppStrings get strings => AppStrings.forLanguage(AppLanguage.pashto);
  @override
  List<String> get editing => frameworkEditingLabels['ps']!;
  @override
  List<String> get controls => frameworkControlLabels['ps']!;
}

/// The controls this application can show or announce on Windows.
mixin _MaterialLabels on MaterialLocalizations {
  AppStrings get strings;
  List<String> get editing;
  List<String> get controls;
  @override
  String get openAppDrawerTooltip => controls[0];
  @override
  String get drawerLabel => controls[1];
  @override
  String get popupMenuLabel => controls[2];
  @override
  String get dialogLabel => controls[3];
  @override
  String get alertDialogLabel => controls[4];
  @override
  String get expansionTileCollapsedTapHint => controls[5];
  @override
  String get expansionTileExpandedTapHint => controls[6];
  // Flutter names these hints after the state the next tap leads to.
  @override
  String get collapsedHint => controls[7];
  @override
  String get expandedHint => controls[8];
  @override
  String get cutButtonLabel => editing[0];
  @override
  String get copyButtonLabel => editing[1];
  @override
  String get pasteButtonLabel => editing[2];
  @override
  String get selectAllButtonLabel => editing[3];
  @override
  String get clearButtonTooltip => editing[4];
  @override
  String get searchFieldLabel => editing[5];
  @override
  String get lookUpButtonLabel => editing[6];
  @override
  String get shareButtonLabel => editing[7];
  @override
  String get continueButtonLabel => strings.text('Continuer');
  @override
  String get cancelButtonLabel => strings.text('Annuler');
  @override
  String get closeButtonLabel => strings.text('Fermer');
  @override
  String get closeButtonTooltip => closeButtonLabel;
  @override
  String get modalBarrierDismissLabel => closeButtonLabel;
}

class _WidgetsDelegate extends LocalizationsDelegate<WidgetsLocalizations> {
  const _WidgetsDelegate();
  @override
  bool isSupported(Locale locale) =>
      AppLocalizations.delegate.isSupported(locale);
  @override
  Future<WidgetsLocalizations> load(Locale locale) =>
      GlobalWidgetsLocalizations.delegate.isSupported(locale)
      ? GlobalWidgetsLocalizations.delegate.load(locale)
      : SynchronousFuture(const DefaultWidgetsLocalizations());
  @override
  bool shouldReload(_WidgetsDelegate old) => false;
}

class _CupertinoDelegate extends LocalizationsDelegate<CupertinoLocalizations> {
  const _CupertinoDelegate();
  @override
  bool isSupported(Locale locale) =>
      AppLocalizations.delegate.isSupported(locale);
  @override
  Future<CupertinoLocalizations> load(Locale locale) =>
      GlobalCupertinoLocalizations.delegate.isSupported(locale)
      ? GlobalCupertinoLocalizations.delegate.load(locale)
      : SynchronousFuture(_AppCupertinoLocalizations(locale));
  @override
  bool shouldReload(_CupertinoDelegate old) => false;
}

class _AppCupertinoLocalizations extends DefaultCupertinoLocalizations {
  _AppCupertinoLocalizations(Locale locale)
    : strings = AppStrings.forLanguage(AppLanguageLocale.fromLocale(locale)),
      editing = frameworkEditingLabels[locale.languageCode]!;
  final AppStrings strings;
  final List<String> editing;
  @override
  String get cutButtonLabel => editing[0];
  @override
  String get copyButtonLabel => editing[1];
  @override
  String get pasteButtonLabel => editing[2];
  @override
  String get selectAllButtonLabel => editing[3];
  @override
  String get clearButtonLabel => editing[4];
  @override
  String get searchTextFieldPlaceholderLabel => editing[5];
  @override
  String get lookUpButtonLabel => editing[6];
  @override
  String get shareButtonLabel => editing[7];
  @override
  String get cancelButtonLabel => strings.text('Annuler');
  @override
  String get modalBarrierDismissLabel => strings.text('Fermer');
}
