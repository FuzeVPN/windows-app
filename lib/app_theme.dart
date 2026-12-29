// SPDX-License-Identifier: MPL-2.0
import 'package:flutter/material.dart';

abstract final class AppTheme {
  // Shared with fuzevpn.com. Gold identifies an action, never a VPN status.
  static const brand = Color(0xFF101820);
  static const ivory = Color(0xFFF3EFE6);
  static const signal = Color(0xFFF4C95D);
  static const network = Color(0xFF17242C);
  static const signalSoft = Color(0xFFF8E9BB);
  static const success = Color(0xFF167A58);
  static const danger = Color(0xFFB43A36);

  static Color successFor(BuildContext context) =>
      Theme.of(context).brightness == Brightness.dark
      ? const Color(0xFF66D9AA)
      : const Color(0xFF126B4D);
  static Color warningFor(BuildContext context) =>
      Theme.of(context).brightness == Brightness.dark
      ? const Color(0xFFFFBE70)
      : const Color(0xFF9A4C00);
  // Brand gold for a server feature such as P2P. In light mode it is darkened
  // to keep text contrast at least 4.5:1 on the surface and on a selected row.
  static Color premiumFor(BuildContext context) =>
      Theme.of(context).brightness == Brightness.dark
      ? signal
      : const Color(0xFF7A5C00);

  static ThemeData light({Locale? locale, bool highContrast = false}) =>
      _build(Brightness.light, locale, highContrast);
  static ThemeData dark({Locale? locale, bool highContrast = false}) =>
      _build(Brightness.dark, locale, highContrast);

  static bool _needsNaturalSpacing(Locale? locale) => const {
    'ar',
    'fa',
    'ur',
    'hi',
    'th',
    'ja',
    'ko',
    'zh',
    'bn',
    'my',
    'km',
    'ne',
    'si',
    'ta',
    'te',
    'mr',
    'gu',
    'am',
    'he',
    'pa',
    'kn',
    'ml',
    'or',
    'ps',
    'lo',
  }.contains(locale?.languageCode);

  static double tracking(BuildContext context, double latinValue) =>
      _needsNaturalSpacing(Localizations.maybeLocaleOf(context))
      ? 0
      : latinValue;

  static double headingHeight(BuildContext context, double latinValue) =>
      _needsNaturalSpacing(Localizations.maybeLocaleOf(context))
      ? 1.25
      : latinValue;

  static List<String> _fontFallback(Locale? locale) => [
    'Segoe UI',
    ...switch (locale?.languageCode) {
      'ja' => ['Yu Gothic UI', 'Meiryo'],
      'ko' => ['Malgun Gothic'],
      'zh' =>
        locale?.scriptCode == 'Hant' ||
                const {'TW', 'HK', 'MO'}.contains(locale?.countryCode)
            ? ['Microsoft JhengHei UI', 'Microsoft JhengHei']
            : ['Microsoft YaHei UI', 'Microsoft YaHei'],
      'hi' ||
      'bn' ||
      'ne' ||
      'si' ||
      'ta' ||
      'te' ||
      'mr' ||
      'gu' ||
      'pa' ||
      'kn' ||
      'ml' ||
      'or' => ['Nirmala UI'],
      'th' || 'km' || 'lo' => ['Leelawadee UI', 'Tahoma'],
      'my' => ['Myanmar Text'],
      'am' => ['Ebrima', 'Nyala'],
      'hy' || 'ka' => ['Sylfaen'],
      'ar' || 'fa' || 'ur' || 'he' || 'ps' => ['Tahoma', 'Nirmala UI'],
      _ => <String>[],
    },
    'Arial',
  ];

  static ThemeData _build(
    Brightness brightness,
    Locale? locale,
    bool highContrast,
  ) {
    final isDark = brightness == Brightness.dark;
    final palette = _palette(isDark: isDark, highContrast: highContrast);
    final scheme = _scheme(brightness, palette);
    return ThemeData(
      useMaterial3: true,
      brightness: brightness,
      colorScheme: scheme,
      scaffoldBackgroundColor: palette.background,
      // A dropdown menu has no border: it must differ from the page.
      canvasColor: palette.highContrast
          ? palette.surfaceMuted
          : palette.surface,
      fontFamily: 'Archivo',
      fontFamilyFallback: _fontFallback(locale),
      dividerColor: palette.separator,
      splashFactory: InkRipple.splashFactory,
      visualDensity: VisualDensity.standard,
      focusColor: palette.foreground.withValues(alpha: 0.16),
      textTheme: _textTheme(brightness, locale, palette.foreground),
      cardTheme: CardThemeData(
        elevation: 0,
        color: scheme.surface,
        margin: EdgeInsets.zero,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(8),
          side: BorderSide(
            color: palette.separator,
            width: palette.highContrast ? 1.5 : 1,
          ),
        ),
      ),
      appBarTheme: AppBarTheme(
        elevation: 0,
        scrolledUnderElevation: 0,
        backgroundColor: palette.surface,
        foregroundColor: palette.foreground,
        shape: Border(bottom: BorderSide(color: palette.separator)),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: palette.isDark ? const Color(0xFF121C23) : Colors.white,
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 16,
          vertical: 15,
        ),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(6),
          borderSide: BorderSide(color: palette.border),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(6),
          borderSide: BorderSide(color: palette.border),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(6),
          borderSide: BorderSide(color: scheme.primary, width: 2),
        ),
      ),
      navigationRailTheme: NavigationRailThemeData(
        backgroundColor: scheme.surface,
        indicatorColor: scheme.primaryContainer,
        selectedIconTheme: IconThemeData(color: scheme.primary),
        selectedLabelTextStyle: TextStyle(
          color: scheme.primary,
          fontWeight: FontWeight.w700,
        ),
      ),
      filledButtonTheme: _filledButtons(locale, scheme, palette),
      outlinedButtonTheme: _outlinedButtons(palette),
      textButtonTheme: _textButtons(palette),
      iconButtonTheme: IconButtonThemeData(
        style: ButtonStyle(
          side: WidgetStateProperty.fromMap({
            WidgetState.focused: palette.focusSide,
          }),
        ),
      ),
      dialogTheme: DialogThemeData(
        backgroundColor: palette.surface,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(10),
          side: BorderSide(color: palette.separator),
        ),
      ),
      dividerTheme: DividerThemeData(
        color: palette.separator,
        thickness: 1,
        space: 1,
      ),
      switchTheme: SwitchThemeData(
        trackOutlineColor: WidgetStatePropertyAll(palette.border),
      ),
      chipTheme: ChipThemeData(
        backgroundColor: palette.surface,
        selectedColor: scheme.primaryContainer,
        side: WidgetStateBorderSide.fromMap({
          WidgetState.focused: palette.focusSide,
          WidgetState.any: BorderSide(color: palette.separator),
        }),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(6)),
        labelStyle: TextStyle(
          fontFamily: 'Archivo',
          fontFamilyFallback: _fontFallback(locale),
          color: palette.foreground,
          fontWeight: FontWeight.w600,
        ),
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 8),
      ),
      progressIndicatorTheme: ProgressIndicatorThemeData(
        color: palette.isDark ? signal : brand,
        linearTrackColor: palette.surfaceMuted,
      ),
      snackBarTheme: SnackBarThemeData(
        behavior: SnackBarBehavior.floating,
        backgroundColor: network,
        contentTextStyle: const TextStyle(color: ivory, fontFamily: 'Archivo'),
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
      ),
      tooltipTheme: TooltipThemeData(
        decoration: BoxDecoration(
          color: palette.foreground,
          borderRadius: BorderRadius.circular(4),
        ),
        textStyle: TextStyle(
          fontFamily: 'Archivo',
          fontFamilyFallback: _fontFallback(locale),
          color: palette.background,
          fontSize: 12,
        ),
      ),
    );
  }

  static _Palette _palette({required bool isDark, required bool highContrast}) {
    final background = highContrast
        ? (isDark ? Colors.black : Colors.white)
        : isDark
        ? brand
        : ivory;
    final surface = highContrast
        ? background
        : isDark
        ? const Color(0xFF172129)
        : const Color(0xFFFAF8F3);
    final surfaceMuted = isDark
        ? const Color(0xFF25343E)
        : const Color(0xFFEAE4D9);
    final foreground = highContrast
        ? (isDark ? Colors.white : Colors.black)
        : isDark
        ? const Color(0xFFF3EFE6)
        : brand;
    // Controls need a stronger boundary than the site's decorative separators.
    final border = highContrast
        ? foreground
        : isDark
        ? const Color(0xFF78858D)
        : const Color(0xFF8F8270);
    final separator = highContrast
        ? foreground
        : isDark
        ? const Color(0xFF344149)
        : const Color(0xFFD1C9BD);
    // Keyboard focus. Two pixels must change by 3:1 at least: in high contrast
    // the idle boundary already has this color.
    final focusSide = BorderSide(
      color: foreground,
      width: highContrast ? 3 : 2,
    );
    return (
      isDark: isDark,
      highContrast: highContrast,
      background: background,
      surface: surface,
      surfaceMuted: surfaceMuted,
      foreground: foreground,
      border: border,
      separator: separator,
      focusSide: focusSide,
    );
  }

  static ColorScheme _scheme(Brightness brightness, _Palette palette) =>
      ColorScheme(
        brightness: brightness,
        primary: palette.isDark ? signal : brand,
        onPrimary: palette.isDark ? brand : ivory,
        primaryContainer: palette.isDark ? const Color(0xFF393526) : signalSoft,
        onPrimaryContainer: palette.foreground,
        secondary: palette.isDark ? signal : brand,
        onSecondary: palette.isDark ? brand : ivory,
        secondaryContainer: palette.surfaceMuted,
        onSecondaryContainer: palette.foreground,
        tertiary: palette.isDark ? const Color(0xFF66D9AA) : success,
        onTertiary: palette.isDark ? palette.background : Colors.white,
        error: palette.isDark ? const Color(0xFFFF8C85) : danger,
        onError: palette.isDark ? palette.background : Colors.white,
        surface: palette.surface,
        onSurface: palette.foreground,
        surfaceContainerLowest: palette.isDark
            ? const Color(0xFF121C23)
            : Colors.white,
        surfaceContainerLow: palette.surface,
        surfaceContainer: palette.surfaceMuted,
        surfaceContainerHigh: palette.surfaceMuted,
        surfaceContainerHighest: palette.surfaceMuted,
        onSurfaceVariant: palette.highContrast
            ? palette.foreground
            : palette.isDark
            ? const Color(0xFFC6BEB2)
            : const Color(0xFF625D54),
        outline: palette.border,
        outlineVariant: palette.separator,
        shadow: Colors.black,
        scrim: Colors.black,
        inverseSurface: palette.foreground,
        onInverseSurface: palette.background,
        inversePrimary: palette.background,
      );

  static TextTheme _textTheme(
    Brightness brightness,
    Locale? locale,
    Color foreground,
  ) {
    final naturalSpacing = _needsNaturalSpacing(locale);
    return ThemeData(brightness: brightness).textTheme
        .copyWith(
          displayLarge: TextStyle(
            color: foreground,
            fontSize: 52,
            height: naturalSpacing ? 1.25 : 1.05,
            letterSpacing: naturalSpacing ? 0 : -2.2,
            fontWeight: FontWeight.w700,
          ),
          headlineLarge: TextStyle(
            color: foreground,
            fontSize: 36,
            height: naturalSpacing ? 1.25 : 1.1,
            letterSpacing: naturalSpacing ? 0 : -1.3,
            fontWeight: FontWeight.w700,
          ),
          headlineMedium: TextStyle(
            color: foreground,
            fontSize: 28,
            height: naturalSpacing ? 1.25 : 1.16,
            letterSpacing: naturalSpacing ? 0 : -0.75,
            fontWeight: FontWeight.w700,
          ),
          titleLarge: TextStyle(
            color: foreground,
            fontSize: 21,
            fontWeight: FontWeight.w700,
          ),
          bodyLarge: TextStyle(color: foreground, fontSize: 15, height: 1.5),
          bodyMedium: TextStyle(color: foreground, fontSize: 14, height: 1.5),
          labelLarge: TextStyle(
            color: foreground,
            fontWeight: FontWeight.w700,
            letterSpacing: naturalSpacing ? 0 : 0.1,
          ),
        )
        .apply(
          fontFamily: 'Archivo',
          fontFamilyFallback: _fontFallback(locale),
        );
  }

  static FilledButtonThemeData _filledButtons(
    Locale? locale,
    ColorScheme scheme,
    _Palette palette,
  ) => FilledButtonThemeData(
    style:
        FilledButton.styleFrom(
          backgroundColor: signal,
          foregroundColor: brand,
          disabledBackgroundColor: signal.withValues(
            alpha: palette.isDark ? 0.18 : 0.3,
          ),
          disabledForegroundColor: scheme.onSurface.withValues(alpha: 0.55),
          minimumSize: const Size(0, 46),
          padding: const EdgeInsets.symmetric(horizontal: 22, vertical: 14),
          textStyle: TextStyle(
            fontFamily: 'Archivo',
            fontFamilyFallback: _fontFallback(locale),
            fontWeight: FontWeight.w700,
          ),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(6)),
        ).copyWith(
          side: WidgetStateProperty.fromMap({
            // Inside the fill, on gold as on red: around it, gold and the
            // light text color of the dark theme are too close.
            WidgetState.focused: const BorderSide(
              color: brand,
              width: 2,
              strokeAlign: -3,
            ),
            WidgetState.any: palette.highContrast
                ? BorderSide(color: palette.border)
                : null,
          }),
        ),
  );

  static OutlinedButtonThemeData _outlinedButtons(_Palette palette) =>
      OutlinedButtonThemeData(
        style:
            OutlinedButton.styleFrom(
              minimumSize: const Size(0, 46),
              padding: const EdgeInsets.symmetric(horizontal: 18, vertical: 12),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(6),
              ),
            ).copyWith(
              side: WidgetStateProperty.fromMap({
                WidgetState.focused: palette.focusSide,
                WidgetState.any: BorderSide(color: palette.border),
              }),
            ),
      );

  static TextButtonThemeData _textButtons(_Palette palette) =>
      TextButtonThemeData(
        style:
            TextButton.styleFrom(
              minimumSize: const Size(0, 44),
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(6),
              ),
            ).copyWith(
              side: WidgetStateProperty.fromMap({
                WidgetState.focused: palette.focusSide,
              }),
            ),
      );
}

typedef _Palette = ({
  bool isDark,
  bool highContrast,
  Color background,
  Color surface,
  Color surfaceMuted,
  Color foreground,
  Color border,
  Color separator,
  BorderSide focusSide,
});

/// The gold tile at the head of a panel.
Widget panelIcon(IconData icon) => Container(
  width: 40,
  height: 40,
  decoration: BoxDecoration(
    color: AppTheme.signal.withValues(alpha: 0.18),
    borderRadius: BorderRadius.circular(12),
  ),
  child: Icon(icon, size: 20),
);
