import 'package:flutter/material.dart';
import 'package:google_fonts/google_fonts.dart';

class SocColors {
  static const Color bg = Color(0xFF0B0F14);
  static const Color surface = Color(0xFF111821);
  static const Color surfaceElevated = Color(0xFF16202C);
  static const Color border = Color(0xFF213042);
  static const Color borderGlow = Color(0xFF00E5FF);

  static const Color cyan = Color(0xFF00E5FF);
  static const Color teal = Color(0xFF14B8A6);
  static const Color blue = Color(0xFF38BDF8);

  static const Color critical = Color(0xFFEF4444);
  static const Color high = Color(0xFFF59E0B);
  static const Color medium = Color(0xFF00E5FF);
  static const Color low = Color(0xFF10B981);

  static const Color textPrimary = Color(0xFFE6EDF3);
  static const Color textSecondary = Color(0xFF94A3B8);
  static const Color textMuted = Color(0xFF8B9BB0);

  static Color forSeverity(String sev) {
    switch (sev.toUpperCase()) {
      case 'CRITICAL':
        return critical;
      case 'HIGH':
        return high;
      case 'MEDIUM':
        return medium;
      default:
        return low;
    }
  }
}

class SocTheme {
  static TextStyle mono({
    double size = 12,
    Color color = SocColors.textPrimary,
    FontWeight weight = FontWeight.w500,
  }) {
    return GoogleFonts.jetBrainsMono(
      fontSize: size,
      color: color,
      fontWeight: weight,
    );
  }

  static ThemeData dark() {
    final base = ThemeData.dark(useMaterial3: true);
    final textTheme = GoogleFonts.interTextTheme(base.textTheme).apply(
      bodyColor: SocColors.textPrimary,
      displayColor: SocColors.textPrimary,
    );

    return base.copyWith(
      scaffoldBackgroundColor: SocColors.bg,
      colorScheme: const ColorScheme.dark(
        primary: SocColors.cyan,
        secondary: SocColors.teal,
        surface: SocColors.surface,
        error: SocColors.critical,
        onPrimary: Color(0xFF041016),
        onSecondary: Color(0xFF041016),
        onSurface: SocColors.textPrimary,
      ),
      textTheme: textTheme,
      cardTheme: CardTheme(
        color: SocColors.surface,
        elevation: 0,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: const BorderSide(color: SocColors.border),
        ),
      ),
      appBarTheme: const AppBarTheme(
        backgroundColor: SocColors.bg,
        elevation: 0,
        scrolledUnderElevation: 0,
        foregroundColor: SocColors.textPrimary,
      ),
      dividerTheme: const DividerThemeData(
        color: SocColors.border,
        thickness: 1,
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: SocColors.surfaceElevated,
        hintStyle: const TextStyle(color: SocColors.textMuted),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: SocColors.border),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: SocColors.border),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: SocColors.cyan, width: 1.4),
        ),
      ),
      snackBarTheme: SnackBarThemeData(
        backgroundColor: SocColors.surfaceElevated,
        contentTextStyle: const TextStyle(color: SocColors.textPrimary),
        behavior: SnackBarBehavior.floating,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(10),
          side: const BorderSide(color: SocColors.border),
        ),
      ),
    );
  }
}
