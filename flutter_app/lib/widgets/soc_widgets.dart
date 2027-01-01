import 'dart:math' as math;
import 'package:flutter/material.dart';

import '../core/models.dart';
import '../core/theme.dart';

class GlassCard extends StatelessWidget {
  final Widget child;
  final EdgeInsetsGeometry padding;
  final Color? borderColor;
  final VoidCallback? onTap;

  const GlassCard({
    super.key,
    required this.child,
    this.padding = const EdgeInsets.all(16),
    this.borderColor,
    this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final content = Container(
      padding: padding,
      decoration: BoxDecoration(
        color: SocColors.surface.withOpacity(0.94),
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: borderColor ?? SocColors.border, width: 1),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withOpacity(0.28),
            blurRadius: 16,
            offset: const Offset(0, 6),
          ),
        ],
      ),
      child: child,
    );
    if (onTap == null) return content;
    return Material(
      color: Colors.transparent,
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(14),
        child: content,
      ),
    );
  }
}

class SeverityChip extends StatelessWidget {
  final String severity;
  final bool compact;

  const SeverityChip({super.key, required this.severity, this.compact = false});

  @override
  Widget build(BuildContext context) {
    final color = SocColors.forSeverity(severity);
    return Container(
      padding: EdgeInsets.symmetric(
        horizontal: compact ? 8 : 10,
        vertical: compact ? 3 : 5,
      ),
      decoration: BoxDecoration(
        color: color.withOpacity(0.14),
        borderRadius: BorderRadius.circular(999),
        border: Border.all(color: color.withOpacity(0.75)),
      ),
      child: Text(
        severity.toUpperCase(),
        style: TextStyle(
          color: color,
          fontSize: compact ? 10 : 11,
          fontWeight: FontWeight.w700,
          letterSpacing: 0.6,
        ),
      ),
    );
  }
}

class SafetyBadge extends StatelessWidget {
  final String label;

  const SafetyBadge({super.key, this.label = 'INERT — not visited'});

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
      decoration: BoxDecoration(
        color: SocColors.low.withOpacity(0.12),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: SocColors.low.withOpacity(0.75)),
      ),
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          const Icon(Icons.verified_user_rounded, size: 14, color: SocColors.low),
          const SizedBox(width: 6),
          Text(
            label,
            style: SocTheme.mono(size: 11, color: SocColors.low, weight: FontWeight.w600),
          ),
        ],
      ),
    );
  }
}

class KpiStatCard extends StatelessWidget {
  final String title;
  final String value;
  final String subtitle;
  final IconData icon;
  final Color accent;

  const KpiStatCard({
    super.key,
    required this.title,
    required this.value,
    required this.subtitle,
    required this.icon,
    this.accent = SocColors.cyan,
  });

  @override
  Widget build(BuildContext context) {
    return MergeSemantics(
      child: GlassCard(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Row(
              children: [
                ExcludeSemantics(
                  child: Container(
                    padding: const EdgeInsets.all(8),
                    decoration: BoxDecoration(
                      color: accent.withOpacity(0.14),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Icon(icon, size: 18, color: accent),
                  ),
                ),
                const Spacer(),
                ExcludeSemantics(
                  child: Container(
                    width: 8,
                    height: 8,
                    decoration: BoxDecoration(
                      color: accent,
                      shape: BoxShape.circle,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 14),
            Text(
              value,
              style: const TextStyle(
                fontSize: 28,
                fontWeight: FontWeight.w800,
                color: SocColors.textPrimary,
                letterSpacing: -0.5,
              ),
            ),
            const SizedBox(height: 4),
            Text(
              title,
              style: const TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: SocColors.textSecondary,
              ),
            ),
            const SizedBox(height: 2),
            Text(
              subtitle,
              style: const TextStyle(fontSize: 11, color: SocColors.textMuted),
            ),
          ],
        ),
      ),
    );
  }
}

class RiskGauge extends StatelessWidget {
  final double probability;
  final String label;
  final double size;

  const RiskGauge({
    super.key,
    required this.probability,
    required this.label,
    this.size = 160,
  });

  @override
  Widget build(BuildContext context) {
    final clamped = probability.clamp(0.0, 1.0);
    final color = clamped >= 0.8
        ? SocColors.critical
        : clamped >= 0.6
            ? SocColors.high
            : clamped >= 0.35
                ? SocColors.medium
                : SocColors.low;

    return Semantics(
      label: 'Risk score ${(clamped * 100).toStringAsFixed(1)} percent, $label',
      child: ExcludeSemantics(
        child: TweenAnimationBuilder<double>(
          tween: Tween(begin: 0, end: clamped),
          duration: const Duration(milliseconds: 700),
          curve: Curves.easeOutCubic,
          builder: (context, val, _) {
            return SizedBox(
              width: size,
              height: size,
              child: CustomPaint(
                painter: _GaugePainter(progress: val, color: color),
                child: Center(
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Text(
                        '${(val * 100).toStringAsFixed(1)}%',
                        style: TextStyle(
                          fontSize: size * 0.19,
                          fontWeight: FontWeight.w800,
                          color: color,
                        ),
                      ),
                      Text(
                        label.toUpperCase(),
                        style: TextStyle(
                          fontSize: 10,
                          fontWeight: FontWeight.w700,
                          letterSpacing: 1.0,
                          color: SocColors.textSecondary,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            );
          },
        ),
      ),
    );
  }
}

class _GaugePainter extends CustomPainter {
  final double progress;
  final Color color;

  _GaugePainter({required this.progress, required this.color});

  @override
  void paint(Canvas canvas, Size size) {
    final center = Offset(size.width / 2, size.height / 2);
    final radius = (size.width / 2) - 12;
    const startAngle = math.pi * 0.75;
    const sweepTotal = math.pi * 1.5;

    final trackPaint = Paint()
      ..color = SocColors.border
      ..style = PaintingStyle.stroke
      ..strokeWidth = 12
      ..strokeCap = StrokeCap.round;

    final activePaint = Paint()
      ..color = color
      ..style = PaintingStyle.stroke
      ..strokeWidth = 12
      ..strokeCap = StrokeCap.round;

    canvas.drawArc(
      Rect.fromCircle(center: center, radius: radius),
      startAngle,
      sweepTotal,
      false,
      trackPaint,
    );
    canvas.drawArc(
      Rect.fromCircle(center: center, radius: radius),
      startAngle,
      sweepTotal * progress,
      false,
      activePaint,
    );
  }

  @override
  bool shouldRepaint(covariant _GaugePainter old) =>
      old.progress != progress || old.color != color;
}

class ModelBreakdownPanel extends StatelessWidget {
  final List<ModelScoreDetail> models;

  const ModelBreakdownPanel({super.key, required this.models});

  @override
  Widget build(BuildContext context) {
    if (models.isEmpty) {
      return const Text(
        'No model breakdown available for this artifact.',
        style: TextStyle(color: SocColors.textMuted),
      );
    }
    return Column(
      children: models.map((m) {
        final pct = (m.probability * 100).clamp(0, 100);
        final color = m.probability >= 0.75
            ? SocColors.critical
            : m.probability >= 0.5
                ? SocColors.high
                : SocColors.low;
        return Container(
          margin: const EdgeInsets.only(bottom: 10),
          padding: const EdgeInsets.all(12),
          decoration: BoxDecoration(
            color: SocColors.surfaceElevated,
            borderRadius: BorderRadius.circular(10),
            border: Border.all(color: SocColors.border),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: Text(
                      m.modelName,
                      style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 13),
                    ),
                  ),
                  Text(
                    '${pct.toStringAsFixed(1)}% · ${m.predictedLabel.toUpperCase()}',
                    style: SocTheme.mono(size: 11, color: color, weight: FontWeight.w700),
                  ),
                ],
              ),
              const SizedBox(height: 6),
              ClipRRect(
                borderRadius: BorderRadius.circular(6),
                child: LinearProgressIndicator(
                  value: m.probability.clamp(0.0, 1.0),
                  minHeight: 6,
                  backgroundColor: SocColors.border,
                  valueColor: AlwaysStoppedAnimation(color),
                ),
              ),
              const SizedBox(height: 6),
              Text(
                '${m.architecture}  |  ${m.runtime}',
                style: SocTheme.mono(size: 10, color: SocColors.textMuted),
              ),
              if (m.classProbabilities.length > 2) ...[
                const SizedBox(height: 8),
                Wrap(
                  spacing: 6,
                  runSpacing: 6,
                  children: m.classProbabilities.entries
                      .map(
                        (e) => Container(
                          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
                          decoration: BoxDecoration(
                            color: SocColors.bg,
                            borderRadius: BorderRadius.circular(6),
                            border: Border.all(color: SocColors.border),
                          ),
                          child: Text(
                            '${e.key}: ${(e.value * 100).toStringAsFixed(1)}%',
                            style: SocTheme.mono(size: 10, color: SocColors.textSecondary),
                          ),
                        ),
                      )
                      .toList(),
                ),
              ],
              if (m.topFeatures.isNotEmpty) ...[
                const SizedBox(height: 6),
                Text(
                  'Signals: ${m.topFeatures.join(' · ')}',
                  style: const TextStyle(fontSize: 11, color: SocColors.textSecondary),
                ),
              ],
            ],
          ),
        );
      }).toList(),
    );
  }
}

class EmptyStateView extends StatelessWidget {
  final IconData icon;
  final String title;
  final String message;
  final Widget? action;

  const EmptyStateView({
    super.key,
    required this.icon,
    required this.title,
    required this.message,
    this.action,
  });

  @override
  Widget build(BuildContext context) {
    return Center(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 460),
        child: GlassCard(
          padding: const EdgeInsets.all(28),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Icon(icon, size: 42, color: SocColors.cyan.withOpacity(0.8)),
              const SizedBox(height: 14),
              Text(title, style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w700)),
              const SizedBox(height: 8),
              Text(
                message,
                textAlign: TextAlign.center,
                style: const TextStyle(color: SocColors.textSecondary, height: 1.4),
              ),
              if (action != null) ...[
                const SizedBox(height: 16),
                action!,
              ],
            ],
          ),
        ),
      ),
    );
  }
}

class OfflineBanner extends StatelessWidget {
  final String message;
  final VoidCallback onRetry;

  const OfflineBanner({super.key, required this.message, required this.onRetry});

  @override
  Widget build(BuildContext context) {
    return Container(
      margin: const EdgeInsets.only(bottom: 14),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: BoxDecoration(
        color: SocColors.critical.withOpacity(0.14),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: SocColors.critical.withOpacity(0.6)),
      ),
      child: Row(
        children: [
          const Icon(Icons.cloud_off_rounded, size: 18, color: SocColors.critical),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              message,
              style: SocTheme.mono(size: 11, color: SocColors.textPrimary),
            ),
          ),
          TextButton.icon(
            onPressed: onRetry,
            icon: const Icon(Icons.refresh, size: 16, color: SocColors.cyan),
            label: const Text('Retry', style: TextStyle(color: SocColors.cyan)),
          ),
        ],
      ),
    );
  }
}
