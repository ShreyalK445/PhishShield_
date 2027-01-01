import 'package:fl_chart/fl_chart.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/providers.dart';
import '../../core/strings.dart';
import '../../core/theme.dart';
import '../../widgets/soc_widgets.dart';

class DashboardScreen extends ConsumerWidget {
  const DashboardScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final summaryAsync = ref.watch(dashboardSummaryProvider);

    return summaryAsync.when(
      loading: () => const Center(child: CircularProgressIndicator(color: SocColors.cyan)),
      error: (err, _) => EmptyStateView(
        icon: Icons.cloud_off_rounded,
        title: 'SOC Telemetry Unavailable',
        message: 'Could not reach PhishShield API.\n$err',
        action: FilledButton.icon(
          onPressed: () => refreshAllSocData(ref),
          icon: const Icon(Icons.refresh),
          label: const Text('Retry'),
        ),
      ),
      data: (s) {
        return ListView(
          children: [
            Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text(
                        'Security Operations Overview',
                        style: TextStyle(fontSize: 22, fontWeight: FontWeight.w800, letterSpacing: -0.4),
                      ),
                      const SizedBox(height: 4),
                      Text(
                        'Unified pipeline: Message NLP · Offline QR · URL Threat MLP · Log Anomaly Correlation',
                        style: const TextStyle(fontSize: 13, color: SocColors.textSecondary),
                      ),
                    ],
                  ),
                ),
                const SafetyBadge(),
                const SizedBox(width: 8),
                IconButton(
                  tooltip: 'Refresh Telemetry',
                  onPressed: () => refreshAllSocData(ref),
                  icon: const Icon(Icons.refresh_rounded, color: SocColors.cyan),
                ),
              ],
            ),
            const SizedBox(height: 18),
            LayoutBuilder(builder: (context, constraints) {
              final cols = constraints.maxWidth >= 900 ? 4 : 2;
              return GridView.count(
                shrinkWrap: true,
                physics: const NeverScrollableScrollPhysics(),
                crossAxisCount: cols,
                mainAxisSpacing: 12,
                crossAxisSpacing: 12,
                childAspectRatio: cols == 4 ? 1.5 : 1.35,
                children: [
                  KpiStatCard(
                    title: AppStrings.kpiMessages,
                    value: '${s.messagesScanned}',
                    subtitle: 'Avg latency ${s.avgLatencyMs.toStringAsFixed(0)} ms',
                    icon: Icons.mark_email_read_rounded,
                    accent: SocColors.cyan,
                  ),
                  KpiStatCard(
                    title: AppStrings.kpiQrs,
                    value: '${s.qrsDecoded}',
                    subtitle: 'Decoded offline (inert)',
                    icon: Icons.qr_code_2_rounded,
                    accent: SocColors.teal,
                  ),
                  KpiStatCard(
                    title: AppStrings.kpiPhishing,
                    value: '${s.phishingHits}',
                    subtitle: '${s.logAnomalies} log anomalies flagged',
                    icon: Icons.phishing_rounded,
                    accent: SocColors.high,
                  ),
                  KpiStatCard(
                    title: AppStrings.kpiIncidents,
                    value: '${s.openIncidents}',
                    subtitle: '${s.consolidatedAlertsTotal} raw alerts consolidated',
                    icon: Icons.hub_rounded,
                    accent: SocColors.critical,
                  ),
                ],
              );
            }),
            const SizedBox(height: 16),
            LayoutBuilder(builder: (context, constraints) {
              final wide = constraints.maxWidth >= 880;
              final trendCard = GlassCard(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        const Text(AppStrings.trendTitle, style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
                        const Spacer(),
                        _LegendDot(color: SocColors.cyan, label: 'Phishing'),
                        const SizedBox(width: 12),
                        _LegendDot(color: SocColors.high, label: 'Anomalies'),
                      ],
                    ),
                    const SizedBox(height: 18),
                    SizedBox(
                      height: 220,
                      child: BarChart(
                        BarChartData(
                          alignment: BarChartAlignment.spaceAround,
                          gridData: FlGridData(
                            show: true,
                            drawVerticalLine: false,
                            getDrawingHorizontalLine: (_) =>
                                const FlLine(color: SocColors.border, strokeWidth: 1),
                          ),
                          borderData: FlBorderData(show: false),
                          titlesData: FlTitlesData(
                            topTitles: const AxisTitles(sideTitles: SideTitles(showTitles: false)),
                            rightTitles: const AxisTitles(sideTitles: SideTitles(showTitles: false)),
                            leftTitles: AxisTitles(
                              sideTitles: SideTitles(
                                showTitles: true,
                                reservedSize: 28,
                                getTitlesWidget: (val, _) => Text(
                                  val.toInt().toString(),
                                  style: SocTheme.mono(size: 10, color: SocColors.textMuted),
                                ),
                              ),
                            ),
                            bottomTitles: AxisTitles(
                              sideTitles: SideTitles(
                                showTitles: true,
                                getTitlesWidget: (val, _) {
                                  final idx = val.toInt();
                                  if (idx < 0 || idx >= s.trend24h.length) return const SizedBox();
                                  return Padding(
                                    padding: const EdgeInsets.only(top: 6),
                                    child: Text(
                                      s.trend24h[idx]['label'].toString(),
                                      style: SocTheme.mono(size: 10, color: SocColors.textMuted),
                                    ),
                                  );
                                },
                              ),
                            ),
                          ),
                          barGroups: List.generate(s.trend24h.length, (i) {
                            final row = s.trend24h[i];
                            final p = (row['phishing'] ?? 0).toDouble();
                            final a = (row['anomalies'] ?? 0).toDouble();
                            return BarChartGroupData(
                              x: i,
                              barRods: [
                                BarChartRodData(toY: p, color: SocColors.cyan, width: 10, borderRadius: BorderRadius.circular(4)),
                                BarChartRodData(toY: a, color: SocColors.high, width: 10, borderRadius: BorderRadius.circular(4)),
                              ],
                            );
                          }),
                        ),
                      ),
                    ),
                  ],
                ),
              );

              final modelsCard = GlassCard(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(AppStrings.modelsTitle, style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
                    const SizedBox(height: 12),
                    ...s.activeModels.map((m) {
                      final ready = m['ready'] == true;
                      return Container(
                        margin: const EdgeInsets.only(bottom: 10),
                        padding: const EdgeInsets.all(10),
                        decoration: BoxDecoration(
                          color: SocColors.surfaceElevated,
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: SocColors.border),
                        ),
                        child: Row(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Icon(
                              ready ? Icons.check_circle_rounded : Icons.error_outline_rounded,
                              size: 17,
                              color: ready ? SocColors.low : SocColors.high,
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(m['name'].toString(), style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 12.5)),
                                  const SizedBox(height: 2),
                                  Text(m['architecture'].toString(), style: const TextStyle(fontSize: 11, color: SocColors.textSecondary)),
                                  const SizedBox(height: 2),
                                  Text(
                                    'Runtime: ${m['runtime']}',
                                    style: SocTheme.mono(size: 10, color: SocColors.cyan),
                                  ),
                                ],
                              ),
                            ),
                          ],
                        ),
                      );
                    }),
                  ],
                ),
              );

              if (wide) {
                return Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(flex: 6, child: trendCard),
                    const SizedBox(width: 14),
                    Expanded(flex: 5, child: modelsCard),
                  ],
                );
              }
              return Column(children: [trendCard, const SizedBox(height: 14), modelsCard]);
            }),
            const SizedBox(height: 16),
            GlassCard(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Row(
                    children: [
                      const Text(AppStrings.alertsFeedTitle, style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
                      const Spacer(),
                      TextButton(
                        onPressed: () => context.go('/incidents'),
                        child: const Text('View Incidents →', style: TextStyle(color: SocColors.cyan)),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  if (s.latestAlerts.isEmpty)
                    const Padding(
                      padding: EdgeInsets.symmetric(vertical: 20),
                      child: Text(AppStrings.emptyAlerts, style: TextStyle(color: SocColors.textSecondary)),
                    )
                  else
                    ...s.latestAlerts.map((a) => Container(
                          margin: const EdgeInsets.only(bottom: 8),
                          padding: const EdgeInsets.all(12),
                          decoration: BoxDecoration(
                            color: SocColors.surfaceElevated,
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(color: SocColors.border),
                          ),
                          child: Row(
                            children: [
                              SeverityChip(severity: a.severity, compact: true),
                              const SizedBox(width: 12),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(a.title, style: const TextStyle(fontWeight: FontWeight.w600, fontSize: 13)),
                                    const SizedBox(height: 2),
                                    Text(
                                      '${a.alertType} · ${a.entity} · ${a.explanation}',
                                      maxLines: 2,
                                      overflow: TextOverflow.ellipsis,
                                      style: const TextStyle(fontSize: 11.5, color: SocColors.textSecondary),
                                    ),
                                  ],
                                ),
                              ),
                              const SizedBox(width: 8),
                              Text(
                                '${(a.riskScore * 100).toStringAsFixed(0)}%',
                                style: SocTheme.mono(
                                  size: 12,
                                  color: SocColors.forSeverity(a.severity),
                                  weight: FontWeight.w700,
                                ),
                              ),
                            ],
                          ),
                        )),
                ],
              ),
            ),
          ],
        );
      },
    );
  }
}

class _LegendDot extends StatelessWidget {
  final Color color;
  final String label;

  const _LegendDot({required this.color, required this.label});

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        Container(width: 8, height: 8, decoration: BoxDecoration(color: color, shape: BoxShape.circle)),
        const SizedBox(width: 5),
        Text(label, style: const TextStyle(fontSize: 11, color: SocColors.textSecondary)),
      ],
    );
  }
}
