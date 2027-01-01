import 'package:fl_chart/fl_chart.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/providers.dart';
import '../../core/theme.dart';
import '../../widgets/soc_widgets.dart';

class MetricsScreen extends ConsumerWidget {
  const MetricsScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final metricsAsync = ref.watch(metricsProvider);

    return metricsAsync.when(
      loading: () => const Center(child: CircularProgressIndicator(color: SocColors.cyan)),
      error: (e, _) => EmptyStateView(icon: Icons.error_outline, title: 'Metrics Unavailable', message: '$e'),
      data: (m) {
        final isOrg = m['is_organizer_test_set'] == true;
        final label = (m['benchmark_label'] ?? 'Internal Synthetic Benchmark').toString();
        final precision = (m['precision'] ?? 0).toDouble();
        final recall = (m['recall'] ?? 0).toDouble();
        final f1 = (m['f1'] ?? 0).toDouble();
        final fpr = (m['fpr'] ?? 0).toDouble();
        final auc = (m['roc_auc'] ?? 0).toDouble();
        final corrAcc = (m['correlation_accuracy'] ?? 0).toDouble();
        final corrN = m['correlation_scenarios_tested'] ?? 0;

        final cm = (m['confusion_matrix'] as List? ?? [[0, 0], [0, 0]]);
        final tn = cm[0][0];
        final fp = cm[0][1];
        final fn = cm[1][0];
        final tp = cm[1][1];

        final latency = Map<String, dynamic>.from(m['latency'] ?? {});
        final samples = (latency['samples_ms'] as List? ?? []).map((e) => (e as num).toDouble()).toList();
        final modelsMap = Map<String, dynamic>.from(m['model_metrics'] ?? {});

        return ListView(
          children: [
            Row(
              children: [
                const Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text('Detection Benchmarks & Latency', style: TextStyle(fontSize: 22, fontWeight: FontWeight.w800)),
                      SizedBox(height: 4),
                      Text(
                        'Real measured end-to-end processing latency and holdout classification metrics.',
                        style: TextStyle(fontSize: 13, color: SocColors.textSecondary),
                      ),
                    ],
                  ),
                ),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
                  decoration: BoxDecoration(
                    color: (isOrg ? SocColors.low : SocColors.high).withOpacity(0.14),
                    borderRadius: BorderRadius.circular(999),
                    border: Border.all(color: isOrg ? SocColors.low : SocColors.high),
                  ),
                  child: Text(
                    label,
                    style: TextStyle(
                      fontSize: 11,
                      fontWeight: FontWeight.w700,
                      color: isOrg ? SocColors.low : SocColors.high,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 16),
            LayoutBuilder(builder: (context, constraints) {
              final cols = constraints.maxWidth >= 900 ? 4 : 2;
              return GridView.count(
                shrinkWrap: true,
                physics: const NeverScrollableScrollPhysics(),
                crossAxisCount: cols,
                mainAxisSpacing: 12,
                crossAxisSpacing: 12,
                childAspectRatio: cols == 4 ? 1.55 : 1.35,
                children: [
                  KpiStatCard(
                    title: 'Precision',
                    value: '${(precision * 100).toStringAsFixed(1)}%',
                    subtitle: 'F1 ${(f1 * 100).toStringAsFixed(1)}% · AUC ${auc.toStringAsFixed(3)}',
                    icon: Icons.verified_rounded,
                    accent: SocColors.cyan,
                  ),
                  KpiStatCard(
                    title: 'Recall',
                    value: '${(recall * 100).toStringAsFixed(1)}%',
                    subtitle: 'False Positive Rate ${(fpr * 100).toStringAsFixed(2)}%',
                    icon: Icons.track_changes_rounded,
                    accent: SocColors.teal,
                  ),
                  KpiStatCard(
                    title: 'Correlation Accuracy',
                    value: '${(corrAcc * 100).toStringAsFixed(0)}%',
                    subtitle: '$corrN multi-stage scenarios',
                    icon: Icons.hub_rounded,
                    accent: SocColors.low,
                  ),
                  KpiStatCard(
                    title: 'Latency (p50 / p95)',
                    value: '${(latency['p50_ms'] ?? 0).toStringAsFixed(0)} ms',
                    subtitle: 'p95 ${(latency['p95_ms'] ?? 0).toStringAsFixed(0)} ms · n=${latency['count'] ?? 0}',
                    icon: Icons.speed_rounded,
                    accent: SocColors.high,
                  ),
                ],
              );
            }),
            const SizedBox(height: 16),
            LayoutBuilder(builder: (context, constraints) {
              final wide = constraints.maxWidth >= 860;
              final cmCard = GlassCard(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text('Combined URL Confusion Matrix', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
                    const SizedBox(height: 12),
                    Table(
                      border: TableBorder.all(color: SocColors.border, borderRadius: BorderRadius.circular(8)),
                      children: [
                        const TableRow(children: [
                          Padding(padding: EdgeInsets.all(10), child: Text('Actual \\ Pred', style: TextStyle(fontSize: 11, color: SocColors.textMuted))),
                          Padding(padding: EdgeInsets.all(10), child: Text('Benign', textAlign: TextAlign.center, style: TextStyle(fontWeight: FontWeight.w700))),
                          Padding(padding: EdgeInsets.all(10), child: Text('Malicious', textAlign: TextAlign.center, style: TextStyle(fontWeight: FontWeight.w700))),
                        ]),
                        TableRow(children: [
                          const Padding(padding: EdgeInsets.all(10), child: Text('Benign', style: TextStyle(fontWeight: FontWeight.w600))),
                          _CmCell(value: '$tn', label: 'TN', color: SocColors.low),
                          _CmCell(value: '$fp', label: 'FP', color: SocColors.high),
                        ]),
                        TableRow(children: [
                          const Padding(padding: EdgeInsets.all(10), child: Text('Malicious', style: TextStyle(fontWeight: FontWeight.w600))),
                          _CmCell(value: '$fn', label: 'FN', color: SocColors.critical),
                          _CmCell(value: '$tp', label: 'TP', color: SocColors.cyan),
                        ]),
                      ],
                    ),
                    const SizedBox(height: 12),
                    Text(
                      isOrg
                          ? 'Evaluated on the official organizer test set.'
                          : 'Note: Prototype scores reflect synthetic template data until real Kaggle/organizer datasets are loaded into ml/artifacts/.',
                      style: const TextStyle(fontSize: 11.5, color: SocColors.textMuted),
                    ),
                  ],
                ),
              );

              final latCard = GlassCard(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text('Alert-Processing Latency (ms)', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
                    const SizedBox(height: 14),
                    SizedBox(
                      height: 190,
                      child: samples.isEmpty
                          ? const Center(
                              child: Text(
                                'Run the demo or scan an artifact to record live latency.',
                                style: TextStyle(color: SocColors.textMuted),
                              ),
                            )
                          : BarChart(
                              BarChartData(
                                gridData: const FlGridData(show: true, drawVerticalLine: false),
                                borderData: FlBorderData(show: false),
                                titlesData: const FlTitlesData(
                                  topTitles: AxisTitles(sideTitles: SideTitles(showTitles: false)),
                                  rightTitles: AxisTitles(sideTitles: SideTitles(showTitles: false)),
                                  bottomTitles: AxisTitles(sideTitles: SideTitles(showTitles: false)),
                                ),
                                barGroups: List.generate(
                                  samples.length,
                                  (i) => BarChartGroupData(
                                    x: i,
                                    barRods: [
                                      BarChartRodData(
                                        toY: samples[i],
                                        width: 10,
                                        color: samples[i] < 2000 ? SocColors.cyan : SocColors.critical,
                                        borderRadius: BorderRadius.circular(4),
                                      ),
                                    ],
                                  ),
                                ),
                              ),
                            ),
                    ),
                  ],
                ),
              );

              if (wide) {
                return Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(flex: 5, child: cmCard),
                    const SizedBox(width: 14),
                    Expanded(flex: 6, child: latCard),
                  ],
                );
              }
              return Column(children: [cmCard, const SizedBox(height: 12), latCard]);
            }),
            const SizedBox(height: 14),
            GlassCard(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('Per-Model Benchmark Comparison', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
                  const SizedBox(height: 10),
                  ...modelsMap.entries.map((entry) {
                    final d = Map<String, dynamic>.from(entry.value);
                    return Container(
                      margin: const EdgeInsets.only(bottom: 8),
                      padding: const EdgeInsets.all(12),
                      decoration: BoxDecoration(
                        color: SocColors.surfaceElevated,
                        borderRadius: BorderRadius.circular(10),
                        border: Border.all(color: SocColors.border),
                      ),
                      child: Row(
                        children: [
                          Expanded(
                            child: Text(entry.key, style: SocTheme.mono(size: 12, color: SocColors.cyan, weight: FontWeight.w700)),
                          ),
                          Text(
                            'P: ${((d['precision'] ?? 0) * 100).toStringAsFixed(1)}%  ·  '
                            'R: ${((d['recall'] ?? 0) * 100).toStringAsFixed(1)}%  ·  '
                            'F1: ${((d['f1'] ?? 0) * 100).toStringAsFixed(1)}%  ·  '
                            'FPR: ${((d['fpr'] ?? 0) * 100).toStringAsFixed(2)}%',
                            style: SocTheme.mono(size: 11, color: SocColors.textPrimary),
                          ),
                        ],
                      ),
                    );
                  }),
                ],
              ),
            ),
          ],
        );
      },
    );
  }
}

class _CmCell extends StatelessWidget {
  final String value;
  final String label;
  final Color color;

  const _CmCell({required this.value, required this.label, required this.color});

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(vertical: 14),
      color: color.withOpacity(0.12),
      child: Column(
        children: [
          Text(value, style: TextStyle(fontSize: 20, fontWeight: FontWeight.w800, color: color)),
          Text(label, style: SocTheme.mono(size: 10, color: SocColors.textSecondary)),
        ],
      ),
    );
  }
}
