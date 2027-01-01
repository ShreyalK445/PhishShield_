import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/models.dart';
import '../../core/providers.dart';
import '../../core/strings.dart';
import '../../core/theme.dart';
import '../../widgets/soc_widgets.dart';

class AnomaliesScreen extends ConsumerStatefulWidget {
  const AnomaliesScreen({super.key});

  @override
  ConsumerState<AnomaliesScreen> createState() => _AnomaliesScreenState();
}

class _AnomaliesScreenState extends ConsumerState<AnomaliesScreen> {
  bool _onlyAnomalies = false;

  @override
  Widget build(BuildContext context) {
    final logsAsync = ref.watch(logsProvider);

    return logsAsync.when(
      loading: () => const Center(child: CircularProgressIndicator(color: SocColors.cyan)),
      error: (e, _) => EmptyStateView(icon: Icons.error_outline, title: 'Log Error', message: '$e'),
      data: (allLogs) {
        if (allLogs.isEmpty) {
          return const EmptyStateView(
            icon: Icons.travel_explore_rounded,
            title: 'No Log Events Loaded',
            message: AppStrings.emptyAnomalies,
          );
        }

        final logs = _onlyAnomalies ? allLogs.where((l) => l.isAnomaly).toList() : allLogs;
        LogAnomalyItem? travelCase;
        for (final l in allLogs) {
          if (l.travelInfo != null && l.travelInfo!['is_impossible'] == true) {
            travelCase = l;
            break;
          }
        }

        return ListView(
          children: [
            Row(
              children: [
                const Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text('Authentication Log Anomalies', style: TextStyle(fontSize: 22, fontWeight: FontWeight.w800)),
                      SizedBox(height: 4),
                      Text(
                        'Isolation Forest + deterministic impossible-travel (> 900 km/h), new-country, and off-hour rules.',
                        style: TextStyle(fontSize: 13, color: SocColors.textSecondary),
                      ),
                    ],
                  ),
                ),
                FilterChip(
                  selected: _onlyAnomalies,
                  label: const Text('Flagged Only'),
                  selectedColor: SocColors.critical.withOpacity(0.22),
                  onSelected: (v) => setState(() => _onlyAnomalies = v),
                ),
              ],
            ),
            const SizedBox(height: 16),
            if (travelCase != null) ...[
              _ImpossibleTravelCard(item: travelCase),
              const SizedBox(height: 14),
            ],
            GlassCard(
              padding: const EdgeInsets.all(12),
              child: SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: DataTable(
                  headingTextStyle: const TextStyle(fontWeight: FontWeight.w700, fontSize: 12, color: SocColors.textSecondary),
                  dataTextStyle: SocTheme.mono(size: 11.5),
                  columns: const [
                    DataColumn(label: Text('Severity')),
                    DataColumn(label: Text('Timestamp')),
                    DataColumn(label: Text('User')),
                    DataColumn(label: Text('Location / IP')),
                    DataColumn(label: Text('Device')),
                    DataColumn(label: Text('Score')),
                    DataColumn(label: Text('Reason / Baseline')),
                  ],
                  rows: logs.map((l) {
                    return DataRow(
                      color: l.isAnomaly
                          ? WidgetStateProperty.all(SocColors.forSeverity(l.severity).withOpacity(0.08))
                          : null,
                      cells: [
                        DataCell(SeverityChip(severity: l.severity, compact: true)),
                        DataCell(Text(l.timestamp.replaceFirst('T', ' '))),
                        DataCell(Text(l.user)),
                        DataCell(Text('${l.city}, ${l.country} (${l.srcIp})')),
                        DataCell(Text(l.device)),
                        DataCell(Text(
                          '${(l.anomalyScore * 100).toStringAsFixed(0)}%',
                          style: SocTheme.mono(
                            size: 11.5,
                            color: l.isAnomaly ? SocColors.forSeverity(l.severity) : SocColors.low,
                            weight: FontWeight.w700,
                          ),
                        )),
                        DataCell(
                          ConstrainedBox(
                            constraints: const BoxConstraints(maxWidth: 340),
                            child: Text(
                              l.reasons.isNotEmpty
                                  ? l.reasons.first
                                  : 'Matches baseline (${l.baselineComparison['baseline_geo']} · ${l.baselineComparison['baseline_hours']})',
                              overflow: TextOverflow.ellipsis,
                              maxLines: 2,
                              style: const TextStyle(fontSize: 11, color: SocColors.textSecondary),
                            ),
                          ),
                        ),
                      ],
                    );
                  }).toList(),
                ),
              ),
            ),
          ],
        );
      },
    );
  }
}

class _ImpossibleTravelCard extends StatelessWidget {
  final LogAnomalyItem item;

  const _ImpossibleTravelCard({required this.item});

  @override
  Widget build(BuildContext context) {
    final t = item.travelInfo!;
    return GlassCard(
      borderColor: SocColors.critical.withOpacity(0.65),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              const Icon(Icons.flight_takeoff_rounded, color: SocColors.critical, size: 20),
              const SizedBox(width: 8),
              const Text('Impossible Travel Detected', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
              const Spacer(),
              SeverityChip(severity: 'CRITICAL', compact: true),
            ],
          ),
          const SizedBox(height: 14),
          Row(
            children: [
              _CityNode(city: '${t['from_city']}, ${t['from_country']}', time: t['from_time'].toString(), color: SocColors.low),
              Expanded(
                child: Column(
                  children: [
                    Text(
                      '${t['distance_km']} km in ${t['elapsed_minutes']} min',
                      style: SocTheme.mono(size: 11.5, color: SocColors.textPrimary, weight: FontWeight.w700),
                    ),
                    const SizedBox(height: 6),
                    Container(
                      height: 3,
                      decoration: BoxDecoration(
                        gradient: const LinearGradient(colors: [SocColors.low, SocColors.critical]),
                        borderRadius: BorderRadius.circular(4),
                      ),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      '${t['speed_kmh']} km/h (limit ${t['threshold_kmh']} km/h)',
                      style: SocTheme.mono(size: 10.5, color: SocColors.critical, weight: FontWeight.w700),
                    ),
                  ],
                ),
              ),
              _CityNode(city: '${t['to_city']}, ${t['to_country']}', time: t['to_time'].toString(), color: SocColors.critical),
            ],
          ),
          const SizedBox(height: 12),
          Text(
            'User: ${item.user}  ·  Baseline: ${item.baselineComparison['baseline_geo']} (${item.baselineComparison['baseline_hours']}, ${item.baselineComparison['baseline_device']})',
            style: const TextStyle(fontSize: 11.5, color: SocColors.textSecondary),
          ),
        ],
      ),
    );
  }
}

class _CityNode extends StatelessWidget {
  final String city;
  final String time;
  final Color color;

  const _CityNode({required this.city, required this.time, required this.color});

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10),
      decoration: BoxDecoration(
        color: color.withOpacity(0.12),
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: color.withOpacity(0.7)),
      ),
      child: Column(
        children: [
          Text(city, style: TextStyle(fontWeight: FontWeight.w700, fontSize: 12.5, color: color)),
          const SizedBox(height: 2),
          Text(time.replaceFirst('T', ' '), style: SocTheme.mono(size: 9.5, color: SocColors.textSecondary)),
        ],
      ),
    );
  }
}
