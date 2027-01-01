import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/models.dart';
import '../../core/providers.dart';
import '../../core/strings.dart';
import '../../core/theme.dart';
import '../../widgets/soc_widgets.dart';

class IncidentsScreen extends ConsumerWidget {
  const IncidentsScreen({super.key});

  Future<void> _exportReport(BuildContext context, WidgetRef ref, IncidentItem inc, String format) async {
    try {
      final content = format == 'html'
          ? await ref.read(apiClientProvider).getIncidentHtmlReport(inc.id)
          : '''
Incident: ${inc.incidentCode}
Title: ${inc.title}
Entity: ${inc.entity}
Severity: ${inc.severity} (${(inc.riskScore * 100).toStringAsFixed(1)}%)
Consolidated: ${inc.consolidatedAlertCount} alerts -> 1 incident
Safety: ${inc.safety?.badge ?? 'INERT — not visited'}

Narrative:
${inc.summaryNarrative}
''';
      if (!context.mounted) return;
      showDialog(
        context: context,
        builder: (ctx) => AlertDialog(
          backgroundColor: SocColors.surface,
          title: Text('Export ${format.toUpperCase()} Report · ${inc.incidentCode}'),
          content: SizedBox(
            width: 680,
            height: 360,
            child: Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: SocColors.bg,
                borderRadius: BorderRadius.circular(10),
                border: Border.all(color: SocColors.border),
              ),
              child: SingleChildScrollView(
                child: SelectableText(content, style: SocTheme.mono(size: 11, color: SocColors.textSecondary)),
              ),
            ),
          ),
          actions: [
            TextButton.icon(
              onPressed: () {
                Clipboard.setData(ClipboardData(text: content));
                ScaffoldMessenger.of(context).showSnackBar(
                  SnackBar(content: Text('Copied ${format.toUpperCase()} report to clipboard')),
                );
              },
              icon: const Icon(Icons.copy_rounded, size: 16),
              label: const Text('Copy'),
            ),
            FilledButton(onPressed: () => Navigator.pop(ctx), child: const Text('Close')),
          ],
        ),
      );
    } catch (e) {
      if (context.mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Export error: $e')));
    }
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final incidentsAsync = ref.watch(incidentsProvider);
    final selectedIdx = ref.watch(selectedIncidentIndexProvider);

    return incidentsAsync.when(
      loading: () => const Center(child: CircularProgressIndicator(color: SocColors.cyan)),
      error: (e, _) => EmptyStateView(icon: Icons.error_outline, title: 'Failed to Load Incidents', message: '$e'),
      data: (incidents) {
        if (incidents.isEmpty) {
          return EmptyStateView(
            icon: Icons.hub_rounded,
            title: 'No Unified Incidents',
            message: AppStrings.emptyIncidents,
            action: FilledButton.icon(
              onPressed: () async {
                await ref.read(apiClientProvider).runDemo();
                refreshAllSocData(ref);
              },
              icon: const Icon(Icons.play_arrow_rounded),
              label: const Text(AppStrings.runDemo),
            ),
          );
        }

        final idx = selectedIdx.clamp(0, incidents.length - 1);
        final inc = incidents[idx];

        return ListView(
          children: [
            Row(
              children: [
                const Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text('Unified Incident Timeline', style: TextStyle(fontSize: 22, fontWeight: FontWeight.w800)),
                      SizedBox(height: 4),
                      Text(
                        'Correlated quishing-to-account-anomaly story replacing fragmented siloed alerts.',
                        style: TextStyle(fontSize: 13, color: SocColors.textSecondary),
                      ),
                    ],
                  ),
                ),
                OutlinedButton.icon(
                  onPressed: () => _exportReport(context, ref, inc, 'json'),
                  icon: const Icon(Icons.data_object_rounded, size: 16, color: SocColors.cyan),
                  label: const Text('JSON', style: TextStyle(color: SocColors.cyan)),
                ),
                const SizedBox(width: 8),
                FilledButton.icon(
                  onPressed: () => _exportReport(context, ref, inc, 'html'),
                  style: FilledButton.styleFrom(
                    backgroundColor: SocColors.cyan,
                    foregroundColor: const Color(0xFF041016),
                  ),
                  icon: const Icon(Icons.description_rounded, size: 16),
                  label: const Text('Export HTML Report', style: TextStyle(fontWeight: FontWeight.w700)),
                ),
              ],
            ),
            const SizedBox(height: 14),
            if (incidents.length > 1)
              SizedBox(
                height: 38,
                child: ListView.separated(
                  scrollDirection: Axis.horizontal,
                  itemCount: incidents.length,
                  separatorBuilder: (_, __) => const SizedBox(width: 8),
                  itemBuilder: (_, i) {
                    final item = incidents[i];
                    final sel = i == idx;
                    return ChoiceChip(
                      selected: sel,
                      selectedColor: SocColors.cyan.withOpacity(0.22),
                      label: Text(
                        '${item.incidentCode} · ${item.entity}',
                        style: SocTheme.mono(size: 11, color: sel ? SocColors.cyan : SocColors.textSecondary),
                      ),
                      onSelected: (_) => ref.read(selectedIncidentIndexProvider.notifier).state = i,
                    );
                  },
                ),
              ),
            const SizedBox(height: 14),
            // Hero Consolidation Banner
            Container(
              padding: const EdgeInsets.all(16),
              decoration: BoxDecoration(
                gradient: LinearGradient(
                  colors: [
                    SocColors.cyan.withOpacity(0.18),
                    SocColors.teal.withOpacity(0.10),
                  ],
                ),
                borderRadius: BorderRadius.circular(14),
                border: Border.all(color: SocColors.cyan.withOpacity(0.65)),
              ),
              child: Row(
                children: [
                  Container(
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: SocColors.cyan.withOpacity(0.2),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: const Icon(Icons.merge_type_rounded, color: SocColors.cyan, size: 24),
                  ),
                  const SizedBox(width: 14),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          '${inc.consolidatedAlertCount} alerts consolidated into 1 incident',
                          style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w800, color: SocColors.textPrimary),
                        ),
                        const SizedBox(height: 2),
                        Text(
                          '${inc.incidentCode}  ·  Entity: ${inc.entity}  ·  Combined Risk: ${(inc.riskScore * 100).toStringAsFixed(1)}%',
                          style: SocTheme.mono(size: 11, color: SocColors.cyan),
                        ),
                      ],
                    ),
                  ),
                  const SafetyBadge(),
                  const SizedBox(width: 10),
                  SeverityChip(severity: inc.severity),
                ],
              ),
            ),
            const SizedBox(height: 14),
            // Plain-English Narrative
            GlassCard(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('Executive Analyst Narrative', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700, color: SocColors.textSecondary)),
                  const SizedBox(height: 8),
                  Text(
                    inc.summaryNarrative,
                    style: const TextStyle(fontSize: 13.5, height: 1.55, color: SocColors.textPrimary),
                  ),
                  if (inc.safety != null && inc.safety!.defangedUrl.isNotEmpty) ...[
                    const SizedBox(height: 10),
                    SelectableText(
                      'Defanged destination: ${inc.safety!.defangedUrl}',
                      style: SocTheme.mono(size: 11.5, color: SocColors.high),
                    ),
                  ],
                ],
              ),
            ),
            const SizedBox(height: 14),
            LayoutBuilder(builder: (context, constraints) {
              final wide = constraints.maxWidth >= 880;
              final timelineCard = GlassCard(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text('Chronological Attack Timeline', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
                    const SizedBox(height: 16),
                    ...List.generate(inc.timeline.length, (i) {
                      final ev = inc.timeline[i];
                      final isLast = i == inc.timeline.length - 1;
                      final col = SocColors.forSeverity(ev.severity);
                      return IntrinsicHeight(
                        child: Row(
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [
                            SizedBox(
                              width: 28,
                              child: Column(
                                children: [
                                  Container(
                                    width: 14,
                                    height: 14,
                                    margin: const EdgeInsets.only(top: 4),
                                    decoration: BoxDecoration(
                                      color: col,
                                      shape: BoxShape.circle,
                                      boxShadow: [BoxShadow(color: col.withOpacity(0.5), blurRadius: 8)],
                                    ),
                                  ),
                                  if (!isLast)
                                    Expanded(
                                      child: Container(
                                        width: 2,
                                        color: SocColors.border,
                                      ),
                                    ),
                                ],
                              ),
                            ),
                            const SizedBox(width: 10),
                            Expanded(
                              child: Container(
                                margin: const EdgeInsets.only(bottom: 14),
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
                                            ev.title,
                                            style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 13.5),
                                          ),
                                        ),
                                        SeverityChip(severity: ev.severity, compact: true),
                                      ],
                                    ),
                                    const SizedBox(height: 4),
                                    Text(
                                      '${ev.timestamp.replaceFirst('T', ' ')}  ·  ${ev.sourceEngine}',
                                      style: SocTheme.mono(size: 10.5, color: SocColors.cyan),
                                    ),
                                    const SizedBox(height: 6),
                                    Text(
                                      ev.description,
                                      style: const TextStyle(fontSize: 12.5, color: SocColors.textSecondary, height: 1.4),
                                    ),
                                  ],
                                ),
                              ),
                            ),
                          ],
                        ),
                      );
                    }),
                  ],
                ),
              );

              final childAlertsCard = GlassCard(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Consolidated Child Alerts (${inc.childAlerts.length})',
                      style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w700),
                    ),
                    const SizedBox(height: 12),
                    ...inc.childAlerts.map((a) => Container(
                          margin: const EdgeInsets.only(bottom: 10),
                          padding: const EdgeInsets.all(12),
                          decoration: BoxDecoration(
                            color: SocColors.surfaceElevated,
                            borderRadius: BorderRadius.circular(10),
                            border: Border.all(color: SocColors.forSeverity(a.severity).withOpacity(0.45)),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                children: [
                                  Text(
                                    a.alertType.toUpperCase(),
                                    style: SocTheme.mono(size: 10, color: SocColors.cyan, weight: FontWeight.w700),
                                  ),
                                  const Spacer(),
                                  Text(
                                    '${(a.riskScore * 100).toStringAsFixed(0)}%',
                                    style: SocTheme.mono(
                                      size: 11,
                                      color: SocColors.forSeverity(a.severity),
                                      weight: FontWeight.w700,
                                    ),
                                  ),
                                ],
                              ),
                              const SizedBox(height: 4),
                              Text(a.title, style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 12.5)),
                              const SizedBox(height: 4),
                              Text(a.explanation, style: const TextStyle(fontSize: 11.5, color: SocColors.textSecondary, height: 1.35)),
                            ],
                          ),
                        )),
                  ],
                ),
              );

              if (wide) {
                return Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(flex: 7, child: timelineCard),
                    const SizedBox(width: 14),
                    Expanded(flex: 5, child: childAlertsCard),
                  ],
                );
              }
              return Column(children: [timelineCard, const SizedBox(height: 12), childAlertsCard]);
            }),
          ],
        );
      },
    );
  }
}
