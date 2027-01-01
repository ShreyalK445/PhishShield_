import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/providers.dart';
import '../../core/strings.dart';
import '../../core/theme.dart';
import '../../widgets/soc_widgets.dart';

class AnalysisScreen extends ConsumerWidget {
  const AnalysisScreen({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final messagesAsync = ref.watch(messagesProvider);
    final selectedIdx = ref.watch(selectedMessageIndexProvider);

    return messagesAsync.when(
      loading: () => const Center(child: CircularProgressIndicator(color: SocColors.cyan)),
      error: (e, _) => EmptyStateView(
        icon: Icons.error_outline,
        title: 'Failed to Load Analysis',
        message: '$e',
      ),
      data: (messages) {
        if (messages.isEmpty) {
          return EmptyStateView(
            icon: Icons.qr_code_scanner_rounded,
            title: 'No Analyzed Artifacts',
            message: AppStrings.emptyAnalysis,
            action: FilledButton.icon(
              onPressed: () => context.go('/ingest'),
              icon: const Icon(Icons.upload_file_rounded),
              label: const Text('Go to Ingest'),
            ),
          );
        }

        final idx = selectedIdx.clamp(0, messages.length - 1);
        final msg = messages[idx];
        final firstUrl = msg.urls.isNotEmpty ? msg.urls.first : null;
        final sandbox = firstUrl != null && firstUrl['sandbox_snapshot'] is Map
            ? Map<String, dynamic>.from(firstUrl['sandbox_snapshot'])
            : null;
        final safetyMap = firstUrl != null && firstUrl['safety'] is Map
            ? Map<String, dynamic>.from(firstUrl['safety'])
            : null;

        return ListView(
          children: [
            Row(
              children: [
                const Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text('Message, QR & 3-Model Analysis', style: TextStyle(fontSize: 22, fontWeight: FontWeight.w800)),
                      SizedBox(height: 4),
                      Text(
                        'Decoded QR payload, defanged URL, animated ensemble gauge, and explainable evidence.',
                        style: TextStyle(fontSize: 13, color: SocColors.textSecondary),
                      ),
                    ],
                  ),
                ),
                const SafetyBadge(),
              ],
            ),
            const SizedBox(height: 14),
            if (messages.length > 1)
              SizedBox(
                height: 38,
                child: ListView.separated(
                  scrollDirection: Axis.horizontal,
                  itemCount: messages.length,
                  separatorBuilder: (_, __) => const SizedBox(width: 8),
                  itemBuilder: (_, i) {
                    final m = messages[i];
                    final sel = i == idx;
                    return ChoiceChip(
                      selected: sel,
                      selectedColor: SocColors.cyan.withOpacity(0.22),
                      label: Text(
                        '#${m.id} · ${m.subject.length > 26 ? '${m.subject.substring(0, 26)}…' : m.subject}',
                        style: TextStyle(fontSize: 11.5, color: sel ? SocColors.cyan : SocColors.textSecondary),
                      ),
                      onSelected: (_) => ref.read(selectedMessageIndexProvider.notifier).state = i,
                    );
                  },
                ),
              ),
            const SizedBox(height: 14),
            LayoutBuilder(builder: (context, constraints) {
              final wide = constraints.maxWidth >= 860;
              final scoreCard = GlassCard(
                child: Column(
                  children: [
                    Row(
                      children: [
                        const Text('Ensemble Phishing Score', style: TextStyle(fontWeight: FontWeight.w700, fontSize: 14)),
                        const Spacer(),
                        SeverityChip(severity: msg.severity, compact: true),
                      ],
                    ),
                    const SizedBox(height: 10),
                    RiskGauge(probability: msg.overallProbability, label: msg.overallLabel),
                    const SizedBox(height: 8),
                    Text(
                      'Lang: ${msg.languageHint.toUpperCase()} · Processed in ${msg.latencyMs.toStringAsFixed(1)} ms',
                      style: SocTheme.mono(size: 11, color: SocColors.textMuted),
                    ),
                  ],
                ),
              );

              final previewCard = GlassCard(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(msg.subject, style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w700)),
                    const SizedBox(height: 6),
                    Text('From: ${msg.sender}', style: SocTheme.mono(size: 11, color: SocColors.textSecondary)),
                    Text('To: ${msg.recipient}', style: SocTheme.mono(size: 11, color: SocColors.cyan)),
                    const Divider(height: 20),
                    Text(
                      msg.bodyPreview,
                      style: const TextStyle(fontSize: 13, height: 1.45, color: SocColors.textPrimary),
                    ),
                  ],
                ),
              );

              if (wide) {
                return Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(flex: 4, child: scoreCard),
                    const SizedBox(width: 14),
                    Expanded(flex: 7, child: previewCard),
                  ],
                );
              }
              return Column(children: [scoreCard, const SizedBox(height: 12), previewCard]);
            }),
            const SizedBox(height: 14),
            // QR Decode section
            if (msg.qrScans.isNotEmpty)
              GlassCard(
                borderColor: SocColors.teal.withOpacity(0.45),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Row(
                      children: [
                        Icon(Icons.qr_code_2_rounded, color: SocColors.teal),
                        SizedBox(width: 8),
                        Text('Embedded QR Code Decoded Offline', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
                        Spacer(),
                        SafetyBadge(),
                      ],
                    ),
                    const SizedBox(height: 12),
                    ...msg.qrScans.map((qr) {
                      final b64 = (qr['thumb_b64'] ?? '').toString();
                      return Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          if (b64.isNotEmpty)
                            Container(
                              padding: const EdgeInsets.all(6),
                              decoration: BoxDecoration(
                                color: Colors.white,
                                borderRadius: BorderRadius.circular(10),
                              ),
                              child: Image.memory(
                                base64Decode(b64),
                                width: 96,
                                height: 96,
                                fit: BoxFit.contain,
                              ),
                            ),
                          if (b64.isNotEmpty) const SizedBox(width: 14),
                          Expanded(
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Text('DEFANGED PAYLOAD', style: SocTheme.mono(size: 10, color: SocColors.textMuted)),
                                const SizedBox(height: 4),
                                SelectableText(
                                  (qr['defanged_payload'] ?? qr['payload'] ?? '').toString(),
                                  style: SocTheme.mono(size: 13, color: SocColors.cyan, weight: FontWeight.w600),
                                ),
                                const SizedBox(height: 8),
                                Text(
                                  'Decoder: ${qr['decoder']} · Confidence: ${((qr['confidence'] as num? ?? 0) * 100).toStringAsFixed(1)}%',
                                  style: const TextStyle(fontSize: 12, color: SocColors.textSecondary),
                                ),
                                if (safetyMap != null && safetyMap['resolved_via_fixture'] == true) ...[
                                  const SizedBox(height: 6),
                                  Text(
                                    'Local redirect map resolved → ${safetyMap['defanged_url']}',
                                    style: SocTheme.mono(size: 11, color: SocColors.high),
                                  ),
                                ],
                              ],
                            ),
                          ),
                        ],
                      );
                    }),
                  ],
                ),
              ),
            if (msg.qrScans.isNotEmpty) const SizedBox(height: 14),
            // 3-Model Breakdown
            GlassCard(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text('3-Model Detection Breakdown', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
                  const SizedBox(height: 12),
                  ModelBreakdownPanel(models: msg.modelBreakdown),
                ],
              ),
            ),
            const SizedBox(height: 14),
            // Evidence + Static Sandbox Card
            LayoutBuilder(builder: (context, constraints) {
              final wide = constraints.maxWidth >= 820;
              final evidenceCard = GlassCard(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text('Explainable Feature Evidence', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
                    const SizedBox(height: 10),
                    ...msg.evidence.take(10).map((e) => Padding(
                          padding: const EdgeInsets.only(bottom: 8),
                          child: Row(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Icon(Icons.bolt_rounded, size: 16, color: SocColors.forSeverity(e.weight >= 0.7 ? 'HIGH' : 'MEDIUM')),
                              const SizedBox(width: 8),
                              Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(e.label, style: const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w600)),
                                    if (e.detail != null && e.detail!.isNotEmpty)
                                      Text(e.detail!, style: SocTheme.mono(size: 10.5, color: SocColors.textMuted)),
                                  ],
                                ),
                              ),
                            ],
                          ),
                        )),
                  ],
                ),
              );

              final sandboxCard = GlassCard(
                borderColor: SocColors.border,
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Row(
                      children: [
                        Icon(Icons.security_rounded, size: 18, color: SocColors.low),
                        SizedBox(width: 8),
                        Text('Static Sandbox Evidence Card', style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700)),
                      ],
                    ),
                    const SizedBox(height: 8),
                    if (sandbox == null)
                      const Text('No URL extracted for static snapshot preview.', style: TextStyle(color: SocColors.textMuted))
                    else ...[
                      Text(
                        sandbox['mock_title']?.toString() ?? 'Blocked before render',
                        style: const TextStyle(fontWeight: FontWeight.w600, color: SocColors.high),
                      ),
                      const SizedBox(height: 6),
                      Text('Mode: ${sandbox['mode']} (Network Disabled)', style: SocTheme.mono(size: 10.5, color: SocColors.low)),
                      Text('Simulated Host: ${sandbox['simulated_host']}', style: SocTheme.mono(size: 10.5, color: SocColors.textSecondary)),
                      const SizedBox(height: 8),
                      ...((sandbox['detected_form_indicators'] as List? ?? [])
                          .map((i) => Text('• $i', style: const TextStyle(fontSize: 12, color: SocColors.textSecondary)))),
                    ],
                  ],
                ),
              );

              if (wide) {
                return Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Expanded(flex: 7, child: evidenceCard),
                    const SizedBox(width: 14),
                    Expanded(flex: 5, child: sandboxCard),
                  ],
                );
              }
              return Column(children: [evidenceCard, const SizedBox(height: 12), sandboxCard]);
            }),
          ],
        );
      },
    );
  }
}
