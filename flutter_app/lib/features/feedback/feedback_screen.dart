import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import '../../core/providers.dart';
import '../../core/strings.dart';
import '../../core/theme.dart';
import '../../widgets/soc_widgets.dart';

class FeedbackScreen extends ConsumerStatefulWidget {
  const FeedbackScreen({super.key});

  @override
  ConsumerState<FeedbackScreen> createState() => _FeedbackScreenState();
}

class _FeedbackScreenState extends ConsumerState<FeedbackScreen> {
  bool _retraining = false;
  Map<String, dynamic>? _retrainResult;

  Future<void> _submitVerdict(String artifactId, String verdict) async {
    try {
      await ref.read(apiClientProvider).submitFeedback(
            artifactId: artifactId,
            artifactType: 'message',
            verdict: verdict,
          );
      refreshAllSocData(ref);
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Recorded "$verdict" for $artifactId')),
        );
      }
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Error: $e')));
    }
  }

  Future<void> _retrain() async {
    setState(() => _retraining = true);
    try {
      final res = await ref.read(apiClientProvider).retrainModels();
      setState(() => _retrainResult = res);
      refreshAllSocData(ref);
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Retrained models with ${res['samples_incorporated']} analyst label(s).')),
        );
      }
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Retrain error: $e')));
    } finally {
      if (mounted) setState(() => _retraining = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final messagesAsync = ref.watch(messagesProvider);
    final fbAsync = ref.watch(feedbackProvider);

    final pendingCount = fbAsync.maybeWhen(
      data: (d) => (d['pending_retrain_count'] ?? 0) as int,
      orElse: () => 0,
    );
    final fbItems = fbAsync.maybeWhen(
      data: (d) => (d['items'] as List? ?? []).map((e) => Map<String, dynamic>.from(e)).toList(),
      orElse: () => <Map<String, dynamic>>[],
    );

    return ListView(
      children: [
        Row(
          children: [
            const Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text('Analyst Feedback & Retrain Loop', style: TextStyle(fontSize: 22, fontWeight: FontWeight.w800)),
                  SizedBox(height: 4),
                  Text(
                    'Confirm phishing hits or mark false positives to feed the retraining queue.',
                    style: TextStyle(fontSize: 13, color: SocColors.textSecondary),
                  ),
                ],
              ),
            ),
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
              decoration: BoxDecoration(
                color: SocColors.cyan.withOpacity(0.14),
                borderRadius: BorderRadius.circular(999),
                border: Border.all(color: SocColors.cyan),
              ),
              child: Text(
                'Pending retrain: $pendingCount',
                style: SocTheme.mono(size: 11.5, color: SocColors.cyan, weight: FontWeight.w700),
              ),
            ),
            const SizedBox(width: 10),
            FilledButton.icon(
              onPressed: _retraining ? null : _retrain,
              style: FilledButton.styleFrom(
                backgroundColor: SocColors.teal,
                foregroundColor: const Color(0xFF041016),
              ),
              icon: _retraining
                  ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2))
                  : const Icon(Icons.model_training_rounded, size: 18),
              label: const Text('Retrain Now', style: TextStyle(fontWeight: FontWeight.w700)),
            ),
          ],
        ),
        const SizedBox(height: 16),
        if (_retrainResult != null) ...[
          GlassCard(
            borderColor: SocColors.teal,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Before / After Retrain Metrics', style: TextStyle(fontWeight: FontWeight.w700, fontSize: 14)),
                const SizedBox(height: 8),
                Text(
                  'Samples incorporated: ${_retrainResult!['samples_incorporated']}  ·  '
                  'Before F1: ${((_retrainResult!['before_metrics']['f1'] ?? 0) * 100).toStringAsFixed(2)}%  →  '
                  'After F1: ${((_retrainResult!['after_metrics']['f1'] ?? 0) * 100).toStringAsFixed(2)}%  '
                  '(Δ ${((_retrainResult!['delta']['f1'] ?? 0) * 100).toStringAsFixed(2)}%)',
                  style: SocTheme.mono(size: 11.5, color: SocColors.teal),
                ),
              ],
            ),
          ),
          const SizedBox(height: 14),
        ],
        GlassCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text('Review Recent Scanned Messages', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
              const SizedBox(height: 10),
              messagesAsync.when(
                loading: () => const Center(child: CircularProgressIndicator(color: SocColors.cyan)),
                error: (e, _) => Text('Error: $e'),
                data: (msgs) {
                  if (msgs.isEmpty) {
                    return const Padding(
                      padding: EdgeInsets.symmetric(vertical: 16),
                      child: Text(AppStrings.emptyAnalysis, style: TextStyle(color: SocColors.textMuted)),
                    );
                  }
                  return Column(
                    children: msgs.take(10).map((m) {
                      return Container(
                        margin: const EdgeInsets.only(bottom: 10),
                        padding: const EdgeInsets.all(12),
                        decoration: BoxDecoration(
                          color: SocColors.surfaceElevated,
                          borderRadius: BorderRadius.circular(10),
                          border: Border.all(color: SocColors.border),
                        ),
                        child: Row(
                          children: [
                            SeverityChip(severity: m.severity, compact: true),
                            const SizedBox(width: 12),
                            Expanded(
                              child: Column(
                                crossAxisAlignment: CrossAxisAlignment.start,
                                children: [
                                  Text(m.subject, style: const TextStyle(fontWeight: FontWeight.w600, fontSize: 13)),
                                  Text(
                                    'msg:${m.id} · ${m.recipient} · ${(m.overallProbability * 100).toStringAsFixed(1)}%',
                                    style: SocTheme.mono(size: 10.5, color: SocColors.textMuted),
                                  ),
                                ],
                              ),
                            ),
                            OutlinedButton.icon(
                              onPressed: () => _submitVerdict('msg:${m.id}', 'confirmed_phish'),
                              style: OutlinedButton.styleFrom(
                                foregroundColor: SocColors.critical,
                                side: BorderSide(color: SocColors.critical.withOpacity(0.6)),
                              ),
                              icon: const Icon(Icons.flag_rounded, size: 15),
                              label: const Text('Confirm Phish', style: TextStyle(fontSize: 11.5)),
                            ),
                            const SizedBox(width: 8),
                            OutlinedButton.icon(
                              onPressed: () => _submitVerdict('msg:${m.id}', 'false_positive'),
                              style: OutlinedButton.styleFrom(
                                foregroundColor: SocColors.low,
                                side: BorderSide(color: SocColors.low.withOpacity(0.6)),
                              ),
                              icon: const Icon(Icons.check_circle_outline, size: 15),
                              label: const Text('False Positive', style: TextStyle(fontSize: 11.5)),
                            ),
                          ],
                        ),
                      );
                    }).toList(),
                  );
                },
              ),
            ],
          ),
        ),
        const SizedBox(height: 14),
        GlassCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text('Analyst Verdict Log', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
              const SizedBox(height: 10),
              if (fbItems.isEmpty)
                const Text(AppStrings.emptyFeedback, style: TextStyle(color: SocColors.textMuted))
              else
                ...fbItems.map((item) => ListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      leading: Icon(
                        item['verdict'] == 'confirmed_phish' ? Icons.flag_rounded : Icons.check_circle_rounded,
                        color: item['verdict'] == 'confirmed_phish' ? SocColors.critical : SocColors.low,
                        size: 18,
                      ),
                      title: Text('${item['artifact_id']} — ${item['verdict']}', style: SocTheme.mono(size: 12)),
                      subtitle: Text(item['created_at'].toString(), style: const TextStyle(fontSize: 11, color: SocColors.textMuted)),
                      trailing: Text(
                        item['used_for_retrain'] == true ? 'TRAINED' : 'QUEUED',
                        style: SocTheme.mono(
                          size: 10,
                          color: item['used_for_retrain'] == true ? SocColors.teal : SocColors.high,
                        ),
                      ),
                    )),
            ],
          ),
        ),
      ],
    );
  }
}
