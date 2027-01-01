import 'dart:typed_data';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../../core/providers.dart';
import '../../core/strings.dart';
import '../../core/theme.dart';
import '../../widgets/soc_widgets.dart';

class IngestScreen extends ConsumerStatefulWidget {
  const IngestScreen({super.key});

  @override
  ConsumerState<IngestScreen> createState() => _IngestScreenState();
}

class _IngestScreenState extends ConsumerState<IngestScreen> {
  final _textCtrl = TextEditingController();
  final _subjectCtrl = TextEditingController(text: 'Suspicious Security Alert');
  final _recipientCtrl = TextEditingController(text: 'aarav.sharma@corp.local');

  bool _busy = false;
  int _activeStep = 0;
  List<Map<String, dynamic>> _timings = [];
  Map<String, dynamic>? _lastResult;

  @override
  void dispose() {
    _textCtrl.dispose();
    _subjectCtrl.dispose();
    _recipientCtrl.dispose();
    super.dispose();
  }

  Future<void> _scanRawText() async {
    final txt = _textCtrl.text.trim();
    if (txt.isEmpty) return;
    setState(() {
      _busy = true;
      _activeStep = 1;
      _timings = [];
    });
    try {
      final api = ref.read(apiClientProvider);
      final res = await api.ingestRawText(
        text: txt,
        subject: _subjectCtrl.text.trim().isEmpty ? 'Pasted Message' : _subjectCtrl.text.trim(),
        recipient: _recipientCtrl.text.trim().isEmpty ? 'aarav.sharma@corp.local' : _recipientCtrl.text.trim(),
      );
      setState(() {
        _activeStep = 4;
        _timings = (res['stage_timings'] as List? ?? []).map((e) => Map<String, dynamic>.from(e)).toList();
        _lastResult = res;
      });
      refreshAllSocData(ref);
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Analyzed in ${res['total_latency_ms']} ms · Severity: ${res['severity']}')),
        );
      }
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Error: $e')));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _pickAndUpload(String kind) async {
    final exts = kind == 'eml'
        ? ['eml', 'txt']
        : kind == 'qr'
            ? ['png', 'jpg', 'jpeg', 'webp']
            : ['csv', 'json'];
    final picked = await FilePicker.platform.pickFiles(
      type: FileType.custom,
      allowedExtensions: exts,
      withData: true,
    );
    if (picked == null || picked.files.isEmpty) return;
    final file = picked.files.first;
    final Uint8List? bytes = file.bytes;
    if (bytes == null) return;

    setState(() {
      _busy = true;
      _activeStep = 1;
      _timings = [];
    });
    try {
      final api = ref.read(apiClientProvider);
      Map<String, dynamic> res;
      if (kind == 'eml') {
        res = await api.ingestEmlBytes(bytes, file.name);
      } else if (kind == 'qr') {
        res = await api.ingestQrBytes(bytes, file.name);
      } else {
        res = await api.ingestLogBytes(bytes, file.name);
      }
      setState(() {
        _activeStep = 4;
        _timings = (res['stage_timings'] as List? ?? []).map((e) => Map<String, dynamic>.from(e)).toList();
        _lastResult = res;
      });
      refreshAllSocData(ref);
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Processed ${file.name} in ${res['total_latency_ms']} ms')),
        );
      }
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Upload error: $e')));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _correlateLast() async {
    final msgId = _lastResult?['message_id'] as int?;
    if (msgId == null) return;
    setState(() => _busy = true);
    try {
      await ref.read(apiClientProvider).correlateMessage(msgId);
      refreshAllSocData(ref);
      if (mounted) {
        context.go('/incidents');
      }
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text('Correlation error: $e')));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final stages = ['Ingest', 'Pre-process', 'Detect (3 Models)', 'Correlate'];

    return ListView(
      children: [
        const Text('Multi-Source Threat Ingest', style: TextStyle(fontSize: 22, fontWeight: FontWeight.w800)),
        const SizedBox(height: 4),
        const Text(
          'Upload .eml messages, QR images, or authentication logs — all processed strictly offline (no live URL visits).',
          style: TextStyle(fontSize: 13, color: SocColors.textSecondary),
        ),
        const SizedBox(height: 16),
        // Pipeline stepper
        GlassCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  const Text('Pipeline Execution Stepper', style: TextStyle(fontWeight: FontWeight.w700, fontSize: 14)),
                  const Spacer(),
                  const SafetyBadge(),
                ],
              ),
              const SizedBox(height: 14),
              Row(
                children: List.generate(stages.length, (i) {
                  final done = _activeStep > i;
                  final color = done ? SocColors.cyan : SocColors.border;
                  return Expanded(
                    child: Row(
                      children: [
                        Container(
                          width: 24,
                          height: 24,
                          decoration: BoxDecoration(
                            color: done ? SocColors.cyan.withOpacity(0.18) : SocColors.surfaceElevated,
                            shape: BoxShape.circle,
                            border: Border.all(color: color, width: 1.5),
                          ),
                          child: Center(
                            child: done
                                ? const Icon(Icons.check, size: 14, color: SocColors.cyan)
                                : Text('${i + 1}', style: SocTheme.mono(size: 10, color: SocColors.textMuted)),
                          ),
                        ),
                        const SizedBox(width: 8),
                        Expanded(
                          child: Text(
                            stages[i],
                            style: TextStyle(
                              fontSize: 12,
                              fontWeight: done ? FontWeight.w700 : FontWeight.w500,
                              color: done ? SocColors.textPrimary : SocColors.textMuted,
                            ),
                          ),
                        ),
                      ],
                    ),
                  );
                }),
              ),
              if (_timings.isNotEmpty) ...[
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: _timings
                      .map((t) => Container(
                            padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
                            decoration: BoxDecoration(
                              color: SocColors.surfaceElevated,
                              borderRadius: BorderRadius.circular(8),
                              border: Border.all(color: SocColors.border),
                            ),
                            child: Text(
                              '${t['stage']}: ${t['latency_ms']} ms',
                              style: SocTheme.mono(size: 11, color: SocColors.teal),
                            ),
                          ))
                      .toList(),
                ),
              ],
            ],
          ),
        ),
        const SizedBox(height: 14),
        // Upload cards
        LayoutBuilder(builder: (context, constraints) {
          final isWide = constraints.maxWidth >= 780;
          final tiles = [
            _UploadTile(
              icon: Icons.email_rounded,
              title: 'Upload .EML Email',
              subtitle: 'Extracts MIME body, HTML links, and embedded QR images',
              accent: SocColors.cyan,
              onTap: _busy ? null : () => _pickAndUpload('eml'),
            ),
            _UploadTile(
              icon: Icons.qr_code_scanner_rounded,
              title: 'Upload QR Image',
              subtitle: 'Offline OpenCV/pyzbar decode → inert scoring',
              accent: SocColors.teal,
              onTap: _busy ? null : () => _pickAndUpload('qr'),
            ),
            _UploadTile(
              icon: Icons.list_alt_rounded,
              title: 'Upload Auth Logs',
              subtitle: 'CSV/JSON → Isolation Forest + impossible travel rules',
              accent: SocColors.high,
              onTap: _busy ? null : () => _pickAndUpload('logs'),
            ),
          ];
          if (isWide) {
            return Row(
              children: [
                Expanded(child: tiles[0]),
                const SizedBox(width: 12),
                Expanded(child: tiles[1]),
                const SizedBox(width: 12),
                Expanded(child: tiles[2]),
              ],
            );
          }
          return Column(
            children: [
              tiles[0],
              const SizedBox(height: 10),
              tiles[1],
              const SizedBox(height: 10),
              tiles[2],
            ],
          );
        }),
        const SizedBox(height: 14),
        // Paste message panel
        GlassCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  const Text('Paste Message / URL for 3-Model Scan', style: TextStyle(fontSize: 15, fontWeight: FontWeight.w700)),
                  const Spacer(),
                  TextButton(
                    onPressed: () => setState(() => _textCtrl.text = AppStrings.englishSampleText),
                    child: const Text('Load EN Sample', style: TextStyle(color: SocColors.cyan, fontSize: 12)),
                  ),
                  TextButton(
                    onPressed: () => setState(() => _textCtrl.text = AppStrings.regionalSampleText),
                    child: const Text('Load HI/MR Sample', style: TextStyle(color: SocColors.teal, fontSize: 12)),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: _subjectCtrl,
                      decoration: const InputDecoration(labelText: 'Subject'),
                    ),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: TextField(
                      controller: _recipientCtrl,
                      decoration: const InputDecoration(labelText: 'Recipient / User Entity'),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 10),
              TextField(
                controller: _textCtrl,
                maxLines: 4,
                style: SocTheme.mono(size: 12),
                decoration: const InputDecoration(
                  hintText: 'Paste suspicious email/SMS text or URL (English, Hindi, or Marathi)...',
                ),
              ),
              const SizedBox(height: 12),
              Row(
                children: [
                  FilledButton.icon(
                    onPressed: _busy ? null : _scanRawText,
                    style: FilledButton.styleFrom(
                      backgroundColor: SocColors.cyan,
                      foregroundColor: const Color(0xFF041016),
                    ),
                    icon: _busy
                        ? const SizedBox(width: 14, height: 14, child: CircularProgressIndicator(strokeWidth: 2))
                        : const Icon(Icons.radar_rounded, size: 18),
                    label: const Text('Scan Offline', style: TextStyle(fontWeight: FontWeight.w700)),
                  ),
                  if (_lastResult?['message_id'] != null) ...[
                    const SizedBox(width: 12),
                    OutlinedButton.icon(
                      onPressed: _busy ? null : _correlateLast,
                      icon: const Icon(Icons.hub_rounded, size: 16, color: SocColors.teal),
                      label: const Text('Correlate with Logs', style: TextStyle(color: SocColors.teal)),
                    ),
                    const SizedBox(width: 12),
                    TextButton(
                      onPressed: () => context.go('/analysis'),
                      child: const Text('Inspect Analysis →', style: TextStyle(color: SocColors.cyan)),
                    ),
                  ],
                ],
              ),
            ],
          ),
        ),
        if (_lastResult != null) ...[
          const SizedBox(height: 14),
          GlassCard(
            borderColor: SocColors.cyan.withOpacity(0.4),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('Latest Ingest Result', style: TextStyle(fontWeight: FontWeight.w700, fontSize: 14)),
                const SizedBox(height: 8),
                Text(
                  'Latency: ${_lastResult!['total_latency_ms']} ms · '
                  'Severity: ${_lastResult!['severity'] ?? 'INFO'} · '
                  'Score: ${_lastResult!['overall_probability'] != null ? '${((_lastResult!['overall_probability'] as num) * 100).toStringAsFixed(1)}%' : 'N/A'}',
                  style: SocTheme.mono(size: 12, color: SocColors.cyan),
                ),
              ],
            ),
          ),
        ],
      ],
    );
  }
}

class _UploadTile extends StatelessWidget {
  final IconData icon;
  final String title;
  final String subtitle;
  final Color accent;
  final VoidCallback? onTap;

  const _UploadTile({
    required this.icon,
    required this.title,
    required this.subtitle,
    required this.accent,
    this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    return GlassCard(
      onTap: onTap,
      borderColor: accent.withOpacity(0.35),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Container(
            padding: const EdgeInsets.all(10),
            decoration: BoxDecoration(
              color: accent.withOpacity(0.14),
              borderRadius: BorderRadius.circular(10),
            ),
            child: Icon(icon, color: accent, size: 22),
          ),
          const SizedBox(height: 12),
          Text(title, style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 14)),
          const SizedBox(height: 4),
          Text(subtitle, style: const TextStyle(fontSize: 11.5, color: SocColors.textSecondary, height: 1.3)),
          const SizedBox(height: 10),
          Text('Click to choose file →', style: SocTheme.mono(size: 11, color: accent)),
        ],
      ),
    );
  }
}
