import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:go_router/go_router.dart';

import '../features/analysis/analysis_screen.dart';
import '../features/anomalies/anomalies_screen.dart';
import '../features/dashboard/dashboard_screen.dart';
import '../features/feedback/feedback_screen.dart';
import '../features/incidents/incidents_screen.dart';
import '../features/ingest/ingest_screen.dart';
import '../features/metrics/metrics_screen.dart';
import 'providers.dart';
import 'strings.dart';
import 'theme.dart';
import '../widgets/soc_widgets.dart';

final appRouterProvider = Provider<GoRouter>((ref) {
  return GoRouter(
    initialLocation: '/dashboard',
    routes: [
      ShellRoute(
        builder: (context, state, child) => SocShell(
          location: state.uri.path,
          child: child,
        ),
        routes: [
          GoRoute(path: '/dashboard', builder: (_, __) => const DashboardScreen()),
          GoRoute(path: '/ingest', builder: (_, __) => const IngestScreen()),
          GoRoute(path: '/analysis', builder: (_, __) => const AnalysisScreen()),
          GoRoute(path: '/anomalies', builder: (_, __) => const AnomaliesScreen()),
          GoRoute(path: '/incidents', builder: (_, __) => const IncidentsScreen()),
          GoRoute(path: '/metrics', builder: (_, __) => const MetricsScreen()),
          GoRoute(path: '/feedback', builder: (_, __) => const FeedbackScreen()),
        ],
      ),
    ],
  );
});

class _NavItem {
  final String route;
  final String label;
  final IconData icon;

  const _NavItem(this.route, this.label, this.icon);
}

const _navItems = [
  _NavItem('/dashboard', AppStrings.navDashboard, Icons.dashboard_rounded),
  _NavItem('/ingest', AppStrings.navIngest, Icons.upload_file_rounded),
  _NavItem('/analysis', AppStrings.navAnalysis, Icons.qr_code_scanner_rounded),
  _NavItem('/anomalies', AppStrings.navAnomalies, Icons.travel_explore_rounded),
  _NavItem('/incidents', AppStrings.navIncidents, Icons.hub_rounded),
  _NavItem('/metrics', AppStrings.navMetrics, Icons.insights_rounded),
  _NavItem('/feedback', AppStrings.navFeedback, Icons.model_training_rounded),
];

class SocShell extends ConsumerWidget {
  final String location;
  final Widget child;

  const SocShell({super.key, required this.location, required this.child});

  Future<void> _runDemo(BuildContext context, WidgetRef ref, {bool regional = false}) async {
    ref.read(demoRunningProvider.notifier).state = true;
    try {
      final res = await ref.read(apiClientProvider).runDemo(includeRegional: regional);
      refreshAllSocData(ref);
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text(
              'Demo complete (${res['total_latency_ms']} ms): '
              '${res['qr_decoded_count']} QR decoded · ${res['anomalies_found']} log anomalies · '
              '1 unified incident opened.',
            ),
          ),
        );
        context.go('/incidents');
      }
    } catch (e) {
      if (context.mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(content: Text('Demo failed: $e')),
        );
      }
    } finally {
      ref.read(demoRunningProvider.notifier).state = false;
    }
  }

  void _showServerDialog(BuildContext context, WidgetRef ref) {
    final ctrl = TextEditingController(text: ref.read(backendUrlProvider));
    showDialog(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: SocColors.surface,
        title: const Text('Backend API URL'),
        content: TextField(
          controller: ctrl,
          decoration: const InputDecoration(
            hintText: 'http://127.0.0.1:8000 (or http://10.0.2.2:8000 on Android)',
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx), child: const Text('Cancel')),
          FilledButton(
            onPressed: () {
              ref.read(backendUrlProvider.notifier).state = ctrl.text.trim();
              refreshAllSocData(ref);
              Navigator.pop(ctx);
            },
            child: const Text('Save'),
          ),
        ],
      ),
    ).whenComplete(ctrl.dispose);
  }

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final width = MediaQuery.of(context).size.width;
    final isWide = width >= 820;
    final selectedIdx = _navItems
        .indexWhere((item) => location.startsWith(item.route))
        .clamp(0, _navItems.length - 1);
    final health = ref.watch(backendHealthProvider);
    final isDemoRunning = ref.watch(demoRunningProvider);

    final isOffline = health.maybeWhen(data: (ok) => !ok, error: (_, __) => true, orElse: () => false);

    return Scaffold(
      body: Row(
        children: [
          if (isWide)
            Container(
              width: 224,
              decoration: const BoxDecoration(
                color: SocColors.surface,
                border: Border(right: BorderSide(color: SocColors.border)),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Padding(
                    padding: const EdgeInsets.fromLTRB(18, 22, 18, 16),
                    child: Row(
                      children: [
                        Container(
                          width: 34,
                          height: 34,
                          decoration: BoxDecoration(
                            gradient: const LinearGradient(
                              colors: [SocColors.cyan, SocColors.teal],
                            ),
                            borderRadius: BorderRadius.circular(10),
                          ),
                          child: const Icon(Icons.shield_rounded, color: Color(0xFF041016), size: 20),
                        ),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              const Text(
                                AppStrings.appName,
                                style: TextStyle(fontSize: 13, fontWeight: FontWeight.w800, letterSpacing: 1.0),
                              ),
                              Text(
                                'AI SOC · FZ-1',
                                style: SocTheme.mono(size: 10, color: SocColors.cyan),
                              ),
                            ],
                          ),
                        ),
                      ],
                    ),
                  ),
                  const Divider(height: 1),
                  const SizedBox(height: 8),
                  Expanded(
                    child: ListView.builder(
                      padding: const EdgeInsets.symmetric(horizontal: 10),
                      itemCount: _navItems.length,
                      itemBuilder: (ctx, i) {
                        final item = _navItems[i];
                        final active = i == selectedIdx;
                        return Container(
                          margin: const EdgeInsets.symmetric(vertical: 2),
                          child: ListTile(
                            dense: true,
                            shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
                            tileColor: active ? SocColors.cyan.withOpacity(0.14) : Colors.transparent,
                            leading: Icon(
                              item.icon,
                              size: 19,
                              color: active ? SocColors.cyan : SocColors.textSecondary,
                            ),
                            title: Text(
                              item.label,
                              style: TextStyle(
                                fontSize: 13,
                                fontWeight: active ? FontWeight.w700 : FontWeight.w500,
                                color: active ? SocColors.cyan : SocColors.textPrimary,
                              ),
                            ),
                            onTap: () => context.go(item.route),
                          ),
                        );
                      },
                    ),
                  ),
                  Padding(
                    padding: const EdgeInsets.all(12),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        FilledButton.icon(
                          onPressed: isDemoRunning ? null : () => _runDemo(context, ref),
                          style: FilledButton.styleFrom(
                            backgroundColor: SocColors.cyan,
                            foregroundColor: const Color(0xFF041016),
                            padding: const EdgeInsets.symmetric(vertical: 12),
                            shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
                          ),
                          icon: isDemoRunning
                              ? const SizedBox(
                                  width: 15,
                                  height: 15,
                                  child: CircularProgressIndicator(strokeWidth: 2, color: Color(0xFF041016)),
                                )
                              : const Icon(Icons.play_arrow_rounded, size: 18),
                          label: const Text(AppStrings.runDemo, style: TextStyle(fontWeight: FontWeight.w800)),
                        ),
                        const SizedBox(height: 8),
                        OutlinedButton.icon(
                          onPressed: isDemoRunning ? null : () => _runDemo(context, ref, regional: true),
                          style: OutlinedButton.styleFrom(
                            foregroundColor: SocColors.teal,
                            side: const BorderSide(color: SocColors.border),
                            shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10)),
                          ),
                          icon: const Icon(Icons.translate_rounded, size: 15),
                          label: const Text(AppStrings.runRegionalDemo, style: TextStyle(fontSize: 12)),
                        ),
                        const SizedBox(height: 10),
                        Semantics(
                          button: true,
                          label: isOffline ? 'API Offline, configure backend URL' : 'API Connected, configure backend URL',
                          child: InkWell(
                            onTap: () => _showServerDialog(context, ref),
                            borderRadius: BorderRadius.circular(8),
                            child: ConstrainedBox(
                              constraints: const BoxConstraints(minHeight: 48),
                              child: Padding(
                                padding: const EdgeInsets.symmetric(vertical: 8, horizontal: 6),
                                child: Row(
                                  children: [
                                    ExcludeSemantics(
                                      child: Container(
                                        width: 8,
                                        height: 8,
                                        decoration: BoxDecoration(
                                          color: isOffline ? SocColors.critical : SocColors.low,
                                          shape: BoxShape.circle,
                                        ),
                                      ),
                                    ),
                                    const SizedBox(width: 8),
                                    Expanded(
                                      child: Text(
                                        isOffline ? 'API Offline' : 'API Connected',
                                        style: SocTheme.mono(size: 10, color: SocColors.textSecondary),
                                      ),
                                    ),
                                    const Icon(Icons.settings_rounded, size: 14, color: SocColors.textMuted),
                                  ],
                                ),
                              ),
                            ),
                          ),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          Expanded(
            child: Column(
              children: [
                if (!isWide)
                  AppBar(
                    title: const Text(AppStrings.appName, style: TextStyle(fontSize: 15, fontWeight: FontWeight.w800)),
                    actions: [
                      IconButton(
                        tooltip: 'Backend URL',
                        icon: const Icon(Icons.settings_rounded, size: 20),
                        onPressed: () => _showServerDialog(context, ref),
                      ),
                      TextButton.icon(
                        onPressed: isDemoRunning ? null : () => _runDemo(context, ref),
                        icon: const Icon(Icons.play_arrow_rounded, color: SocColors.cyan),
                        label: const Text('Demo', style: TextStyle(color: SocColors.cyan, fontWeight: FontWeight.w700)),
                      ),
                    ],
                  ),
                Expanded(
                  child: Padding(
                    padding: EdgeInsets.fromLTRB(isWide ? 24 : 14, isWide ? 20 : 12, isWide ? 24 : 14, 12),
                    child: Column(
                      children: [
                        if (isOffline)
                          OfflineBanner(
                            message: AppStrings.offlineBanner,
                            onRetry: () => refreshAllSocData(ref),
                          ),
                        Expanded(child: child),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
      drawer: isWide
          ? null
          : Drawer(
              backgroundColor: SocColors.surface,
              child: SafeArea(
                child: ListView(
                  padding: const EdgeInsets.all(12),
                  children: [
                    const Padding(
                      padding: EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                      child: Text(AppStrings.appName, style: TextStyle(fontSize: 16, fontWeight: FontWeight.w800)),
                    ),
                    const Divider(),
                    for (int i = 0; i < _navItems.length; i++)
                      ListTile(
                        leading: Icon(_navItems[i].icon, color: i == selectedIdx ? SocColors.cyan : SocColors.textSecondary),
                        title: Text(
                          _navItems[i].label,
                          style: TextStyle(
                            color: i == selectedIdx ? SocColors.cyan : SocColors.textPrimary,
                            fontWeight: i == selectedIdx ? FontWeight.w700 : FontWeight.w500,
                          ),
                        ),
                        selected: i == selectedIdx,
                        onTap: () {
                          Navigator.pop(context);
                          context.go(_navItems[i].route);
                        },
                      ),
                  ],
                ),
              ),
            ),
      bottomNavigationBar: isWide
          ? null
          : NavigationBar(
              selectedIndex: selectedIdx > 4 ? 0 : selectedIdx,
              backgroundColor: SocColors.surface,
              indicatorColor: SocColors.cyan.withOpacity(0.18),
              onDestinationSelected: (i) => context.go(_navItems[i].route),
              destinations: _navItems
                  .take(5)
                  .map((e) => NavigationDestination(icon: Icon(e.icon, size: 20), label: e.label))
                  .toList(),
            ),
    );
  }
}
