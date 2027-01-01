import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'api_client.dart';
import 'models.dart';

final backendUrlProvider = StateProvider<String>((ref) => 'http://127.0.0.1:8000');

final apiClientProvider = Provider<FirewallZeroApi>((ref) {
  final url = ref.watch(backendUrlProvider);
  return FirewallZeroApi(baseUrl: url);
});

final backendHealthProvider = FutureProvider<bool>((ref) async {
  return ref.watch(apiClientProvider).checkHealth();
});

final dashboardSummaryProvider = FutureProvider<DashboardSummary>((ref) async {
  return ref.watch(apiClientProvider).getDashboardSummary();
});

final messagesProvider = FutureProvider<List<MessageItem>>((ref) async {
  return ref.watch(apiClientProvider).getMessages();
});

final logsProvider = FutureProvider<List<LogAnomalyItem>>((ref) async {
  return ref.watch(apiClientProvider).getLogs();
});

final incidentsProvider = FutureProvider<List<IncidentItem>>((ref) async {
  return ref.watch(apiClientProvider).getIncidents();
});

final metricsProvider = FutureProvider<Map<String, dynamic>>((ref) async {
  return ref.watch(apiClientProvider).getMetrics();
});

final feedbackProvider = FutureProvider<Map<String, dynamic>>((ref) async {
  return ref.watch(apiClientProvider).getFeedback();
});

final demoRunningProvider = StateProvider<bool>((ref) => false);

final selectedMessageIndexProvider = StateProvider<int>((ref) => 0);
final selectedIncidentIndexProvider = StateProvider<int>((ref) => 0);

void refreshAllSocData(WidgetRef ref) {
  ref.invalidate(backendHealthProvider);
  ref.invalidate(dashboardSummaryProvider);
  ref.invalidate(messagesProvider);
  ref.invalidate(logsProvider);
  ref.invalidate(incidentsProvider);
  ref.invalidate(metricsProvider);
  ref.invalidate(feedbackProvider);
}
