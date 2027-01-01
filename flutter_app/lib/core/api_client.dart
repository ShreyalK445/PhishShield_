import 'dart:typed_data';
import 'package:dio/dio.dart';

import 'models.dart';

class FirewallZeroApi {
  final Dio _dio;

  FirewallZeroApi({String baseUrl = 'http://127.0.0.1:8000'})
      : _dio = Dio(BaseOptions(
          baseUrl: baseUrl,
          connectTimeout: const Duration(seconds: 6),
          receiveTimeout: const Duration(seconds: 25),
        ));

  Future<bool> checkHealth() async {
    try {
      final res = await _dio.get('/health');
      return res.statusCode == 200;
    } catch (_) {
      return false;
    }
  }

  Future<DashboardSummary> getDashboardSummary() async {
    final res = await _dio.get('/api/dashboard/summary');
    return DashboardSummary.fromJson(Map<String, dynamic>.from(res.data));
  }

  Future<List<MessageItem>> getMessages() async {
    final res = await _dio.get('/api/ingest/messages');
    return (res.data as List)
        .map((e) => MessageItem.fromJson(Map<String, dynamic>.from(e)))
        .toList();
  }

  Future<List<LogAnomalyItem>> getLogs({bool anomaliesOnly = false}) async {
    final res = await _dio.get(
      '/api/logs',
      queryParameters: {'anomalies_only': anomaliesOnly},
    );
    return (res.data as List)
        .map((e) => LogAnomalyItem.fromJson(Map<String, dynamic>.from(e)))
        .toList();
  }

  Future<List<IncidentItem>> getIncidents() async {
    final res = await _dio.get('/api/incidents');
    return (res.data as List)
        .map((e) => IncidentItem.fromJson(Map<String, dynamic>.from(e)))
        .toList();
  }

  Future<String> getIncidentHtmlReport(int incidentId) async {
    final res = await _dio.get(
      '/api/incidents/$incidentId/report',
      queryParameters: {'format': 'html'},
      options: Options(responseType: ResponseType.plain),
    );
    return res.data.toString();
  }

  Future<Map<String, dynamic>> getMetrics() async {
    final res = await _dio.get('/api/metrics');
    return Map<String, dynamic>.from(res.data);
  }

  Future<Map<String, dynamic>> getFeedback() async {
    final res = await _dio.get('/api/feedback');
    return Map<String, dynamic>.from(res.data);
  }

  Future<Map<String, dynamic>> submitFeedback({
    required String artifactId,
    required String artifactType,
    required String verdict,
    String? analystNote,
  }) async {
    final res = await _dio.post('/api/feedback', data: {
      'artifact_id': artifactId,
      'artifact_type': artifactType,
      'verdict': verdict,
      if (analystNote != null && analystNote.isNotEmpty) 'analyst_note': analystNote,
    });
    return Map<String, dynamic>.from(res.data);
  }

  Future<Map<String, dynamic>> retrainModels() async {
    final res = await _dio.post('/api/feedback/retrain');
    return Map<String, dynamic>.from(res.data);
  }

  Future<Map<String, dynamic>> runDemo({bool includeRegional = false}) async {
    final res = await _dio.post(
      '/api/demo/run',
      queryParameters: {'include_regional': includeRegional},
    );
    return Map<String, dynamic>.from(res.data);
  }

  Future<Map<String, dynamic>> ingestRawText({
    required String text,
    String subject = 'Pasted Suspicious Message',
    String recipient = 'aarav.sharma@corp.local',
  }) async {
    final form = FormData.fromMap({
      'raw_text': text,
      'subject': subject,
      'recipient': recipient,
    });
    final res = await _dio.post('/api/ingest/email', data: form);
    return Map<String, dynamic>.from(res.data);
  }

  Future<Map<String, dynamic>> ingestEmlBytes(Uint8List bytes, String filename) async {
    final form = FormData.fromMap({
      'file': MultipartFile.fromBytes(bytes, filename: filename),
    });
    final res = await _dio.post('/api/ingest/email', data: form);
    return Map<String, dynamic>.from(res.data);
  }

  Future<Map<String, dynamic>> ingestQrBytes(Uint8List bytes, String filename) async {
    final form = FormData.fromMap({
      'file': MultipartFile.fromBytes(bytes, filename: filename),
    });
    final res = await _dio.post('/api/ingest/qr', data: form);
    return Map<String, dynamic>.from(res.data);
  }

  Future<Map<String, dynamic>> ingestLogBytes(Uint8List bytes, String filename) async {
    final form = FormData.fromMap({
      'file': MultipartFile.fromBytes(bytes, filename: filename),
    });
    final res = await _dio.post('/api/logs/ingest', data: form);
    return Map<String, dynamic>.from(res.data);
  }

  Future<IncidentItem> correlateMessage(int messageId, {int windowHours = 72}) async {
    final res = await _dio.post('/api/correlate', data: {
      'message_id': messageId,
      'window_hours': windowHours,
    });
    return IncidentItem.fromJson(Map<String, dynamic>.from(res.data));
  }
}
