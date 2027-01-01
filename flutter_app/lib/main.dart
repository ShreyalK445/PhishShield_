import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'core/router.dart';
import 'core/strings.dart';
import 'core/theme.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const ProviderScope(child: FirewallZeroApp()));
}

class FirewallZeroApp extends ConsumerWidget {
  const FirewallZeroApp({super.key});

  @override
  Widget build(BuildContext context, WidgetRef ref) {
    final router = ref.watch(appRouterProvider);
    return MaterialApp.router(
      title: AppStrings.appSubtitle,
      debugShowCheckedModeBanner: false,
      theme: SocTheme.dark(),
      routerConfig: router,
    );
  }
}
