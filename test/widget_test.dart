
import 'package:flutter_test/flutter_test.dart';
import 'package:secret_space/main.dart';

void main() {
  testWidgets('Secret Space app starts', (tester) async {
    await tester.pumpWidget(const SecretSpaceApp());

    expect(find.text('SECRET SPACE'), findsOneWidget);
  });
}
