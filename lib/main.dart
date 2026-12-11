import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'package:cryptography/cryptography.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:local_auth/local_auth.dart';
import 'package:path_provider/path_provider.dart';

void main() => runApp(const SecretSpaceApp());

const gold = Color(0xFFD4AF37);
const navy = Color(0xFF071B35);
const storage = FlutterSecureStorage();

class SecretSpaceApp extends StatelessWidget {
  const SecretSpaceApp({super.key});
  @override
  Widget build(BuildContext context) => MaterialApp(
    debugShowCheckedModeBanner: false,
    title: 'Secret Space',
    theme: ThemeData(
      brightness: Brightness.dark,
      scaffoldBackgroundColor: const Color(0xFF080D16),
      colorScheme: ColorScheme.fromSeed(seedColor: gold, brightness: Brightness.dark),
      appBarTheme: const AppBarTheme(backgroundColor: Color(0xFF080D16), foregroundColor: gold),
      cardTheme: CardThemeData(color: const Color(0xFF111C2D), shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(18))),
      inputDecorationTheme: InputDecorationTheme(
        filled: true, fillColor: const Color(0xFF111C2D),
        border: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: BorderSide.none),
      ),
      useMaterial3: true,
    ),
    home: const GatePage(),
  );
}

class VaultCrypto {
  static final _aes = AesGcm.with256bits();
  static final _kdf = Pbkdf2(macAlgorithm: Hmac.sha256(), iterations: 210000, bits: 256);
  static List<int> randomBytes(int count) {
    final r = Random.secure();
    return List<int>.generate(count, (_) => r.nextInt(256));
  }

  static Future<SecretKey> derive(String password, List<int> salt) =>
      _kdf.deriveKey(secretKey: SecretKey(utf8.encode(password)), nonce: salt);

  static Future<List<int>> encryptBytes(List<int> input, String password) async {
    final salt = randomBytes(16);
    final nonce = randomBytes(12);
    final key = await derive(password, salt);
    final box = await _aes.encrypt(input, secretKey: key, nonce: nonce);
    // File format: SS01 + salt(16) + nonce(12) + MAC(16) + ciphertext.
    return <int>[83, 83, 48, 49, ...salt, ...nonce, ...box.mac.bytes, ...box.cipherText];
  }

  static Future<List<int>> decryptBytes(List<int> data, String password) async {
    if (data.length < 48 || data[0] != 83 || data[1] != 83 || data[2] != 48 || data[3] != 49) {
      throw const FormatException('ملف الخزنة غير صالح.');
    }
    final salt = data.sublist(4, 20);
    final nonce = data.sublist(20, 32);
    final mac = Mac(data.sublist(32, 48));
    final cipherText = data.sublist(48);
    final key = await derive(password, salt);
    final clear = await _aes.decrypt(SecretBox(cipherText, nonce: nonce, mac: mac), secretKey: key);
    return clear;
  }
}

class GatePage extends StatefulWidget {
  const GatePage({super.key});
  @override
  State<GatePage> createState() => _GatePageState();
}

class _GatePageState extends State<GatePage> {
  final _password = TextEditingController();
  final _pin = TextEditingController();
  bool _setup = false, _busy = false, _hide = true;
  String? _error;

  @override
  void initState() { super.initState(); _checkSetup(); }
  Future<void> _checkSetup() async {
    final p = await storage.read(key: 'master_password');
    if (!mounted) return;
    setState(() => _setup = p == null);
  }

  Future<void> _submit() async {
    final password = _password.text;
    final pin = _pin.text;
    if (password.length < 8 || pin.length < 4) {
      setState(() => _error = 'كلمة المرور 8 أحرف على الأقل وPIN أربعة أرقام على الأقل.');
      return;
    }
    setState(() { _busy = true; _error = null; });
    try {
      if (_setup) {
        final recovery = base64Url.encode(VaultCrypto.randomBytes(24));
        await storage.write(key: 'master_password', value: password);
        await storage.write(key: 'vault_pin', value: pin);
        await storage.write(key: 'recovery_key', value: recovery);
        if (!mounted) return;
        Navigator.pushReplacement(context, MaterialPageRoute(builder: (_) => VaultPage(password: password, recovery: recovery)));
      } else {
        final savedPassword = await storage.read(key: 'master_password');
        final savedPin = await storage.read(key: 'vault_pin');
        if (password != savedPassword || pin != savedPin) {
          setState(() => _error = 'كلمة المرور أو PIN غير صحيح.');
        } else if (mounted) {
          Navigator.pushReplacement(context, MaterialPageRoute(builder: (_) => VaultPage(password: password)));
        }
      }
    } catch (e) {
      setState(() => _error = 'تعذر إكمال العملية: $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _biometric() async {
    try {
      final auth = LocalAuthentication();
      final supported = await auth.isDeviceSupported();
      if (!supported) {
        setState(() => _error = 'البصمة غير مدعومة على هذا الجهاز.');
        return;
      }
      final ok = await auth.authenticate(localizedReason: 'افتح Secret Space');
      if (ok && mounted) {
        setState(() => _error = 'أدخل كلمة المرور وPIN أيضًا لتسجيل الدخول في هذا الإصدار.');
      }
    } catch (_) {
      setState(() => _error = 'تعذر استخدام البصمة. تحقق من إعدادات الجهاز.');
    }
  }

  @override
  void dispose() { _password.dispose(); _pin.dispose(); super.dispose(); }
  @override
  Widget build(BuildContext context) => Scaffold(
    body: SafeArea(child: Center(child: SingleChildScrollView(padding: const EdgeInsets.all(24), child: ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 420), child: Column(
        mainAxisAlignment: MainAxisAlignment.center, children: [
          const Icon(Icons.shield_moon_outlined, color: gold, size: 82),
          const SizedBox(height: 12),
          const Text('SECRET SPACE', style: TextStyle(color: gold, fontSize: 27, fontWeight: FontWeight.bold, letterSpacing: 2)),
          const SizedBox(height: 8),
          Text(_setup ? 'أنشئ خزنتك الخاصة' : 'أهلاً بعودتك', style: const TextStyle(color: Colors.white70)),
          const SizedBox(height: 28),
          TextField(controller: _password, obscureText: _hide, decoration: InputDecoration(
            labelText: 'كلمة المرور', prefixIcon: const Icon(Icons.lock_outline),
            suffixIcon: IconButton(icon: Icon(_hide ? Icons.visibility : Icons.visibility_off), onPressed: () => setState(() => _hide = !_hide)),
          )),
          const SizedBox(height: 14),
          TextField(controller: _pin, obscureText: true, keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: 'PIN', prefixIcon: Icon(Icons.pin))),
          if (_error != null) Padding(padding: const EdgeInsets.only(top: 12), child: Text(_error!, style: const TextStyle(color: Colors.redAccent))),
          const SizedBox(height: 22),
          SizedBox(width: double.infinity, child: FilledButton(
            style: FilledButton.styleFrom(backgroundColor: gold, foregroundColor: Colors.black, padding: const EdgeInsets.all(16)),
            onPressed: _busy ? null : _submit, child: Text(_busy ? 'جارٍ...' : _setup ? 'إنشاء الخزنة' : 'فتح الخزنة'),
          )),
          const SizedBox(height: 10),
          TextButton.icon(onPressed: _biometric, icon: const Icon(Icons.fingerprint, color: gold), label: const Text('التحقق بالبصمة')),
          const SizedBox(height: 12),
          const Text('يعمل محليًا دون الحاجة إلى اتصال بالإنترنت', textAlign: TextAlign.center, style: TextStyle(color: Colors.white54, fontSize: 12)),
        ],
      ),
    )))),
  );
}

class VaultPage extends StatefulWidget {
  final String password;
  final String? recovery;
  const VaultPage({super.key, required this.password, this.recovery});
  @override
  State<VaultPage> createState() => _VaultPageState();
}

class _VaultPageState extends State<VaultPage> {
  List<FileSystemEntity> _files = [];
  bool _busy = false;
  String? _message;

  Future<Directory> _vaultDir() async {
    final root = await getApplicationDocumentsDirectory();
    final dir = Directory('${root.path}/secret_space_vault');
    if (!await dir.exists()) await dir.create(recursive: true);
    return dir;
  }

  Future<void> _load() async {
    final dir = await _vaultDir();
    final files = dir.listSync().where((e) => e.path.endsWith('.ssv')).toList();
    if (mounted) setState(() => _files = files);
  }

  Future<void> _importFile() async {
    setState(() { _busy = true; _message = null; });
    try {
      final result = await FilePicker.platform.pickFiles(withData: true);
      if (result == null || result.files.isEmpty) return;
      final picked = result.files.single;
      final bytes = picked.bytes ?? (picked.path != null ? await File(picked.path!).readAsBytes() : null);
      if (bytes == null) throw Exception('تعذر قراءة الملف.');
      final encrypted = await VaultCrypto.encryptBytes(bytes, widget.password);
      final dir = await _vaultDir();
      final safeName = '${DateTime.now().microsecondsSinceEpoch}.ssv';
      await File('${dir.path}/$safeName').writeAsBytes(encrypted, flush: true);
      await _load();
      setState(() => _message = 'تم حفظ الملف مشفرًا داخل الخزنة.');
    } catch (e) {
      setState(() => _message = 'فشل الاستيراد: $e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _exportFile(File file) async {
    final name = 'secret_space_${DateTime.now().millisecondsSinceEpoch}.bin';
    try {
      final bytes = await VaultCrypto.decryptBytes(await file.readAsBytes(), widget.password);
      final dir = await getApplicationDocumentsDirectory();
      final out = File('${dir.path}/$name');
      await out.writeAsBytes(bytes, flush: true);
      if (!mounted) return;
      showDialog(context: context, builder: (_) => AlertDialog(
        title: const Text('تم فك التشفير'),
        content: Text('تم حفظ الملف مؤقتًا داخل مجلد التطبيق باسم:\\n$name\\n\\nاستخدم مدير الملفات أو شاركه من جهازك إذا كان ذلك متاحًا.'),
        actions: [TextButton(onPressed: () => Navigator.pop(context), child: const Text('حسنًا'))],
      ));
    } catch (e) {
      setState(() => _message = 'تعذر فك التشفير: $e');
    }
  }

  Future<void> _addNote() async {
    final controller = TextEditingController();
    final text = await showDialog<String>(context: context, builder: (_) => AlertDialog(
      title: const Text('ملاحظة جديدة'),
      content: TextField(controller: controller, maxLines: 6, decoration: const InputDecoration(hintText: 'اكتب ملاحظتك هنا...')),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: const Text('إلغاء')),
        FilledButton(onPressed: () => Navigator.pop(context, controller.text), child: const Text('حفظ')),
      ],
    ));
    if (text == null || text.trim().isEmpty) return;
    final encrypted = await VaultCrypto.encryptBytes(utf8.encode(text), widget.password);
    final dir = await _vaultDir();
    await File('${dir.path}/note_${DateTime.now().microsecondsSinceEpoch}.ssv').writeAsBytes(encrypted, flush: true);
    await _load();
    if (mounted) setState(() => _message = 'تم حفظ الملاحظة مشفرة.');
  }

  Future<void> _showRecovery() async {
    final key = widget.recovery ?? await storage.read(key: 'recovery_key');
    if (!mounted) return;
    showDialog(context: context, builder: (_) => AlertDialog(
      title: const Text('مفتاح الاسترداد'),
      content: SelectableText(key ?? 'لا يوجد مفتاح استرداد محفوظ.'),
      actions: [TextButton(onPressed: () => Navigator.pop(context), child: const Text('إغلاق'))],
    ));
  }

  @override
  void initState() { super.initState(); _load(); }
  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Secret Space'), actions: [
      IconButton(tooltip: 'مفتاح الاسترداد', onPressed: _showRecovery, icon: const Icon(Icons.key)),
      IconButton(tooltip: 'قفل', onPressed: () => Navigator.pushAndRemoveUntil(context, MaterialPageRoute(builder: (_) => const GatePage()), (_) => false), icon: const Icon(Icons.lock)),
    ]),
    floatingActionButton: FloatingActionButton.extended(
      backgroundColor: gold, foregroundColor: Colors.black,
      onPressed: _busy ? null : _importFile, icon: const Icon(Icons.add), label: const Text('إضافة ملف'),
    ),
    body: Padding(padding: const EdgeInsets.all(16), child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Card(child: Padding(padding: const EdgeInsets.all(18), child: Row(children: [
        const Icon(Icons.verified_user_outlined, color: gold, size: 38),
        const SizedBox(width: 14),
        const Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('خزنتك مشفرة', style: TextStyle(fontWeight: FontWeight.bold, fontSize: 17)),
          SizedBox(height: 4), Text('الملفات تُشفّر محليًا على جهازك', style: TextStyle(color: Colors.white60, fontSize: 12)),
        ])),
        Text('${_files.length}', style: const TextStyle(color: gold, fontSize: 24, fontWeight: FontWeight.bold)),
      ]))),
      const SizedBox(height: 12),
      Row(children: [
        Expanded(child: OutlinedButton.icon(onPressed: _addNote, icon: const Icon(Icons.note_add), label: const Text('ملاحظة'))),
        const SizedBox(width: 10),
        Expanded(child: OutlinedButton.icon(onPressed: _showRecovery, icon: const Icon(Icons.key), label: const Text('الاسترداد'))),
      ]),
      if (_message != null) Padding(padding: const EdgeInsets.symmetric(vertical: 10), child: Text(_message!, style: const TextStyle(color: gold))),
      const SizedBox(height: 8),
      const Text('ملفات الخزنة', style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold)),
      const SizedBox(height: 8),
      Expanded(child: _files.isEmpty
        ? const Center(child: Column(mainAxisSize: MainAxisSize.min, children: [
            Icon(Icons.folder_off_outlined, size: 54, color: Colors.white30),
            SizedBox(height: 10), Text('الخزنة فارغة', style: TextStyle(color: Colors.white60)),
            Text('أضف ملفًا أو أنشئ ملاحظة', style: TextStyle(color: Colors.white38, fontSize: 12)),
          ]))
        : ListView.builder(itemCount: _files.length, itemBuilder: (_, i) {
            final file = File(_files[i].path);
            final isNote = file.path.contains('/note_');
            return Card(child: ListTile(
              leading: Icon(isNote ? Icons.description_outlined : Icons.enhanced_encryption, color: gold),
              title: Text(isNote ? 'ملاحظة مشفرة' : 'ملف مشفر ${i + 1}'),
              subtitle: const Text('مخزن بتشفير AES-256-GCM'),
              trailing: IconButton(icon: const Icon(Icons.lock_open, color: gold), onPressed: () => _exportFile(file)),
            ));
          })),
      if (_busy) const LinearProgressIndicator(color: gold),
      const SizedBox(height: 72),
    ])),
  );
}
