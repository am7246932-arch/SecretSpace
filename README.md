# Secret Space

Offline-first encrypted vault starter for Android, built with Flutter.

## Features in this starter
- Local password + PIN gate
- AES-256-GCM encryption for imported files and notes
- PBKDF2 key derivation
- Local encrypted file storage
- Optional device biometric prompt
- GitHub Actions workflow for APK and AAB builds

## Important security notes
This is an initial development build, not yet a production security release.
The current password/PIN gate is a basic local prototype. Before public release,
replace plaintext credential comparison with salted password verifiers, bind
biometric unlock to a hardware-backed Android Keystore key, implement recovery
key-based key wrapping, add secure export/share handling, and test backup,
screen-capture, and app-switcher protections.
Do not store your only copy of important files in an untested vault.

## Build
Run `flutter pub get`, then `flutter run`.
GitHub Actions builds APK and AAB on push or manual dispatch.
