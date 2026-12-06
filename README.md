# Secure File Crypto

A small Java command-line JAR for encrypting and decrypting files with
AES-256-GCM. It derives the key from a password using PBKDF2-HMAC-SHA-256
(600,000 iterations) and a fresh random salt for each encrypted file. The
password is read from the terminal without echoing and is not included in
command-line arguments.

## Build

Requires JDK 21 or later. From this folder, run in PowerShell:

```powershell
New-Item -ItemType Directory -Force build\classes | Out-Null
javac -d build\classes src\main\java\SecureFileCrypto.java
jar --create --file secure-file-crypto.jar --main-class SecureFileCrypto -C build\classes SecureFileCrypto.class
```

To run the checks:

```powershell
javac -cp build\classes -d build\classes src\test\java\SecureFileCryptoTest.java
java -cp build\classes SecureFileCryptoTest
```

## Usage

Run the JAR from a terminal:

```powershell
java -jar secure-file-crypto.jar encrypt .\private.txt .\private.txt.sfc
java -jar secure-file-crypto.jar decrypt .\private.txt.sfc .\private-restored.txt
```

Choose a strong password of at least 12 characters for encryption. Decryption
requires the exact same password. Existing output files are not overwritten;
choose a new output path. Keep a backup of important files and remember the
password: there is no password recovery.
