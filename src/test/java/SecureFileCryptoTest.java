import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public final class SecureFileCryptoTest {
    private SecureFileCryptoTest() {
    }

    public static void main(String[] args) throws Exception {
        Path directory = Files.createTempDirectory("secure-file-crypto-test");
        try {
            Path original = directory.resolve("original.bin");
            Path encrypted = directory.resolve("encrypted.sfc");
            Path decrypted = directory.resolve("decrypted.bin");
            Path rejected = directory.resolve("rejected.bin");
            byte[] content = new byte[32_771];
            for (int i = 0; i < content.length; i++) {
                content[i] = (byte) (i * 31);
            }
            Files.write(original, content);

            char[] password = "correct horse battery staple".toCharArray();
            char[] wrongPassword = "incorrect horse battery staple".toCharArray();
            try {
                SecureFileCrypto.encrypt(original, encrypted, password);
                SecureFileCrypto.decrypt(encrypted, decrypted, password);
                if (!Arrays.equals(content, Files.readAllBytes(decrypted))) {
                    throw new AssertionError("Decrypted contents differ from the original.");
                }

                try {
                    SecureFileCrypto.decrypt(encrypted, rejected, wrongPassword);
                    throw new AssertionError("A wrong password unexpectedly succeeded.");
                } catch (IOException expected) {
                    if (Files.exists(rejected)) {
                        throw new AssertionError("Failed decryption left an output file.");
                    }
                }
            } finally {
                Arrays.fill(password, '\0');
                Arrays.fill(wrongPassword, '\0');
            }
            System.out.println("Encryption/decryption and wrong-password checks passed.");
        } finally {
            try (var paths = Files.walk(directory)) {
                paths.sorted((left, right) -> right.compareTo(left))
                        .forEach(path -> {
                            try {
                                Files.deleteIfExists(path);
                            } catch (IOException e) {
                                throw new RuntimeException(e);
                            }
                        });
            }
        }
    }
}
