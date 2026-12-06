import java.io.Console;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.CipherInputStream;
import javax.crypto.CipherOutputStream;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public final class SecureFileCrypto {
    private static final byte[] MAGIC = {'S', 'F', 'C', '1'};
    private static final int SALT_LENGTH = 16;
    private static final int NONCE_LENGTH = 12;
    private static final int KEY_LENGTH_BITS = 256;
    private static final int TAG_LENGTH_BITS = 128;
    private static final int ITERATIONS = 600_000;

    private SecureFileCrypto() {
    }

    public static void main(String[] args) {
        if (args.length != 3 || (!args[0].equals("encrypt") && !args[0].equals("decrypt"))) {
            printUsage();
            System.exit(2);
        }

        Console console = System.console();
        if (console == null) {
            System.err.println("Error: Run this JAR from a terminal so the password can be entered securely.");
            System.exit(2);
        }

        char[] password = console.readPassword("Password: ");
        if (password == null) {
            System.err.println("Error: No password was entered.");
            System.exit(2);
        }

        int exitCode = 0;
        try {
            if (args[0].equals("encrypt") && password.length < 12) {
                throw new IllegalArgumentException("Use a password with at least 12 characters.");
            }

            Path input = Path.of(args[1]).toAbsolutePath().normalize();
            Path output = Path.of(args[2]).toAbsolutePath().normalize();
            if (!Files.isRegularFile(input)) {
                throw new IOException("Input is not a regular file: " + input);
            }
            if (input.equals(output)) {
                throw new IllegalArgumentException("Input and output paths must be different.");
            }
            if (Files.exists(output)) {
                throw new IOException("Output already exists; choose a different path: " + output);
            }

            if (args[0].equals("encrypt")) {
                encrypt(input, output, password);
            } else {
                decrypt(input, output, password);
            }
            System.out.println("Wrote " + output);
        } catch (IOException | GeneralSecurityException | IllegalArgumentException e) {
            System.err.println("Error: " + e.getMessage());
            exitCode = 1;
        } finally {
            Arrays.fill(password, '\0');
        }
        if (exitCode != 0) {
            System.exit(exitCode);
        }
    }

    static void encrypt(Path input, Path output, char[] password)
            throws IOException, GeneralSecurityException {
        transform(input, output, password, true);
    }

    static void decrypt(Path input, Path output, char[] password)
            throws IOException, GeneralSecurityException {
        transform(input, output, password, false);
    }

    private static void transform(Path input, Path output, char[] password, boolean encrypt)
            throws IOException, GeneralSecurityException {
        Path absoluteOutput = output.toAbsolutePath().normalize();
        Path parent = absoluteOutput.getParent();
        if (absoluteOutput.getFileName() == null || parent == null || !Files.isDirectory(parent)) {
            throw new IOException("Output directory does not exist.");
        }
        if (Files.exists(absoluteOutput)) {
            throw new IOException("Output already exists; choose a different path: " + absoluteOutput);
        }

        String prefix = absoluteOutput.getFileName().toString();
        while (prefix.length() < 3) {
            prefix += "_";
        }
        Path temporary = Files.createTempFile(parent, prefix, ".tmp");
        boolean completed = false;
        try {
            if (encrypt) {
                encryptToTemporary(input, temporary, password);
            } else {
                decryptToTemporary(input, temporary, password);
            }
            Files.move(temporary, absoluteOutput);
            completed = true;
        } finally {
            if (!completed) {
                Files.deleteIfExists(temporary);
            }
        }
    }

    private static void encryptToTemporary(Path input, Path temporary, char[] password)
            throws IOException, GeneralSecurityException {
        byte[] salt = new byte[SALT_LENGTH];
        byte[] nonce = new byte[NONCE_LENGTH];
        SecureRandom random = new SecureRandom();
        random.nextBytes(salt);
        random.nextBytes(nonce);
        Cipher cipher = createCipher(Cipher.ENCRYPT_MODE, password, salt, nonce);

        try (OutputStream fileOutput = Files.newOutputStream(temporary)) {
            fileOutput.write(MAGIC);
            fileOutput.write(salt);
            fileOutput.write(nonce);
            try (CipherOutputStream encryptedOutput = new CipherOutputStream(fileOutput, cipher);
                 InputStream fileInput = Files.newInputStream(input)) {
                fileInput.transferTo(encryptedOutput);
            }
        }
    }

    private static void decryptToTemporary(Path input, Path temporary, char[] password)
            throws IOException, GeneralSecurityException {
        try (DataInputStream fileInput = new DataInputStream(Files.newInputStream(input))) {
            byte[] magic = new byte[MAGIC.length];
            fileInput.readFully(magic);
            if (!Arrays.equals(magic, MAGIC)) {
                throw new IOException("Not a supported encrypted file.");
            }

            byte[] salt = new byte[SALT_LENGTH];
            byte[] nonce = new byte[NONCE_LENGTH];
            fileInput.readFully(salt);
            fileInput.readFully(nonce);
            Cipher cipher = createCipher(Cipher.DECRYPT_MODE, password, salt, nonce);

            try (CipherInputStream decryptedInput = new CipherInputStream(fileInput, cipher);
                 OutputStream fileOutput = Files.newOutputStream(temporary)) {
                decryptedInput.transferTo(fileOutput);
            }
        }
    }

    private static Cipher createCipher(int mode, char[] password, byte[] salt, byte[] nonce)
            throws GeneralSecurityException {
        PBEKeySpec keySpec = new PBEKeySpec(password, salt, ITERATIONS, KEY_LENGTH_BITS);
        byte[] keyBytes = null;
        try {
            keyBytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(keySpec).getEncoded();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(keyBytes, "AES"),
                    new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
            return cipher;
        } finally {
            keySpec.clearPassword();
            if (keyBytes != null) {
                Arrays.fill(keyBytes, (byte) 0);
            }
        }
    }

    private static void printUsage() {
        System.err.println("Usage:");
        System.err.println("  java -jar secure-file-crypto.jar encrypt <input-file> <output-file>");
        System.err.println("  java -jar secure-file-crypto.jar decrypt <input-file> <output-file>");
    }
}
