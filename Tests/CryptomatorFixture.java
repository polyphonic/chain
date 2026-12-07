// Synthetic interoperability fixture using upstream CryptoFS/CryptoLib APIs.
// No cryptography is implemented here, and no upstream implementation is bundled.
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import org.cryptomator.cryptofs.CryptoFileSystemProperties;
import org.cryptomator.cryptofs.CryptoFileSystemProvider;
import org.cryptomator.cryptolib.api.Masterkey;
import org.cryptomator.cryptolib.common.MasterkeyFileAccess;

public final class CryptomatorFixture {
    public static void main(String[] args) throws Exception {
        if (args.length != 2) throw new IllegalArgumentException("Expected fixture mode and directory");
        Path directory = Path.of(args[1]);
        String password = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8)).readLine();
        if (password == null || password.isEmpty()) throw new IllegalArgumentException("Missing synthetic password");
        var random = new SecureRandom();
        var keyFile = new MasterkeyFileAccess(new byte[0], random);
        if (args[0].equals("create")) {
            Files.createDirectory(directory); // Refuse any pre-existing location.
            try (var key = Masterkey.generate(random)) {
                var properties = CryptoFileSystemProperties.cryptoFileSystemProperties()
                    .withKeyLoader(ignored -> key.copy()).build();
                keyFile.persist(key, directory.resolve("masterkey.cryptomator"), password);
                CryptoFileSystemProvider.initialize(directory, properties, URI.create("masterkeyfile:masterkey.cryptomator"));
                try (var filesystem = CryptoFileSystemProvider.newFileSystem(directory, properties)) {
                    Files.writeString(filesystem.getPath("/from-upstream.txt"), "Chain synthetic upstream fixture\n", StandardCharsets.UTF_8);
                    Files.writeString(filesystem.getPath("/synthetic café.txt"), "Unicode filename fixture\n", StandardCharsets.UTF_8);
                }
            }
        } else if (args[0].equals("verify")) {
            var properties = CryptoFileSystemProperties.cryptoFileSystemProperties()
                .withKeyLoader(ignored -> keyFile.load(directory.resolve("masterkey.cryptomator"), password)).build();
            try (var filesystem = CryptoFileSystemProvider.newFileSystem(directory, properties)) {
                byte[] expected = new byte[131073];
                for (int i = 0; i < expected.length; i++) expected[i] = (byte)(i % 251);
                if (!Arrays.equals(Files.readAllBytes(filesystem.getPath("/from-webdav.bin")), expected)) {
                    throw new IllegalStateException("Synthetic byte identity mismatch");
                }
            }
        } else {
            throw new IllegalArgumentException("Unknown fixture mode");
        }
        System.out.println("Synthetic upstream fixture passed");
    }
}
