import java.io.IOException;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.Base64;

public class DigitalSignatureCLI {
    public static void main(String[] args) {
        if (args.length < 1) {
            usage();
            System.exit(1);
        }

        try {
            switch (args[0]) {
                case "generate-keys":
                    // usage: generate-keys private.pem public.pem
                    if (args.length != 3) { usage(); System.exit(1); }
                    generateKeys(args[1], args[2]);
                    break;
                case "sign":
                    // usage: sign private.pem input.txt signature.sig
                    if (args.length != 4) { usage(); System.exit(1); }
                    sign(args[1], args[2], args[3]);
                    break;
                case "verify":
                    // usage: verify public.pem input.txt signature.sig
                    if (args.length != 4) { usage(); System.exit(1); }
                    verify(args[1], args[2], args[3]);
                    break;
                default:
                    usage();
                    System.exit(1);
            }
        } catch (Exception e) {
            System.err.println("ERROR: " + e.getMessage());
            e.printStackTrace();
            System.exit(2);
        }
    }

    private static void usage() {
        System.out.println("Usage:");
        System.out.println("  java DigitalSignatureCLI generate-keys <private.pem> <public.pem>");
        System.out.println("  java DigitalSignatureCLI sign <private.pem> <input-file> <signature-file>");
        System.out.println("  java DigitalSignatureCLI verify <public.pem> <input-file> <signature-file>");
    }

    // Generate RSA keypair and save as Base64 encoded bytes
    private static void generateKeys(String privatePath, String publicPath) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();

        PrivateKey privateKey = kp.getPrivate();
        PublicKey publicKey = kp.getPublic();

        // Save in Base64 (PEM-like without header/footer)
        writeBase64File(privatePath, privateKey.getEncoded());
        writeBase64File(publicPath, publicKey.getEncoded());

        System.out.println("Keys generated:");
        System.out.println("  Private key -> " + privatePath);
        System.out.println("  Public  key -> " + publicPath);
    }

    private static void sign(String privateKeyPath, String inputPath, String signaturePath) throws Exception {
        PrivateKey privateKey = readPrivateKey(privateKeyPath);
        byte[] data = Files.readAllBytes(Paths.get(inputPath));

        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(privateKey);
        sig.update(data);
        byte[] signatureBytes = sig.sign();

        writeBase64File(signaturePath, signatureBytes);

        System.out.println("Signed " + inputPath + " -> " + signaturePath);
    }

    private static void verify(String publicKeyPath, String inputPath, String signaturePath) throws Exception {
        PublicKey publicKey = readPublicKey(publicKeyPath);
        byte[] data = Files.readAllBytes(Paths.get(inputPath));
        byte[] signatureBytes = readBase64File(signaturePath);

        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initVerify(publicKey);
        sig.update(data);
        boolean ok = sig.verify(signatureBytes);

        System.out.println("Verification result: " + (ok ? "VERIFIED" : "FAILED"));
    }

    // --- Helpers: read/write Base64 files and keys ---

    private static void writeBase64File(String path, byte[] bytes) throws IOException {
        String b64 = Base64.getEncoder().encodeToString(bytes);
        Files.write(Paths.get(path), b64.getBytes(), StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
    }

    private static byte[] readBase64FileBytes(String path) throws IOException {
        String content = Files.readString(Paths.get(path)).trim();
        return Base64.getDecoder().decode(content);
    }

    private static byte[] readBase64File(String path) throws IOException {
        return readBase64FileBytes(path);
    }

    private static PrivateKey readPrivateKey(String path) throws Exception {
        byte[] keyBytes = readBase64FileBytes(path);
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(keyBytes);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePrivate(spec);
    }

    private static PublicKey readPublicKey(String path) throws Exception {
        byte[] keyBytes = readBase64FileBytes(path);
        X509EncodedKeySpec spec = new X509EncodedKeySpec(keyBytes);
        KeyFactory kf = KeyFactory.getInstance("RSA");
        return kf.generatePublic(spec);
    }
}
