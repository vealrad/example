package example;

import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpServer;
import io.vertx.core.http.HttpServerOptions;
import io.vertx.core.net.PemKeyCertOptions;
import io.vertx.core.net.PemTrustOptions;
import io.vertx.core.net.ServerSSLOptions;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.StringWriter;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Date;
import java.util.concurrent.atomic.AtomicInteger;

/** Synthetic CRL rotation test. No production keys or certificates required. */
public final class CrlRetentionReproducer {
  private static final int ROTATIONS = Integer.getInteger("rotations", 30);
  private static final int ENTRIES = Integer.getInteger("entries", 20000);
  private static final long DELAY_MS = Long.getLong("delayMs", 1000L);

  private final Vertx vertx = Vertx.vertx();
  private final AtomicInteger completed = new AtomicInteger();
  private final KeyPair keyPair;
  private final String certPem;
  private final String keyPem;

  private CrlRetentionReproducer() throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    keyPair = generator.generateKeyPair();
    X500Name issuer = new X500Name("CN=localhost");
    Instant now = Instant.now();
    ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate());
    X509CertificateHolder holder = new JcaX509v3CertificateBuilder(
        issuer, BigInteger.ONE, Date.from(now.minusSeconds(3600)),
        Date.from(now.plusSeconds(86400)), issuer, keyPair.getPublic()).build(signer);
    X509Certificate cert = new JcaX509CertificateConverter().getCertificate(holder);
    certPem = pem(cert);
    keyPem = pem(keyPair.getPrivate());
  }

  private static String pem(Object object) throws Exception {
    StringWriter out = new StringWriter();
    try (JcaPEMWriter writer = new JcaPEMWriter(out)) { writer.writeObject(object); }
    return out.toString();
  }

  private byte[] createCrl(int version) throws Exception {
    Instant now = Instant.now();
    X509v2CRLBuilder builder = new X509v2CRLBuilder(
        new X500Name("CN=localhost"), Date.from(now.minusSeconds(60)));
    builder.setNextUpdate(Date.from(now.plusSeconds(86400)));
    builder.addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.valueOf(version)));
    for (int i = 0; i < ENTRIES; i++) {
      builder.addCRLEntry(BigInteger.valueOf(i + 1000L), Date.from(now.minusSeconds(120)), 0);
    }
    ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA").build(keyPair.getPrivate());
    // DER bytes; parsed into X509CRLImpl by the JDK TLS stack when supported.
    byte[] der = builder.build(signer).getEncoded();
    // Fail fast if the generated CRL is invalid.
    new JcaX509CRLConverter().getCRL(builder.build(signer));
    return der;
  }

  private PemKeyCertOptions keyCert() {
    return new PemKeyCertOptions().setKeyValue(Buffer.buffer(keyPem))
        .setCertValue(Buffer.buffer(certPem));
  }

  private PemTrustOptions trust() {
    return new PemTrustOptions().addCertValue(Buffer.buffer(certPem));
  }

  private ServerSSLOptions sslOptions(byte[] crl) {
    ServerSSLOptions options = new ServerSSLOptions();
    options.setKeyCertOptions(keyCert());
    options.setTrustOptions(trust());
    options.addCrlValue(Buffer.buffer(crl));
    return options;
  }

  private void rotate(HttpServer server, int version) {
    if (version > ROTATIONS) {
      System.out.println("DONE. Keep process alive for heap dump (jcmd <pid> GC.heap_dump /tmp/crl.hprof).");
      return;
    }
    // Generate on worker to avoid blocking the event loop.
    vertx.executeBlocking(() -> createCrl(version)).onComplete(generated -> {
      if (generated.failed()) { generated.cause().printStackTrace(); return; }
      server.updateSSLOptions(sslOptions(generated.result())).onComplete(updated -> {
        if (updated.failed()) { updated.cause().printStackTrace(); return; }
        int n = completed.incrementAndGet();
        Runtime rt = Runtime.getRuntime();
        long used = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024);
        System.out.printf("rotation=%d/%d crlBytes=%d heapUsedMB=%d%n",
            n, ROTATIONS, generated.result().length, used);
        vertx.setTimer(DELAY_MS, id -> rotate(server, version + 1));
      });
    });
  }

  private void run() throws Exception {
    byte[] firstCrl = createCrl(0);
    HttpServerOptions options = new HttpServerOptions().setSsl(true).setPort(8443);
    options.setKeyCertOptions(keyCert());
    options.setTrustOptions(trust());
    options.addCrlValue(Buffer.buffer(firstCrl));
    vertx.createHttpServer(options)
        .requestHandler(req -> req.response().end("ok"))
        .listen().onComplete(start -> {
          if (start.failed()) { start.cause().printStackTrace(); return; }
          System.out.printf("Listening on 8443, rotations=%d, entries=%d%n", ROTATIONS, ENTRIES);
          rotate(start.result(), 1);
        });
  }

  public static void main(String[] args) throws Exception { new CrlRetentionReproducer().run(); }
}
