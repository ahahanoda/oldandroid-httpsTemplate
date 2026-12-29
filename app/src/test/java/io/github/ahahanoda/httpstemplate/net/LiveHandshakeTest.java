package io.github.ahahanoda.httpstemplate.net;

import static org.junit.Assert.assertEquals;

import org.junit.Test;

import java.io.FileInputStream;
import java.io.InputStream;

/**
 * 生成した truststore.bks を使い、実サイトへ接続できることを PC の JVM 上で確かめる。
 * ネットワークが必要。実機 (Dalvik) の動作確認の代わりにはならない。
 */
public class LiveHandshakeTest {

    @Test
    public void exampleCom() throws Exception {
        check("https://example.com");
    }

    @Test
    public void githubCom() throws Exception {
        check("https://github.com");
    }

    private static void check(String url) throws Exception {
        InputStream in = new FileInputStream("src/main/res/raw/truststore.bks");
        try {
            Tls12HttpClient client = new Tls12HttpClient(
                    new BundledTrustManager(in, "changeit".toCharArray()));
            Tls12HttpClient.Result result = client.get(url, 500);
            System.out.println(url + " " + result.code + " " + result.tlsProtocol
                    + " " + result.cipherSuite);
            assertEquals(200, result.code);
            assertEquals("TLSv1.2", result.tlsProtocol);
        } finally {
            in.close();
        }
    }
}
