package io.github.ahahanoda.httpstemplate.net;

import android.content.Context;

import com.squareup.okhttp.CipherSuite;
import com.squareup.okhttp.ConnectionSpec;
import com.squareup.okhttp.Interceptor;
import com.squareup.okhttp.OkHttpClient;
import com.squareup.okhttp.Request;
import com.squareup.okhttp.Response;
import com.squareup.okhttp.TlsVersion;

import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLSocket;

import io.github.ahahanoda.httpstemplate.R;

/**
 * TLS 1.2 + SNI + 内蔵ルート証明書で通信する OkHttp 2.7.5 のラッパー。
 * 通信は必ずバックグラウンドスレッドで呼ぶこと。インスタンスは使い回すこと。
 */
public class Tls12HttpClient {

    private static final String TLS_HEADER = "X-Local-Tls-Protocol";
    private static final char[] TRUSTSTORE_PASSWORD = "changeit".toCharArray();

    private final OkHttpClient client;

    public Tls12HttpClient(Context context) throws IOException, GeneralSecurityException {
        InputStream in = context.getResources().openRawResource(R.raw.truststore);
        BundledTrustManager trustManager;
        try {
            trustManager = new BundledTrustManager(in, TRUSTSTORE_PASSWORD);
        } finally {
            in.close();
        }
        client = create(trustManager);
    }

    /** テスト用。Context を使わずに組み立てる。 */
    Tls12HttpClient(BundledTrustManager trustManager) {
        client = create(trustManager);
    }

    private static OkHttpClient create(BundledTrustManager trustManager) {
        OkHttpClient client = new OkHttpClient();
        client.setSslSocketFactory(new Tls12SocketFactory(trustManager));
        ConnectionSpec tls12 = new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
                .tlsVersions(TlsVersion.TLS_1_2)
                .cipherSuites(Tls12Socket.cipherSuiteNames())
                .build();
        client.setConnectionSpecs(Arrays.asList(tls12, ConnectionSpec.CLEARTEXT));
        client.setConnectTimeout(20, TimeUnit.SECONDS);
        client.setReadTimeout(30, TimeUnit.SECONDS);
        client.setWriteTimeout(30, TimeUnit.SECONDS);
        // 応答がどの TLS バージョンで届いたかを、ローカルなヘッダーとして付ける
        client.networkInterceptors().add(new Interceptor() {
            @Override
            public Response intercept(Chain chain) throws IOException {
                Response response = chain.proceed(chain.request());
                Socket socket = chain.connection().getSocket();
                String protocol = socket instanceof SSLSocket
                        ? ((SSLSocket) socket).getSession().getProtocol()
                        : "なし（平文）";
                return response.newBuilder().header(TLS_HEADER, protocol).build();
            }
        });
        return client;
    }

    /** 任意のリクエストを実行する。呼び出し側で response.body() を閉じること。 */
    public Response execute(Request request) throws IOException {
        return client.newCall(request).execute();
    }

    /** GET して、本文の先頭 maxChars 文字までを返す。 */
    public Result get(String url, int maxChars) throws IOException {
        long start = System.currentTimeMillis();
        Response response = execute(new Request.Builder()
                .url(url)
                .header("User-Agent", "oldandroid-httpsTemplate/1.0")
                .build());
        Reader reader = response.body().charStream();
        try {
            char[] buffer = new char[maxChars];
            int length = 0;
            while (length < maxChars) {
                int read = reader.read(buffer, length, maxChars - length);
                if (read == -1) {
                    break;
                }
                length += read;
            }
            CipherSuite suite = response.handshake() == null
                    ? null : CipherSuite.forJavaName(response.handshake().cipherSuite());
            return new Result(response, suite == null ? "なし（平文）" : suite.name(),
                    new String(buffer, 0, length), System.currentTimeMillis() - start);
        } finally {
            reader.close();
        }
    }

    public static final class Result {
        public final String url;
        public final int code;
        public final String message;
        public final String httpProtocol;
        public final String tlsProtocol;
        public final String cipherSuite;
        public final String bodyPreview;
        public final long elapsedMillis;

        Result(Response response, String cipherSuite, String bodyPreview, long elapsedMillis) {
            this.url = response.request().urlString();
            this.code = response.code();
            this.message = response.message();
            this.httpProtocol = response.protocol().toString();
            this.tlsProtocol = response.header(TLS_HEADER);
            this.cipherSuite = cipherSuite;
            this.bodyPreview = bodyPreview;
            this.elapsedMillis = elapsedMillis;
        }
    }
}
