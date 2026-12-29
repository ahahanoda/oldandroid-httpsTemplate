package io.github.ahahanoda.httpstemplate.net;

import java.security.Principal;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;

import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSessionContext;

/** ハンドシェイク結果を OkHttp に渡すための SSLSession。 */
final class Tls12Session implements SSLSession {

    private final String host;
    private final int port;
    private final String cipherSuite;
    private final X509Certificate[] chain;
    private final long created = System.currentTimeMillis();

    Tls12Session(String host, int port, String cipherSuite, X509Certificate[] chain) {
        this.host = host;
        this.port = port;
        this.cipherSuite = cipherSuite;
        this.chain = chain;
    }

    private X509Certificate[] requireChain() throws SSLPeerUnverifiedException {
        if (chain == null) {
            throw new SSLPeerUnverifiedException("未検証の接続です");
        }
        return chain;
    }

    @Override
    public Certificate[] getPeerCertificates() throws SSLPeerUnverifiedException {
        return requireChain().clone();
    }

    @Override
    public javax.security.cert.X509Certificate[] getPeerCertificateChain()
            throws SSLPeerUnverifiedException {
        X509Certificate[] source = requireChain();
        javax.security.cert.X509Certificate[] result =
                new javax.security.cert.X509Certificate[source.length];
        try {
            for (int i = 0; i < source.length; i++) {
                result[i] = javax.security.cert.X509Certificate
                        .getInstance(source[i].getEncoded());
            }
        } catch (javax.security.cert.CertificateException e) {
            throw new SSLPeerUnverifiedException(e.toString());
        } catch (CertificateEncodingException e) {
            throw new SSLPeerUnverifiedException(e.toString());
        }
        return result;
    }

    @Override
    public Principal getPeerPrincipal() throws SSLPeerUnverifiedException {
        return requireChain()[0].getSubjectX500Principal();
    }

    @Override
    public String getCipherSuite() {
        return cipherSuite;
    }

    @Override
    public String getProtocol() {
        return chain == null ? "NONE" : "TLSv1.2";
    }

    @Override
    public String getPeerHost() {
        return host;
    }

    @Override
    public int getPeerPort() {
        return port;
    }

    @Override
    public Certificate[] getLocalCertificates() {
        return null;
    }

    @Override
    public Principal getLocalPrincipal() {
        return null;
    }

    @Override
    public int getApplicationBufferSize() {
        return 16384;
    }

    @Override
    public int getPacketBufferSize() {
        return 18443;
    }

    @Override
    public long getCreationTime() {
        return created;
    }

    @Override
    public long getLastAccessedTime() {
        return created;
    }

    @Override
    public byte[] getId() {
        return new byte[0];
    }

    @Override
    public SSLSessionContext getSessionContext() {
        return null;
    }

    @Override
    public void invalidate() {
    }

    @Override
    public boolean isValid() {
        return chain != null;
    }

    @Override
    public Object getValue(String name) {
        return null;
    }

    @Override
    public String[] getValueNames() {
        return new String[0];
    }

    @Override
    public void putValue(String name, Object value) {
    }

    @Override
    public void removeValue(String name) {
    }
}
