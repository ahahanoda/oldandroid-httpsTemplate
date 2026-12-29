package io.github.ahahanoda.httpstemplate.net;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.security.SecureRandom;

import javax.net.ssl.SSLSocketFactory;

import io.github.ahahanoda.shaded.bc.tls.crypto.TlsCrypto;
import io.github.ahahanoda.shaded.bc.tls.crypto.impl.bc.BcTlsCrypto;

/** BouncyCastle で TLS 1.2 ハンドシェイクを行う SSLSocketFactory。 */
public class Tls12SocketFactory extends SSLSocketFactory {

    private final BundledTrustManager trustManager;
    private final TlsCrypto crypto = new BcTlsCrypto(new SecureRandom());

    public Tls12SocketFactory(BundledTrustManager trustManager) {
        this.trustManager = trustManager;
    }

    @Override
    public Socket createSocket(Socket s, String host, int port, boolean autoClose)
            throws IOException {
        return new Tls12Socket(s, host, port, autoClose, crypto, trustManager);
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
        return createSocket(new Socket(host, port), host, port, true);
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localHost, int localPort)
            throws IOException {
        return createSocket(new Socket(host, port, localHost, localPort), host, port, true);
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        return createSocket(new Socket(host, port), host.getHostName(), port, true);
    }

    @Override
    public Socket createSocket(InetAddress address, int port, InetAddress localAddress,
            int localPort) throws IOException {
        return createSocket(new Socket(address, port, localAddress, localPort),
                address.getHostName(), port, true);
    }

    @Override
    public String[] getDefaultCipherSuites() {
        return Tls12Socket.cipherSuiteNames();
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return Tls12Socket.cipherSuiteNames();
    }
}
