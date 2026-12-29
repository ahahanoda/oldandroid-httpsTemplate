package io.github.ahahanoda.httpstemplate.net;

import com.squareup.okhttp.internal.tls.OkHostnameVerifier;

import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import java.util.Vector;

import javax.net.ssl.HandshakeCompletedEvent;
import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;

import io.github.ahahanoda.shaded.bc.tls.AlertDescription;
import io.github.ahahanoda.shaded.bc.tls.CertificateRequest;
import io.github.ahahanoda.shaded.bc.tls.CipherSuite;
import io.github.ahahanoda.shaded.bc.tls.DefaultTlsClient;
import io.github.ahahanoda.shaded.bc.tls.NameType;
import io.github.ahahanoda.shaded.bc.tls.ProtocolVersion;
import io.github.ahahanoda.shaded.bc.tls.ServerName;
import io.github.ahahanoda.shaded.bc.tls.TlsAuthentication;
import io.github.ahahanoda.shaded.bc.tls.TlsClientProtocol;
import io.github.ahahanoda.shaded.bc.tls.TlsCredentials;
import io.github.ahahanoda.shaded.bc.tls.TlsFatalAlert;
import io.github.ahahanoda.shaded.bc.tls.TlsServerCertificate;
import io.github.ahahanoda.shaded.bc.tls.TlsUtils;
import io.github.ahahanoda.shaded.bc.tls.crypto.TlsCertificate;
import io.github.ahahanoda.shaded.bc.tls.crypto.TlsCrypto;

/** 接続済みの Socket の上で BouncyCastle の TLS を話す SSLSocket。 */
final class Tls12Socket extends SSLSocket {

    private static final String TLS_1_2 = "TLSv1.2";

    private static final int[] SUITE_IDS = {
        CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        CipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
    };

    /** SUITE_IDS と同じ並びの Java 名。 */
    private static final String[] SUITE_NAMES = {
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    };

    static String[] cipherSuiteNames() {
        return SUITE_NAMES.clone();
    }

    private final Socket socket;
    private final String host;
    private final int port;
    private final boolean autoClose;
    private final TlsCrypto crypto;
    private final BundledTrustManager trustManager;
    private final List<HandshakeCompletedListener> listeners =
            new ArrayList<HandshakeCompletedListener>();

    private String[] enabledSuites = cipherSuiteNames();
    private volatile TlsClientProtocol protocol;
    private volatile Tls12Session session;

    Tls12Socket(Socket socket, String host, int port, boolean autoClose, TlsCrypto crypto,
            BundledTrustManager trustManager) {
        this.socket = socket;
        this.host = host;
        this.port = port;
        this.autoClose = autoClose;
        this.crypto = crypto;
        this.trustManager = trustManager;
    }

    @Override
    public synchronized void startHandshake() throws IOException {
        if (protocol != null) {
            return;
        }
        InputStream in = socket.getInputStream();
        OutputStream out = socket.getOutputStream();
        if (!autoClose) {
            in = new FilterInputStream(in) {
                @Override
                public void close() {
                }
            };
            out = new FilterOutputStream(out) {
                @Override
                public void write(byte[] b, int off, int len) throws IOException {
                    this.out.write(b, off, len);
                }

                @Override
                public void close() {
                }
            };
        }
        TlsClientProtocol candidate = new TlsClientProtocol(in, out);
        Client client = new Client();
        try {
            candidate.connect(client);
            Tls12Session result = new Tls12Session(host, port,
                    SUITE_NAMES[indexOfSuite(client.selectedSuite)], client.peerChain);
            if (!OkHostnameVerifier.INSTANCE.verify(host, result)) {
                throw new SSLPeerUnverifiedException("証明書がホスト名と一致しません: " + host);
            }
            session = result;
            protocol = candidate;
        } catch (InterruptedIOException e) {
            throw e;
        } catch (SSLPeerUnverifiedException e) {
            socket.close();
            throw e;
        } catch (IOException e) {
            SSLHandshakeException failure =
                    new SSLHandshakeException("TLS ハンドシェイク失敗 (" + host + "): " + e);
            failure.initCause(e);
            throw failure;
        }
        for (HandshakeCompletedListener listener : listeners) {
            listener.handshakeCompleted(new HandshakeCompletedEvent(this, session));
        }
    }

    private static int indexOfSuite(int id) throws IOException {
        for (int i = 0; i < SUITE_IDS.length; i++) {
            if (SUITE_IDS[i] == id) {
                return i;
            }
        }
        throw new TlsFatalAlert(AlertDescription.illegal_parameter);
    }

    private final class Client extends DefaultTlsClient {

        int selectedSuite;
        X509Certificate[] peerChain;

        Client() {
            super(crypto);
        }

        @Override
        protected ProtocolVersion[] getSupportedVersions() {
            return new ProtocolVersion[] { ProtocolVersion.TLSv12 };
        }

        @Override
        protected int[] getSupportedCipherSuites() {
            List<Integer> ids = new ArrayList<Integer>();
            for (String name : enabledSuites) {
                for (int i = 0; i < SUITE_NAMES.length; i++) {
                    if (SUITE_NAMES[i].equals(name)) {
                        ids.add(SUITE_IDS[i]);
                    }
                }
            }
            int[] result = new int[ids.size()];
            for (int i = 0; i < result.length; i++) {
                result[i] = ids.get(i);
            }
            return TlsUtils.getSupportedCipherSuites(getCrypto(), result);
        }

        /** SNI。BouncyCastle はこの一覧から ServerNameList 拡張を組み立てる。 */
        @Override
        protected Vector getSNIServerNames() {
            // IP アドレスは SNI に入れてはいけない (RFC 6066)
            if (host.indexOf(':') >= 0 || host.matches("[0-9.]+")) {
                return null;
            }
            try {
                Vector<ServerName> names = new Vector<ServerName>();
                names.add(new ServerName(NameType.host_name, host.getBytes("US-ASCII")));
                return names;
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }

        @Override
        public void notifySelectedCipherSuite(int suite) {
            super.notifySelectedCipherSuite(suite);
            selectedSuite = suite;
        }

        @Override
        public TlsAuthentication getAuthentication() {
            return new TlsAuthentication() {
                @Override
                public void notifyServerCertificate(TlsServerCertificate server)
                        throws IOException {
                    TlsCertificate[] list = server.getCertificate().getCertificateList();
                    if (list == null || list.length == 0) {
                        throw new TlsFatalAlert(AlertDescription.bad_certificate);
                    }
                    try {
                        X509Certificate[] chain = new X509Certificate[list.length];
                        for (int i = 0; i < list.length; i++) {
                            chain[i] = trustManager.parse(list[i].getEncoded());
                        }
                        trustManager.checkServerTrusted(chain,
                                chain[0].getPublicKey().getAlgorithm());
                        peerChain = chain;
                    } catch (CertificateException e) {
                        throw new TlsFatalAlert(AlertDescription.bad_certificate, e);
                    }
                }

                @Override
                public TlsCredentials getClientCredentials(CertificateRequest request) {
                    return null;
                }
            };
        }
    }

    @Override
    public InputStream getInputStream() throws IOException {
        startHandshake();
        return protocol.getInputStream();
    }

    @Override
    public OutputStream getOutputStream() throws IOException {
        startHandshake();
        return protocol.getOutputStream();
    }

    @Override
    public void close() throws IOException {
        TlsClientProtocol current = protocol;
        try {
            if (current != null) {
                current.close();
            }
        } finally {
            if (autoClose) {
                socket.close();
            }
        }
    }

    @Override
    public SSLSession getSession() {
        try {
            startHandshake();
        } catch (IOException e) {
            return new Tls12Session(host, port, "SSL_NULL_WITH_NULL_NULL", null);
        }
        return session;
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return cipherSuiteNames();
    }

    @Override
    public String[] getEnabledCipherSuites() {
        return enabledSuites.clone();
    }

    @Override
    public void setEnabledCipherSuites(String[] suites) {
        enabledSuites = suites.clone();
    }

    @Override
    public String[] getSupportedProtocols() {
        return new String[] { TLS_1_2 };
    }

    @Override
    public String[] getEnabledProtocols() {
        return new String[] { TLS_1_2 };
    }

    @Override
    public void setEnabledProtocols(String[] protocols) {
        for (String name : protocols) {
            if (TLS_1_2.equals(name)) {
                return;
            }
        }
        throw new IllegalArgumentException("TLSv1.2 のみ対応しています");
    }

    @Override
    public void addHandshakeCompletedListener(HandshakeCompletedListener listener) {
        listeners.add(listener);
    }

    @Override
    public void removeHandshakeCompletedListener(HandshakeCompletedListener listener) {
        listeners.remove(listener);
    }

    @Override
    public void setUseClientMode(boolean mode) {
        if (!mode) {
            throw new IllegalArgumentException("クライアント専用です");
        }
    }

    @Override
    public boolean getUseClientMode() {
        return true;
    }

    @Override
    public void setNeedClientAuth(boolean need) {
    }

    @Override
    public boolean getNeedClientAuth() {
        return false;
    }

    @Override
    public void setWantClientAuth(boolean want) {
    }

    @Override
    public boolean getWantClientAuth() {
        return false;
    }

    @Override
    public void setEnableSessionCreation(boolean flag) {
    }

    @Override
    public boolean getEnableSessionCreation() {
        return true;
    }

    // ここから下は元の Socket への委譲

    @Override
    public boolean isConnected() {
        return socket.isConnected();
    }

    @Override
    public boolean isClosed() {
        return socket.isClosed();
    }

    @Override
    public boolean isBound() {
        return socket.isBound();
    }

    @Override
    public boolean isInputShutdown() {
        return socket.isInputShutdown();
    }

    @Override
    public boolean isOutputShutdown() {
        return socket.isOutputShutdown();
    }

    @Override
    public void shutdownInput() throws IOException {
        socket.shutdownInput();
    }

    @Override
    public void shutdownOutput() throws IOException {
        socket.shutdownOutput();
    }

    @Override
    public InetAddress getInetAddress() {
        return socket.getInetAddress();
    }

    @Override
    public InetAddress getLocalAddress() {
        return socket.getLocalAddress();
    }

    @Override
    public int getPort() {
        return socket.getPort();
    }

    @Override
    public int getLocalPort() {
        return socket.getLocalPort();
    }

    @Override
    public SocketAddress getRemoteSocketAddress() {
        return socket.getRemoteSocketAddress();
    }

    @Override
    public SocketAddress getLocalSocketAddress() {
        return socket.getLocalSocketAddress();
    }

    @Override
    public void setSoTimeout(int timeout) throws SocketException {
        socket.setSoTimeout(timeout);
    }

    @Override
    public int getSoTimeout() throws SocketException {
        return socket.getSoTimeout();
    }

    @Override
    public void setTcpNoDelay(boolean on) throws SocketException {
        socket.setTcpNoDelay(on);
    }

    @Override
    public boolean getTcpNoDelay() throws SocketException {
        return socket.getTcpNoDelay();
    }

    @Override
    public void setKeepAlive(boolean on) throws SocketException {
        socket.setKeepAlive(on);
    }

    @Override
    public boolean getKeepAlive() throws SocketException {
        return socket.getKeepAlive();
    }

    @Override
    public void setSoLinger(boolean on, int linger) throws SocketException {
        socket.setSoLinger(on, linger);
    }
}
