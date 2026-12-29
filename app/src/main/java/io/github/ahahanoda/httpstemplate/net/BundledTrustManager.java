package io.github.ahahanoda.httpstemplate.net;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Provider;
import java.security.cert.CertPathBuilder;
import java.security.cert.CertStore;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.PKIXBuilderParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509CertSelector;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import javax.net.ssl.X509TrustManager;

import io.github.ahahanoda.shaded.bc.jce.provider.BouncyCastleProvider;

/**
 * アプリ内蔵の BKS トラストストアだけを信頼する TrustManager。
 * Android 2.3 の標準実装は楕円曲線の署名や新しい BKS 形式を扱えないため、
 * 読み込みと検証はすべて同梱の BouncyCastle で行う。失効確認はしない。
 */
public class BundledTrustManager implements X509TrustManager {

    private static final String EKU_SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
    private static final String EKU_ANY = "2.5.29.37.0";

    private final Provider provider = new BouncyCastleProvider();
    private final Set<TrustAnchor> anchors = new HashSet<TrustAnchor>();

    public BundledTrustManager(InputStream bks, char[] password)
            throws IOException, GeneralSecurityException {
        KeyStore store = KeyStore.getInstance("BKS", provider);
        store.load(bks, password);
        Enumeration<String> aliases = store.aliases();
        while (aliases.hasMoreElements()) {
            java.security.cert.Certificate cert = store.getCertificate(aliases.nextElement());
            if (cert instanceof X509Certificate) {
                anchors.add(new TrustAnchor((X509Certificate) cert, null));
            }
        }
        if (anchors.isEmpty()) {
            throw new GeneralSecurityException("トラストストアに証明書がありません");
        }
    }

    X509Certificate parse(byte[] der) throws CertificateException {
        CertificateFactory factory = CertificateFactory.getInstance("X.509", provider);
        return (X509Certificate) factory.generateCertificate(new ByteArrayInputStream(der));
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType)
            throws CertificateException {
        if (chain == null || chain.length == 0) {
            throw new CertificateException("サーバー証明書がありません");
        }
        X509Certificate leaf = chain[0];
        leaf.checkValidity();
        List<String> usages = leaf.getExtendedKeyUsage();
        if (usages != null && !usages.contains(EKU_SERVER_AUTH) && !usages.contains(EKU_ANY)) {
            throw new CertificateException("サーバー認証に使えない証明書です");
        }
        try {
            X509CertSelector target = new X509CertSelector();
            target.setCertificate(leaf);
            PKIXBuilderParameters params = new PKIXBuilderParameters(anchors, target);
            params.setRevocationEnabled(false);
            List<X509Certificate> presented =
                    new ArrayList<X509Certificate>(Arrays.asList(chain));
            params.addCertStore(CertStore.getInstance("Collection",
                    new CollectionCertStoreParameters(presented), provider));
            CertPathBuilder.getInstance("PKIX", provider).build(params);
        } catch (GeneralSecurityException e) {
            CertificateException failure = new CertificateException(
                    "証明書チェーンを検証できません（端末の日付も確認してください）: "
                            + leaf.getSubjectX500Principal());
            failure.initCause(e);
            throw failure;
        }
    }

    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType)
            throws CertificateException {
        throw new CertificateException("クライアント認証には対応していません");
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() {
        List<X509Certificate> issuers = new ArrayList<X509Certificate>(anchors.size());
        for (TrustAnchor anchor : anchors) {
            issuers.add(anchor.getTrustedCert());
        }
        return issuers.toArray(new X509Certificate[issuers.size()]);
    }
}
