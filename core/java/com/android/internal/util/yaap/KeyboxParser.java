/*
 * SPDX-FileCopyrightText: 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on https://github.com/beakthoven/TrickyStoreOSS
 */
package com.android.internal.util.yaap;

import android.util.Log;
import android.util.Xml;

import com.android.internal.org.bouncycastle.asn1.ASN1Sequence;
import com.android.internal.org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import com.android.internal.org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import com.android.internal.org.bouncycastle.util.io.pem.PemObject;
import com.android.internal.org.bouncycastle.util.io.pem.PemReader;

import org.xmlpull.v1.XmlPullParser;
import org.xmlpull.v1.XmlPullParserException;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringReader;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/** @hide */
public final class KeyboxParser {
    private static final String TAG = "KeyboxParser";

    private KeyboxParser() {}

    public record Keybox(PrivateKey privateKey, List<X509Certificate> certificates) {}

    /** Returns the keyboxes by algorithm, EC or RSA. */
    public static Map<String, Keybox> parse(String xml)
            throws XmlPullParserException, IOException, GeneralSecurityException {
        XmlPullParser parser = Xml.newPullParser();
        parser.setInput(new StringReader(xml.trim()));
        Map<String, Keybox> keyboxes = new HashMap<>();
        String privateKey = null;
        List<X509Certificate> certificates = new ArrayList<>();
        while (parser.next() != XmlPullParser.END_DOCUMENT) {
            String name = parser.getName();
            if (parser.getEventType() == XmlPullParser.START_TAG) {
                switch (name) {
                    case "PrivateKey" -> privateKey = parser.nextText();
                    case "Certificate" -> certificates.add(parseCertificate(parser.nextText()));
                }
            } else if (parser.getEventType() == XmlPullParser.END_TAG && name.equals("Key")) {
                if (privateKey == null || certificates.isEmpty()) {
                    throw new IllegalArgumentException("Incomplete keybox");
                }
                X509Certificate leaf = certificates.get(0);
                keyboxes.put(leaf.getPublicKey().getAlgorithm(), new Keybox(
                        parsePrivateKey(privateKey, leaf), List.copyOf(certificates)));
                privateKey = null;
                certificates.clear();
            }
        }
        if (keyboxes.isEmpty()) throw new IllegalArgumentException("No keybox found");
        return keyboxes;
    }

    public static boolean isValid(String xml) {
        try {
            parse(xml);
            return true;
        } catch (Exception e) {
            // the message can leak the key
            Log.w(TAG, "Invalid keybox: " + e.getClass().getSimpleName());
            return false;
        }
    }

    private static byte[] readPem(String text) throws IOException {
        String pem = text.lines().map(String::strip).collect(Collectors.joining("\n"));
        PemObject object = new PemReader(new StringReader(pem)).readPemObject();
        if (object == null) throw new IllegalArgumentException("Not a PEM");
        return object.getContent();
    }

    private static X509Certificate parseCertificate(String text)
            throws IOException, GeneralSecurityException {
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(readPem(text)));
    }

    // can be PKCS#8, or SEC1/PKCS#1 which needs the algorithm from the certificate
    private static PrivateKey parsePrivateKey(String text, X509Certificate leaf)
            throws IOException, GeneralSecurityException {
        ASN1Sequence key = ASN1Sequence.getInstance(readPem(text));
        PrivateKeyInfo info = key.getObjectAt(1) instanceof ASN1Sequence
                ? PrivateKeyInfo.getInstance(key)
                : new PrivateKeyInfo(SubjectPublicKeyInfo.getInstance(
                        leaf.getPublicKey().getEncoded()).getAlgorithm(), key);
        return KeyFactory.getInstance(leaf.getPublicKey().getAlgorithm())
                .generatePrivate(new PKCS8EncodedKeySpec(info.getEncoded()));
    }
}
