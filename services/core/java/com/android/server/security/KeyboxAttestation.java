/*
 * SPDX-FileCopyrightText: 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on https://github.com/beakthoven/TrickyStoreOSS
 */
package com.android.server.security;

import android.annotation.Nullable;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.hardware.security.keymint.KeyOrigin;
import android.hardware.security.keymint.KeyParameter;
import android.hardware.security.keymint.KeyParameterValue;
import android.hardware.security.keymint.KeyPurpose;
import android.hardware.security.keymint.SecurityLevel;
import android.hardware.security.keymint.Tag;
import android.hardware.security.keymint.TagType;
import android.os.Build;
import android.os.SystemClock;
import android.os.SystemProperties;
import android.os.UserHandle;
import android.security.KeyStore2;
import android.security.KeyStoreException;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.system.keystore2.Authorization;
import android.util.Slog;

import com.android.framework.protobuf.ByteString;
import com.android.internal.org.bouncycastle.asn1.ASN1Boolean;
import com.android.internal.org.bouncycastle.asn1.ASN1Encodable;
import com.android.internal.org.bouncycastle.asn1.ASN1EncodableVector;
import com.android.internal.org.bouncycastle.asn1.ASN1Enumerated;
import com.android.internal.org.bouncycastle.asn1.ASN1Integer;
import com.android.internal.org.bouncycastle.asn1.ASN1ObjectIdentifier;
import com.android.internal.org.bouncycastle.asn1.DERNull;
import com.android.internal.org.bouncycastle.asn1.DEROctetString;
import com.android.internal.org.bouncycastle.asn1.DERSequence;
import com.android.internal.org.bouncycastle.asn1.DERSet;
import com.android.internal.org.bouncycastle.asn1.DERTaggedObject;
import com.android.internal.org.bouncycastle.asn1.x500.X500Name;
import com.android.internal.org.bouncycastle.asn1.x509.BasicConstraints;
import com.android.internal.org.bouncycastle.asn1.x509.Extension;
import com.android.internal.org.bouncycastle.asn1.x509.KeyUsage;
import com.android.internal.org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import com.android.internal.org.bouncycastle.cert.X509v3CertificateBuilder;
import com.android.internal.org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.LocalDate;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** @hide */
class KeyboxAttestation {
    private static final String TAG = "KeyboxAttestation";
    private static final int TEE = SecurityLevel.TRUSTED_ENVIRONMENT;
    private static final ASN1ObjectIdentifier OID =
            new ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17");
    private static final String PROP_BOOT_KEY = "ro.boot.vbmeta.public_key_digest";
    private static final String PROP_BOOT_HASH = "ro.boot.vbmeta.digest";
    private static final String PROBE_ALIAS = "keybox_probe";
    private static final long ID_ROTATION_MS = 30L * 24 * 60 * 60 * 1000;
    // 9999-12-31T23:59:59Z
    private static final long NO_EXPIRY = 253402300799000L;
    private static final int MAX_APPLICATION_ID_SIZE = 1024;

    private final Context mContext;
    private final File mDir;
    private boolean mProbed;
    @Nullable private AndroidKeystoreAttestationVerificationAttributes mTee;
    private byte[] mBootKey;
    private byte[] mBootHash;

    KeyboxAttestation(Context context, File dir) {
        mContext = context;
        mDir = dir;
    }

    /** Attestation from the real TEE, null if it's broken. */
    @Nullable
    synchronized AndroidKeystoreAttestationVerificationAttributes getTee() {
        for (int i = 0; !mProbed && i < 3; i++) {
            try {
                mTee = AndroidKeystoreAttestationVerificationAttributes.fromCertificate(probe());
                mProbed = true;
            } catch (Exception e) {
                Slog.w(TAG, "TEE attestation failed", e);
                if (!(e.getCause() instanceof KeyStoreException cause
                        && cause.isTransientFailure())) {
                    break;
                }
                SystemClock.sleep(1000);
            }
        }
        mProbed = true;
        return mTee;
    }

    private static X509Certificate probe() throws GeneralSecurityException, IOException {
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
            generator.initialize(new KeyGenParameterSpec.Builder(PROBE_ALIAS,
                    KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(randomBytes(16))
                    .build());
            generator.generateKeyPair();
            return (X509Certificate) keyStore.getCertificate(PROBE_ALIAS);
        } finally {
            keyStore.deleteEntry(PROBE_ALIAS);
        }
    }

    synchronized byte[] getBootKey() {
        if (mBootKey == null) {
            var tee = getTeeIfMissing(PROP_BOOT_KEY);
            mBootKey = resolve(PROP_BOOT_KEY, tee != null ? tee.getVerifiedBootKey() : null,
                    "boot_key");
        }
        return mBootKey;
    }

    synchronized byte[] getBootHash() {
        if (mBootHash == null) {
            var tee = getTeeIfMissing(PROP_BOOT_HASH);
            mBootHash = resolve(PROP_BOOT_HASH, tee != null ? tee.getVerifiedBootHash() : null,
                    "boot_hash");
        }
        return mBootHash;
    }

    @Nullable
    private AndroidKeystoreAttestationVerificationAttributes getTeeIfMissing(String prop) {
        return SystemProperties.get(prop).length() == 64 ? null : getTee();
    }

    private byte[] resolve(String prop, @Nullable ByteString real, String file) {
        String value = SystemProperties.get(prop);
        if (value.length() == 64) return HexFormat.of().parseHex(value);
        // all zeros when the TEE doesn't know it
        byte[] digest = real != null && !Arrays.equals(real.toByteArray(), new byte[real.size()])
                ? real.toByteArray() : getSeed(file);
        try {
            SystemProperties.set(prop, HexFormat.of().formatHex(digest));
        } catch (RuntimeException e) {
            Slog.w(TAG, "Failed to set " + prop, e);
        }
        return digest;
    }

    private byte[] getSeed(String name) {
        File file = new File(mDir, name);
        try {
            if (file.length() == 32) return Files.readAllBytes(file.toPath());
            byte[] seed = randomBytes(32);
            Files.write(file.toPath(), seed);
            return seed;
        } catch (IOException e) {
            Slog.e(TAG, "Failed to store " + name, e);
            return randomBytes(32);
        }
    }

    private static byte[] randomBytes(int size) {
        byte[] bytes = new byte[size];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }

    private static boolean isLocked() {
        String state = SystemProperties.get("ro.boot.vbmeta.device_state");
        if (!state.isEmpty()) return state.equals("locked");
        return SystemProperties.getBoolean("ro.boot.flash.locked", true);
    }

    private static int getBootState() {
        return switch (SystemProperties.get("ro.boot.verifiedbootstate")) {
            case "yellow" -> 1;
            case "orange" -> 2;
            case "red" -> 3;
            default -> 0;
        };
    }

    /** KeyMint keys stop working once these change, so do ours. */
    byte[] rootOfTrustDigest() {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(getBootKey());
            digest.update((byte) (isLocked() ? 1 : 0));
            digest.update((byte) getBootState());
            return digest.digest();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private int getOsVersion() {
        var tee = getTee();
        return tee != null ? tee.getKeyOsVersion()
                : Integer.parseInt(Build.VERSION.RELEASE) * 10000;
    }

    int getVersion() {
        var tee = getTee();
        if (tee != null) return tee.getAttestationVersion();
        PackageManager pm = mContext.getPackageManager();
        for (int version = 500; version >= 100; version -= 100) {
            if (pm.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE, version)) {
                return version;
            }
        }
        return 500;
    }

    List<PackageInfo> getPackages(int uid) throws PackageManager.NameNotFoundException {
        PackageManager pm = mContext.getPackageManager();
        String[] names = pm.getPackagesForUid(uid);
        if (names == null) throw new PackageManager.NameNotFoundException("uid " + uid);
        List<PackageInfo> packages = new ArrayList<>();
        for (String name : names) {
            packages.add(pm.getPackageInfoAsUser(name, PackageManager.GET_SIGNATURES,
                    UserHandle.getUserId(uid)));
        }
        return packages;
    }

    // same info that KeyAttestationApplicationIdProviderService gives to keystore
    private byte[] getApplicationId(int uid)
            throws PackageManager.NameNotFoundException, GeneralSecurityException, IOException {
        ASN1EncodableVector packages = new ASN1EncodableVector();
        ASN1EncodableVector signers = new ASN1EncodableVector();
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        List<PackageInfo> infos = getPackages(uid);
        // keystore estimates the size like this and drops what doesn't fit
        int size = 16;
        for (PackageInfo info : infos) {
            byte[] name = info.packageName.getBytes(StandardCharsets.UTF_8);
            size += 15 + name.length;
            if (size > MAX_APPLICATION_ID_SIZE) break;
            packages.add(new DERSequence(new ASN1Encodable[] {
                    new DEROctetString(name), new ASN1Integer(info.getLongVersionCode())}));
        }
        // packages sharing a uid have the same signers
        for (Signature signer : infos.get(0).signatures) {
            size += 34;
            if (size > MAX_APPLICATION_ID_SIZE) break;
            signers.add(new DEROctetString(digest.digest(signer.toByteArray())));
        }
        return new DERSequence(new ASN1Encodable[] {
                new DERSet(packages), new DERSet(signers)}).getEncoded();
    }

    private byte[] getUniqueId(long createdAt, byte[] applicationId)
            throws GeneralSecurityException, IOException {
        long counter = createdAt / ID_ROTATION_MS;
        File factoryReset = new File(mDir, "timestamp");
        boolean wasReset = factoryReset.createNewFile()
                || counter * ID_ROTATION_MS <= factoryReset.lastModified();
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(getSeed("hbk"), "HmacSHA256"));
        mac.update(ByteBuffer.allocate(Long.BYTES).order(ByteOrder.LITTLE_ENDIAN)
                .putLong(0, counter));
        mac.update(applicationId);
        mac.update((byte) (wasReset ? 1 : 0));
        return Arrays.copyOf(mac.doFinal(), 16);
    }

    private static Authorization authorization(int level, KeyParameter param) {
        Authorization authorization = new Authorization();
        authorization.securityLevel = level;
        authorization.keyParameter = param;
        return authorization;
    }

    private static Authorization authorization(int level, int tag, int value) {
        return authorization(level, KeyboxParams.of(tag, KeyParameterValue.integer(value)));
    }

    /** What keystore would return for a key generated with these params. */
    Authorization[] authorize(KeyParameter[] params, String securityPatch, int uid) {
        List<Authorization> out = new ArrayList<>();
        boolean hasSingleUse = mContext.getPackageManager().hasSystemFeature(
                PackageManager.FEATURE_KEYSTORE_SINGLE_USE_KEY);
        for (KeyParameter param : params) {
            switch (param.tag) {
                case Tag.PURPOSE, Tag.ALGORITHM, Tag.KEY_SIZE, Tag.BLOCK_MODE, Tag.DIGEST,
                        Tag.PADDING, Tag.CALLER_NONCE, Tag.EC_CURVE, Tag.RSA_PUBLIC_EXPONENT,
                        Tag.RSA_OAEP_MGF_DIGEST, Tag.NO_AUTH_REQUIRED ->
                        out.add(authorization(TEE, param));
                case Tag.ACTIVE_DATETIME, Tag.ORIGINATION_EXPIRE_DATETIME,
                        Tag.USAGE_EXPIRE_DATETIME ->
                        out.add(authorization(SecurityLevel.KEYSTORE, param));
                // KeyMint only knows about single use keys, if at all
                case Tag.USAGE_COUNT_LIMIT -> out.add(authorization(
                        hasSingleUse && param.value.getInteger() == 1
                                ? TEE : SecurityLevel.KEYSTORE, param));
                default -> { }
            }
        }
        out.add(authorization(TEE,
                KeyboxParams.of(Tag.ORIGIN, KeyParameterValue.origin(KeyOrigin.GENERATED))));
        out.add(authorization(TEE, Tag.OS_VERSION, getOsVersion()));
        try {
            LocalDate patch = LocalDate.parse(securityPatch);
            int month = patch.getYear() * 100 + patch.getMonthValue();
            int vendor = month * 100 + patch.getDayOfMonth();
            int boot = vendor;
            var tee = getTee();
            // these can differ from the ROM, only keep our date when it's spoofed
            if (tee != null && securityPatch.equals(Build.VERSION.SECURITY_PATCH)) {
                try {
                    month = tee.getKeyOsPatchLevel();
                    vendor = tee.getKeyVendorPatchLevel();
                    boot = tee.getKeyBootPatchLevel();
                } catch (IllegalStateException e) {
                    Slog.i(TAG, "TEE doesn't have all patch levels");
                }
            }
            out.add(authorization(TEE, Tag.OS_PATCHLEVEL, month));
            out.add(authorization(TEE, Tag.VENDOR_PATCHLEVEL, vendor));
            out.add(authorization(TEE, Tag.BOOT_PATCHLEVEL, boot));
        } catch (DateTimeParseException e) {
            Slog.w(TAG, "Bad security patch " + securityPatch);
        }
        out.add(authorization(SecurityLevel.KEYSTORE, KeyboxParams.of(Tag.CREATION_DATETIME,
                KeyParameterValue.dateTime(System.currentTimeMillis()))));
        out.add(authorization(SecurityLevel.SOFTWARE, Tag.USER_ID, UserHandle.getUserId(uid)));
        return out.toArray(new Authorization[0]);
    }

    static ASN1Encodable encode(KeyParameter param) {
        return switch (KeyboxParams.type(param.tag)) {
            case TagType.BOOL -> DERNull.INSTANCE;
            case TagType.BYTES, TagType.BIGNUM -> new DEROctetString(param.value.getBlob());
            default -> new ASN1Integer(KeyboxParams.number(param.value));
        };
    }

    private static DERSequence encodeList(List<KeyParameter> params,
            Map<Integer, ASN1Encodable> extra) {
        Map<Integer, ASN1Encodable> fields = new TreeMap<>(extra);
        Map<Integer, ASN1EncodableVector> sets = new TreeMap<>();
        for (KeyParameter param : params) {
            int id = KeyboxParams.id(param.tag);
            if (KeyboxParams.isRepeatable(param.tag)) {
                sets.computeIfAbsent(id, key -> new ASN1EncodableVector()).add(encode(param));
            } else {
                fields.put(id, encode(param));
            }
        }
        sets.forEach((id, values) -> fields.put(id, new DERSet(values)));
        ASN1EncodableVector out = new ASN1EncodableVector();
        fields.forEach((id, value) -> out.add(new DERTaggedObject(true, id, value)));
        return new DERSequence(out);
    }

    private Extension buildExtension(KeyParameter[] params, Authorization[] authorizations,
            int uid) throws Exception {
        var tee = getTee();
        int version = getVersion();
        int keyMintVersion = tee != null ? tee.getKeymasterVersion() : version;

        List<KeyParameter> hardware = new ArrayList<>();
        List<KeyParameter> software = new ArrayList<>();
        long createdAt = 0;
        for (Authorization auth : authorizations) {
            KeyParameter param = auth.keyParameter;
            if (param.tag == Tag.USER_ID) continue;
            if (param.tag == Tag.RSA_OAEP_MGF_DIGEST && version < 100) continue;
            if (param.tag == Tag.CREATION_DATETIME) createdAt = param.value.getDateTime();
            (auth.securityLevel == TEE ? hardware : software).add(param);
        }
        for (KeyParameter param : params) {
            switch (param.tag) {
                case Tag.ATTESTATION_ID_BRAND, Tag.ATTESTATION_ID_DEVICE,
                        Tag.ATTESTATION_ID_PRODUCT, Tag.ATTESTATION_ID_SERIAL,
                        Tag.ATTESTATION_ID_IMEI, Tag.ATTESTATION_ID_MEID,
                        Tag.ATTESTATION_ID_MANUFACTURER, Tag.ATTESTATION_ID_MODEL ->
                        hardware.add(param);
                case Tag.ATTESTATION_ID_SECOND_IMEI -> {
                    if (version >= 300) hardware.add(param);
                }
                default -> { }
            }
        }

        DERSequence rootOfTrust = new DERSequence(new ASN1Encodable[] {
                new DEROctetString(getBootKey()),
                ASN1Boolean.getInstance(isLocked()),
                new ASN1Enumerated(getBootState()),
                new DEROctetString(getBootHash())});
        byte[] applicationId = getApplicationId(uid);
        Map<Integer, ASN1Encodable> softwareExtra = new TreeMap<>();
        softwareExtra.put(KeyboxParams.id(Tag.ATTESTATION_APPLICATION_ID),
                new DEROctetString(applicationId));
        if (version >= 400) {
            byte[] modules = KeyStore2.getInstance()
                    .getSupplementaryAttestationInfo(Tag.MODULE_HASH);
            softwareExtra.put(KeyboxParams.id(Tag.MODULE_HASH), new DEROctetString(
                    MessageDigest.getInstance("SHA-256").digest(modules)));
        }
        byte[] uniqueId = KeyboxParams.has(params, Tag.INCLUDE_UNIQUE_ID)
                ? getUniqueId(createdAt, applicationId) : new byte[0];

        return new Extension(OID, false, new DERSequence(new ASN1Encodable[] {
                new ASN1Integer(version),
                new ASN1Enumerated(TEE),
                new ASN1Integer(keyMintVersion),
                new ASN1Enumerated(TEE),
                new DEROctetString(KeyboxParams.getBlob(params, Tag.ATTESTATION_CHALLENGE)),
                new DEROctetString(uniqueId),
                encodeList(software, softwareExtra),
                encodeList(hardware, Map.of(KeyboxParams.id(Tag.ROOT_OF_TRUST), rootOfTrust)),
        }).getEncoded());
    }

    private static int getKeyUsage(KeyParameter[] params) {
        int usage = 0;
        for (KeyParameter param : params) {
            if (param.tag != Tag.PURPOSE) continue;
            usage |= switch (param.value.getKeyPurpose()) {
                case KeyPurpose.SIGN, KeyPurpose.VERIFY -> KeyUsage.digitalSignature;
                case KeyPurpose.ENCRYPT, KeyPurpose.DECRYPT ->
                        KeyUsage.dataEncipherment | KeyUsage.keyEncipherment;
                case KeyPurpose.WRAP_KEY -> KeyUsage.keyEncipherment;
                case KeyPurpose.AGREE_KEY -> KeyUsage.keyAgreement;
                case KeyPurpose.ATTEST_KEY -> KeyUsage.keyCertSign;
                default -> 0;
            };
        }
        return usage;
    }

    /** Builds the leaf certificate, signed with the given key. */
    byte[] certify(PublicKey publicKey, KeyParameter[] params, Authorization[] authorizations,
            int uid, X509Certificate issuer, PrivateKey issuerKey) throws Exception {
        byte[] serial = KeyboxParams.getBlob(params, Tag.CERTIFICATE_SERIAL);
        byte[] subject = KeyboxParams.getBlob(params, Tag.CERTIFICATE_SUBJECT);
        X509v3CertificateBuilder builder = new X509v3CertificateBuilder(
                X500Name.getInstance(issuer.getSubjectX500Principal().getEncoded()),
                serial != null ? new BigInteger(1, serial) : BigInteger.ONE,
                new Date(KeyboxParams.get(params, Tag.CERTIFICATE_NOT_BEFORE, 0)),
                new Date(KeyboxParams.get(params, Tag.CERTIFICATE_NOT_AFTER, NO_EXPIRY)),
                subject != null ? X500Name.getInstance(subject)
                        : new X500Name("CN=Android Keystore Key"),
                SubjectPublicKeyInfo.getInstance(publicKey.getEncoded()));
        int usage = getKeyUsage(params);
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(usage));
        if ((usage & KeyUsage.keyCertSign) != 0) {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
        }
        builder.addExtension(buildExtension(params, authorizations, uid));
        // always SHA-256, like KeyMint
        String algorithm = issuerKey.getAlgorithm().equals("RSA") ? "RSA" : "ECDSA";
        return builder.build(new JcaContentSignerBuilder("SHA256with" + algorithm)
                .build(issuerKey)).getEncoded();
    }
}
