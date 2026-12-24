/*
 * SPDX-FileCopyrightText: 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on https://github.com/beakthoven/TrickyStoreOSS
 */
package com.android.server.security;

import android.annotation.Nullable;
import android.hardware.security.keymint.Algorithm;
import android.hardware.security.keymint.Digest;
import android.hardware.security.keymint.EcCurve;
import android.hardware.security.keymint.ErrorCode;
import android.hardware.security.keymint.KeyParameter;
import android.hardware.security.keymint.KeyPurpose;
import android.hardware.security.keymint.PaddingMode;
import android.hardware.security.keymint.Tag;
import android.os.Binder;
import android.os.ServiceSpecificException;
import android.system.keystore2.IKeystoreOperation;
import android.system.keystore2.ResponseCode;

import java.io.ByteArrayOutputStream;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.X509EncodedKeySpec;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/** @hide */
final class KeyboxOperation extends IKeystoreOperation.Stub {
    private static final int MAX_INPUT = 0x8000;
    // P-521
    private static final int MAX_RAW_ECDSA_INPUT = 66;
    private static final int MAX_ECDH_INPUT = 164;
    private static final int MAX_ED25519_INPUT = 16 * 1024;

    private interface Engine {
        void update(byte[] data) throws GeneralSecurityException;

        byte[] finish() throws GeneralSecurityException;
    }

    private interface Action<T> {
        T run() throws GeneralSecurityException;
    }

    private final Runnable mOnFinished;
    @Nullable private Engine mEngine;

    private KeyboxOperation(Engine engine, Runnable onFinished) {
        mEngine = engine;
        mOnFinished = onFinished;
    }

    static KeyboxOperation begin(KeyboxKey key, KeyParameter[] op, Runnable onFinished) {
        KeyParameter[] params = key.params();
        check(KeyboxParams.has(op, Tag.PURPOSE), ErrorCode.INVALID_ARGUMENT);
        int purpose = (int) KeyboxParams.get(op, Tag.PURPOSE, -1);
        boolean isRsa = KeyboxParams.has(params, Tag.ALGORITHM, Algorithm.RSA);
        // same order as keystore, so the errors match
        switch (purpose) {
            case KeyPurpose.SIGN, KeyPurpose.DECRYPT -> { }
            case KeyPurpose.AGREE_KEY -> check(!isRsa, ErrorCode.UNSUPPORTED_PURPOSE);
            case KeyPurpose.WRAP_KEY -> check(false, ErrorCode.INCOMPATIBLE_PURPOSE);
            default -> check(false, ErrorCode.UNSUPPORTED_PURPOSE);
        }

        long now = System.currentTimeMillis();
        check(now >= KeyboxParams.get(params, Tag.ACTIVE_DATETIME, 0),
                ErrorCode.KEY_NOT_YET_VALID);
        if (purpose != KeyPurpose.AGREE_KEY) {
            int expiry = purpose == KeyPurpose.SIGN
                    ? Tag.ORIGINATION_EXPIRE_DATETIME : Tag.USAGE_EXPIRE_DATETIME;
            check(now <= KeyboxParams.get(params, expiry, Long.MAX_VALUE), ErrorCode.KEY_EXPIRED);
        }
        check(KeyboxParams.has(params, Tag.PURPOSE, purpose), ErrorCode.INCOMPATIBLE_PURPOSE);
        check(purpose != KeyPurpose.SIGN || !KeyboxParams.has(op, Tag.NONCE)
                || KeyboxParams.has(params, Tag.CALLER_NONCE), ErrorCode.CALLER_NONCE_PROHIBITED);
        check(purpose != KeyPurpose.DECRYPT || isRsa, ErrorCode.UNSUPPORTED_PURPOSE);

        Engine engine = run(() -> switch (purpose) {
            case KeyPurpose.SIGN -> sign(key.privateKey(), params, op, isRsa);
            case KeyPurpose.DECRYPT -> decrypt(key.privateKey(), params, op);
            default -> agree(key.privateKey(), params);
        });
        return new KeyboxOperation(engine, onFinished);
    }

    private static void check(boolean allowed, int error) {
        if (!allowed) throw new ServiceSpecificException(error, "Operation not allowed");
    }

    private static <T> T run(Action<T> action) {
        try {
            return action.run();
        } catch (BadPaddingException e) {
            throw new ServiceSpecificException(ErrorCode.UNKNOWN_ERROR, e.toString());
        } catch (GeneralSecurityException | IllegalStateException | IllegalArgumentException e) {
            throw new ServiceSpecificException(ErrorCode.INVALID_ARGUMENT, e.toString());
        }
    }

    private static int getPadding(KeyParameter[] params, KeyParameter[] op) {
        check(KeyboxParams.has(op, Tag.PADDING), ErrorCode.UNSUPPORTED_PADDING_MODE);
        int padding = (int) KeyboxParams.get(op, Tag.PADDING, 0);
        check(KeyboxParams.has(params, Tag.PADDING, padding),
                ErrorCode.INCOMPATIBLE_PADDING_MODE);
        return padding;
    }

    private static int getDigest(KeyParameter[] params, KeyParameter[] op) {
        check(KeyboxParams.has(op, Tag.DIGEST), ErrorCode.UNSUPPORTED_DIGEST);
        int digest = (int) KeyboxParams.get(op, Tag.DIGEST, 0);
        check(KeyboxParams.has(params, Tag.DIGEST, digest), ErrorCode.INCOMPATIBLE_DIGEST);
        return digest;
    }

    private static int getMgfDigest(KeyParameter[] params, KeyParameter[] op) {
        int digest = (int) KeyboxParams.get(op, Tag.RSA_OAEP_MGF_DIGEST, Digest.SHA1);
        check(digest != Digest.NONE, ErrorCode.UNSUPPORTED_MGF_DIGEST);
        // old apps don't set any, SHA-1 works then
        if (KeyboxParams.has(op, Tag.RSA_OAEP_MGF_DIGEST)
                || KeyboxParams.has(params, Tag.RSA_OAEP_MGF_DIGEST)) {
            check(KeyboxParams.has(params, Tag.RSA_OAEP_MGF_DIGEST, digest),
                    ErrorCode.INCOMPATIBLE_MGF_DIGEST);
        }
        return digest;
    }

    private static String digestName(int digest) {
        return switch (digest) {
            case Digest.MD5 -> "MD5";
            case Digest.SHA1 -> "SHA-1";
            case Digest.SHA_2_224 -> "SHA-224";
            case Digest.SHA_2_256 -> "SHA-256";
            case Digest.SHA_2_384 -> "SHA-384";
            case Digest.SHA_2_512 -> "SHA-512";
            default -> throw new ServiceSpecificException(ErrorCode.UNSUPPORTED_DIGEST,
                    "Unsupported digest " + digest);
        };
    }

    private static Engine sign(PrivateKey key, KeyParameter[] params, KeyParameter[] op,
            boolean isRsa) throws GeneralSecurityException {
        int padding = isRsa ? getPadding(params, op) : PaddingMode.NONE;
        int digest = getDigest(params, op);
        String name = digest == Digest.NONE ? "NONE" : digestName(digest).replace("-", "");
        if (!isRsa) {
            check(digest != Digest.MD5, ErrorCode.UNSUPPORTED_DIGEST);
            if (KeyboxParams.has(params, Tag.EC_CURVE, EcCurve.CURVE_25519)) {
                check(digest == Digest.NONE, ErrorCode.UNSUPPORTED_DIGEST);
                return signAtOnce("Ed25519", key, MAX_ED25519_INPUT);
            }
            return new SignatureEngine(name + "withECDSA", key,
                    digest == Digest.NONE ? MAX_RAW_ECDSA_INPUT : Integer.MAX_VALUE);
        }
        int keySize = (int) KeyboxParams.get(params, Tag.KEY_SIZE, 0);
        switch (padding) {
            case PaddingMode.NONE -> {
                check(digest == Digest.NONE, ErrorCode.INCOMPATIBLE_DIGEST);
                Cipher cipher = Cipher.getInstance("RSA/ECB/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, key);
                return new BufferEngine(keySize / 8, cipher::doFinal);
            }
            case PaddingMode.RSA_PSS -> {
                check(digest != Digest.NONE, ErrorCode.INCOMPATIBLE_DIGEST);
                int digestSize = MessageDigest.getInstance(digestName(digest)).getDigestLength();
                check(keySize >= 2 * 8 * digestSize + 9, ErrorCode.INCOMPATIBLE_DIGEST);
                name += "withRSA/PSS";
            }
            case PaddingMode.RSA_PKCS1_1_5_SIGN -> {
                name += "withRSA";
                if (digest == Digest.NONE) return signAtOnce(name, key, keySize / 8 - 11);
            }
            default -> check(false, ErrorCode.UNSUPPORTED_PADDING_MODE);
        }
        return new SignatureEngine(name, key, Integer.MAX_VALUE);
    }

    private static Engine signAtOnce(String algorithm, PrivateKey key, int limit)
            throws GeneralSecurityException {
        Signature signature = Signature.getInstance(algorithm);
        signature.initSign(key);
        return new BufferEngine(limit, data -> {
            signature.update(data);
            return signature.sign();
        });
    }

    private static Engine decrypt(PrivateKey key, KeyParameter[] params, KeyParameter[] op)
            throws GeneralSecurityException {
        int padding = getPadding(params, op);
        Cipher cipher = Cipher.getInstance("RSA/ECB/" + switch (padding) {
            case PaddingMode.NONE -> "NoPadding";
            case PaddingMode.RSA_OAEP -> "OAEPPadding";
            case PaddingMode.RSA_PKCS1_1_5_ENCRYPT -> "PKCS1Padding";
            default -> throw new ServiceSpecificException(ErrorCode.UNSUPPORTED_PADDING_MODE,
                    "Unsupported padding " + padding);
        });
        if (padding == PaddingMode.RSA_OAEP) {
            int digest = getDigest(params, op);
            check(digest != Digest.NONE, ErrorCode.INCOMPATIBLE_DIGEST);
            cipher.init(Cipher.DECRYPT_MODE, key, new OAEPParameterSpec(digestName(digest),
                    "MGF1", new MGF1ParameterSpec(digestName(getMgfDigest(params, op))),
                    PSource.PSpecified.DEFAULT));
        } else {
            cipher.init(Cipher.DECRYPT_MODE, key);
        }
        int size = (int) KeyboxParams.get(params, Tag.KEY_SIZE, 0) / 8;
        return new BufferEngine(size, data -> {
            check(padding == PaddingMode.NONE || data.length == size, ErrorCode.INVALID_ARGUMENT);
            return cipher.doFinal(data);
        });
    }

    private static Engine agree(PrivateKey key, KeyParameter[] params)
            throws GeneralSecurityException {
        boolean isX25519 = KeyboxParams.has(params, Tag.EC_CURVE, EcCurve.CURVE_25519);
        KeyAgreement agreement = KeyAgreement.getInstance(isX25519 ? "XDH" : "ECDH");
        agreement.init(key);
        return new BufferEngine(MAX_ECDH_INPUT, data -> {
            agreement.doPhase(KeyFactory.getInstance(isX25519 ? "XDH" : "EC")
                    .generatePublic(new X509EncodedKeySpec(data)), true);
            return agreement.generateSecret();
        });
    }

    private static final class SignatureEngine implements Engine {
        private final Signature mSignature;
        private int mRemaining;

        SignatureEngine(String algorithm, PrivateKey key, int limit)
                throws GeneralSecurityException {
            mSignature = Signature.getInstance(algorithm);
            mSignature.initSign(key);
            mRemaining = limit;
        }

        @Override
        public void update(byte[] data) throws GeneralSecurityException {
            int length = Math.min(data.length, mRemaining);
            mSignature.update(data, 0, length);
            if (mRemaining != Integer.MAX_VALUE) mRemaining -= length;
        }

        @Override
        public byte[] finish() throws GeneralSecurityException {
            return mSignature.sign();
        }
    }

    private interface Transform {
        byte[] apply(byte[] data) throws GeneralSecurityException;
    }

    /** For everything that needs the whole input at once. */
    private static final class BufferEngine implements Engine {
        private final ByteArrayOutputStream mInput = new ByteArrayOutputStream();
        private final int mLimit;
        private final Transform mTransform;

        BufferEngine(int limit, Transform transform) {
            mLimit = limit;
            mTransform = transform;
        }

        @Override
        public void update(byte[] data) {
            check(mInput.size() + data.length <= mLimit, ErrorCode.INVALID_INPUT_LENGTH);
            mInput.writeBytes(data);
        }

        @Override
        public byte[] finish() throws GeneralSecurityException {
            return mTransform.apply(mInput.toByteArray());
        }
    }

    synchronized void close() {
        mEngine = null;
    }

    private Engine engine(@Nullable byte[] input) {
        check(mEngine != null, ErrorCode.INVALID_OPERATION_HANDLE);
        Engine engine = mEngine;
        if (input != null && input.length > MAX_INPUT) {
            close();
            check(false, ResponseCode.TOO_MUCH_DATA);
        }
        return engine;
    }

    @Override
    public synchronized void updateAad(byte[] aad) {
        engine(aad);
        close();
        check(false, ErrorCode.INVALID_TAG);
    }

    @Override
    public synchronized byte[] update(byte[] input) {
        Engine engine = engine(input);
        try {
            return run(() -> {
                engine.update(input);
                return null;
            });
        } catch (ServiceSpecificException e) {
            close();
            throw e;
        }
    }

    @Override
    public synchronized byte[] finish(@Nullable byte[] input, @Nullable byte[] signature) {
        Engine engine = engine(input);
        try {
            byte[] result = run(() -> {
                if (input != null) engine.update(input);
                return engine.finish();
            });
            Binder.withCleanCallingIdentity(mOnFinished::run);
            return result;
        } finally {
            close();
        }
    }

    @Override
    public synchronized void abort() {
        engine(null);
        close();
    }

    @Override
    public int getInterfaceVersion() {
        return IKeystoreOperation.VERSION;
    }

    @Override
    public String getInterfaceHash() {
        return IKeystoreOperation.HASH;
    }
}
