/*
 * SPDX-FileCopyrightText: 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on https://github.com/beakthoven/TrickyStoreOSS
 */
package com.android.server.security;

import android.annotation.Nullable;
import android.os.FileUtils;
import android.os.Parcel;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.security.keystore2.AndroidKeyStoreLoadStoreParameter;
import android.system.keystore2.KeyMetadata;
import android.util.AtomicFile;
import android.util.Slog;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.function.IntPredicate;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** @hide */
class KeyboxStorage {
    private static final String TAG = "KeyboxStorage";
    private static final int VERSION = 1;
    private static final int IV_SIZE = 12;
    private static final int TAG_BITS = 128;
    private static final String KEY_ALIAS = "keybox_storage_key";

    private final File mDir;
    private final File mKeysDir;
    private final AtomicFile mDigestFile;
    private final KeyboxAttestation mAttestation;

    KeyboxStorage(File dir, KeyboxAttestation attestation) {
        mDir = dir;
        mKeysDir = new File(dir, "keys");
        mDigestFile = new AtomicFile(new File(dir, "keybox.sha256"));
        mAttestation = attestation;
        mDir.mkdirs();
        FileUtils.setPermissions(mDir, 0700, -1, -1);
    }

    static String sha256(String text) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private File uidDir(int uid) {
        return new File(mKeysDir, Integer.toString(uid));
    }

    private AtomicFile file(int uid, String alias) {
        return new AtomicFile(new File(uidDir(uid), sha256(alias) + ".bin"));
    }

    // system namespace gets wiped with user credentials, use the locksettings one
    SecretKey encryptionKey() throws GeneralSecurityException, IOException {
        KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(new AndroidKeyStoreLoadStoreParameter(KeyProperties.NAMESPACE_LOCKSETTINGS));
        if (keyStore.getKey(KEY_ALIAS, null) instanceof SecretKey key) return key;
        KeyGenerator generator = KeyGenerator.getInstance("AES", "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setNamespace(KeyProperties.NAMESPACE_LOCKSETTINGS)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build());
        return generator.generateKey();
    }

    boolean exists(int uid, String alias) {
        return file(uid, alias).exists();
    }

    void save(KeyboxKey key) throws GeneralSecurityException, IOException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, encryptionKey());
        cipher.updateAAD(mAttestation.rootOfTrustDigest());
        ByteArrayOutputStream sealed = new ByteArrayOutputStream();
        sealed.write(VERSION);
        sealed.write(cipher.getIV());
        sealed.write(cipher.doFinal(serialize(key)));
        write(file(key.uid(), key.alias()), sealed.toByteArray());
    }

    private static void write(AtomicFile file, byte[] data) throws IOException {
        FileOutputStream out = file.startWrite();
        try {
            out.write(data);
            file.finishWrite(out);
        } catch (IOException e) {
            file.failWrite(out);
            throw e;
        }
    }

    /** Throws if the keys can't be decrypted right now, broken ones are skipped. */
    List<KeyboxKey> loadAll() throws GeneralSecurityException, IOException {
        List<KeyboxKey> keys = new ArrayList<>();
        File[] files = FileUtils.listFilesOrEmpty(mKeysDir);
        if (files.length == 0) return keys;
        SecretKey encryptionKey = encryptionKey();
        for (File dir : files) {
            for (File file : FileUtils.listFilesOrEmpty(dir, (d, name) -> name.endsWith(".bin"))) {
                try {
                    keys.add(deserialize(decrypt(encryptionKey, new AtomicFile(file).readFully())));
                } catch (AEADBadTagException | InvalidKeySpecException | IOException
                        | IllegalArgumentException e) {
                    Slog.w(TAG, "Skipping " + file, e);
                }
            }
        }
        return keys;
    }

    private byte[] decrypt(SecretKey key, byte[] sealed) throws GeneralSecurityException {
        if (sealed.length <= 1 + IV_SIZE || sealed[0] != VERSION) {
            throw new IllegalArgumentException("Unknown format");
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, sealed, 1, IV_SIZE));
        cipher.updateAAD(mAttestation.rootOfTrustDigest());
        return cipher.doFinal(sealed, 1 + IV_SIZE, sealed.length - 1 - IV_SIZE);
    }

    static byte[] serialize(KeyboxKey key) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeInt(key.uid());
        out.writeUTF(key.alias());
        out.writeUTF(key.privateKey().getAlgorithm());
        writeBlob(out, key.privateKey().getEncoded());
        Parcel parcel = Parcel.obtain();
        try {
            key.metadata().writeToParcel(parcel, 0);
            writeBlob(out, parcel.marshall());
        } finally {
            parcel.recycle();
        }
        writeBlob(out, key.owner());
        out.writeInt(key.grants().size());
        for (KeyboxKey.Grant grant : key.grants()) {
            out.writeLong(grant.id());
            out.writeInt(grant.uid());
            out.writeInt(grant.access());
        }
        return bytes.toByteArray();
    }

    static KeyboxKey deserialize(byte[] data) throws GeneralSecurityException, IOException {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(data));
        int uid = in.readInt();
        String alias = in.readUTF();
        PrivateKey privateKey = KeyFactory.getInstance(in.readUTF())
                .generatePrivate(new PKCS8EncodedKeySpec(readBlob(in)));
        byte[] marshalled = readBlob(in);
        KeyMetadata metadata;
        Parcel parcel = Parcel.obtain();
        try {
            parcel.unmarshall(marshalled, 0, marshalled.length);
            parcel.setDataPosition(0);
            metadata = KeyMetadata.CREATOR.createFromParcel(parcel);
        } finally {
            parcel.recycle();
        }
        byte[] owner = readBlob(in);
        List<KeyboxKey.Grant> grants = new ArrayList<>();
        for (int i = in.readInt(); i > 0; i--) {
            grants.add(new KeyboxKey.Grant(in.readLong(), in.readInt(), in.readInt()));
        }
        return new KeyboxKey(uid, alias, privateKey, metadata, owner, List.copyOf(grants));
    }

    private static void writeBlob(DataOutputStream out, byte[] data) throws IOException {
        out.writeInt(data.length);
        out.write(data);
    }

    private static byte[] readBlob(DataInputStream in) throws IOException {
        byte[] data = new byte[in.readInt()];
        in.readFully(data);
        return data;
    }

    boolean delete(int uid, String alias) {
        AtomicFile file = file(uid, alias);
        file.delete();
        return !file.exists();
    }

    void deleteUids(IntPredicate uids) {
        for (File dir : FileUtils.listFilesOrEmpty(mKeysDir)) {
            if (uids.test(Integer.parseInt(dir.getName()))) {
                FileUtils.deleteContentsAndDir(dir);
            }
        }
    }

    /** Hash of the keybox the stored keys were made with. */
    @Nullable
    String getKeyboxDigest() {
        try {
            return new String(mDigestFile.readFully(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return null;
        }
    }

    void reset(String keyboxDigest) throws IOException {
        FileUtils.deleteContents(mKeysDir);
        write(mDigestFile, keyboxDigest.getBytes(StandardCharsets.UTF_8));
    }
}
