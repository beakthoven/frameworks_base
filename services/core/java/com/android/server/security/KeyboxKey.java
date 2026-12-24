/*
 * SPDX-FileCopyrightText: 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.android.server.security;

import android.hardware.security.keymint.KeyParameter;
import android.system.keystore2.Authorization;
import android.system.keystore2.KeyMetadata;

import java.security.PrivateKey;
import java.util.Arrays;
import java.util.List;

/** @hide */
record KeyboxKey(int uid, String alias, PrivateKey privateKey, KeyMetadata metadata,
        byte[] owner, List<Grant> grants) {

    record Grant(long id, int uid, int access) {}

    long id() {
        return metadata.key.nspace;
    }

    KeyParameter[] params() {
        return Arrays.stream(metadata.authorizations)
                .map(auth -> auth.keyParameter).toArray(KeyParameter[]::new);
    }

    KeyboxKey withGrants(List<Grant> newGrants) {
        return new KeyboxKey(uid, alias, privateKey, metadata, owner, List.copyOf(newGrants));
    }

    KeyboxKey withCertificates(byte[] certificate, byte[] chain) {
        return withMetadata(metadata.authorizations, certificate, chain);
    }

    KeyboxKey withAuthorizations(Authorization[] authorizations) {
        return withMetadata(authorizations, metadata.certificate, metadata.certificateChain);
    }

    private KeyboxKey withMetadata(Authorization[] authorizations, byte[] certificate,
            byte[] chain) {
        KeyMetadata copy = new KeyMetadata();
        copy.key = metadata.key;
        copy.keySecurityLevel = metadata.keySecurityLevel;
        copy.modificationTimeMs = metadata.modificationTimeMs;
        copy.authorizations = authorizations;
        copy.certificate = certificate;
        copy.certificateChain = chain;
        return new KeyboxKey(uid, alias, privateKey, copy, owner, grants);
    }
}
