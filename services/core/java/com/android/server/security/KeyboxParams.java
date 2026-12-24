/*
 * SPDX-FileCopyrightText: 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.android.server.security;

import android.annotation.Nullable;
import android.hardware.security.keymint.KeyParameter;
import android.hardware.security.keymint.KeyParameterValue;
import android.hardware.security.keymint.TagType;

/** @hide */
final class KeyboxParams {
    private static final int TYPE_MASK = 0xf << 28;

    private KeyboxParams() {}

    static KeyParameter of(int tag, KeyParameterValue value) {
        KeyParameter param = new KeyParameter();
        param.tag = tag;
        param.value = value;
        return param;
    }

    static int type(int tag) {
        return tag & TYPE_MASK;
    }

    /** The tag without its type, this is what attestation uses. */
    static int id(int tag) {
        return tag & ~TYPE_MASK;
    }

    static boolean isRepeatable(int tag) {
        return switch (type(tag)) {
            case TagType.ENUM_REP, TagType.UINT_REP, TagType.ULONG_REP -> true;
            default -> false;
        };
    }

    static long number(KeyParameterValue value) {
        return switch (value.getTag()) {
            case KeyParameterValue.algorithm -> value.getAlgorithm();
            case KeyParameterValue.blockMode -> value.getBlockMode();
            case KeyParameterValue.paddingMode -> value.getPaddingMode();
            case KeyParameterValue.digest -> value.getDigest();
            case KeyParameterValue.ecCurve -> value.getEcCurve();
            case KeyParameterValue.origin -> value.getOrigin();
            case KeyParameterValue.keyPurpose -> value.getKeyPurpose();
            case KeyParameterValue.integer -> value.getInteger();
            case KeyParameterValue.longInteger -> value.getLongInteger();
            case KeyParameterValue.dateTime -> value.getDateTime();
            default -> throw new IllegalArgumentException("Not a number: " + value.getTag());
        };
    }

    @Nullable
    static KeyParameter find(KeyParameter[] params, int tag) {
        for (KeyParameter param : params) {
            if (param.tag == tag) return param;
        }
        return null;
    }

    static boolean has(KeyParameter[] params, int tag) {
        return find(params, tag) != null;
    }

    static boolean has(KeyParameter[] params, int tag, long value) {
        for (KeyParameter param : params) {
            if (param.tag == tag && number(param.value) == value) return true;
        }
        return false;
    }

    static long get(KeyParameter[] params, int tag, long fallback) {
        KeyParameter param = find(params, tag);
        return param != null ? number(param.value) : fallback;
    }

    @Nullable
    static byte[] getBlob(KeyParameter[] params, int tag) {
        KeyParameter param = find(params, tag);
        return param != null ? param.value.getBlob() : null;
    }
}
