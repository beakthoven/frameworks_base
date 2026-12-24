/*
 * SPDX-FileCopyrightText: 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.android.internal.util.yaap;

import android.hardware.security.keymint.KeyParameter;
import android.system.keystore2.CreateOperationResponse;
import android.system.keystore2.KeyDescriptor;
import android.system.keystore2.KeyMetadata;

/** @hide */
interface IKeyboxService {
    // null or false means it's not our key, use the real keystore
    @nullable KeyMetadata generateKey(int securityLevel, in KeyDescriptor descriptor,
            in @nullable KeyDescriptor attestationKey, in KeyParameter[] params,
            String processName);
    @nullable KeyMetadata getKey(in KeyDescriptor descriptor);
    @nullable CreateOperationResponse createOperation(in KeyDescriptor descriptor,
            in KeyParameter[] params);
    @nullable KeyDescriptor grant(in KeyDescriptor descriptor, int granteeUid, int access);
    boolean ungrant(in KeyDescriptor descriptor, int granteeUid);
    boolean deleteKey(in KeyDescriptor descriptor);
    boolean updateCertificates(in KeyDescriptor descriptor, in @nullable byte[] certificate,
            in @nullable byte[] chain);
    String[] listAliases();
}
