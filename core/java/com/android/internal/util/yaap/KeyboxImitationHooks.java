/*
 * SPDX-FileCopyrightText: 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 */
package com.android.internal.util.yaap;

import android.annotation.Nullable;
import android.app.ActivityThread;
import android.hardware.security.keymint.KeyParameter;
import android.os.Process;
import android.os.RemoteException;
import android.os.ServiceManager;
import android.os.ServiceSpecificException;
import android.security.KeyStoreOperation;
import android.system.keystore2.CreateOperationResponse;
import android.system.keystore2.Domain;
import android.system.keystore2.IKeystoreService;
import android.system.keystore2.KeyDescriptor;
import android.system.keystore2.KeyEntryResponse;
import android.system.keystore2.KeyMetadata;
import android.system.keystore2.ResponseCode;
import android.util.Log;

import java.util.Collection;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;

/** @hide */
public final class KeyboxImitationHooks {
    private static final String TAG = "KeyboxImitationHooks";

    public static final String SERVICE_NAME = "keybox";

    @Nullable private static volatile IKeyboxService sService;
    // ids of our keys, so real ones don't need another binder call
    private static final Set<Long> sKeyIds = ConcurrentHashMap.newKeySet();

    private KeyboxImitationHooks() {}

    @Nullable
    private static IKeyboxService getService() {
        if (ActivityThread.isSystem()) return null;
        if (sService == null) {
            sService = IKeyboxService.Stub.asInterface(ServiceManager.getService(SERVICE_NAME));
        }
        return sService;
    }

    @Nullable
    public static KeyMetadata generateKey(int securityLevel, KeyDescriptor descriptor,
            KeyDescriptor attestationKey, Collection<KeyParameter> params)
            throws RemoteException {
        IKeyboxService service = getService();
        if (service == null) return null;
        KeyMetadata metadata = service.generateKey(securityLevel, descriptor, attestationKey,
                params.toArray(new KeyParameter[0]), Process.myProcessName());
        if (metadata == null) return null;
        sKeyIds.add(metadata.key.nspace);
        try {
            // replace the real key too, if there's one with this alias
            IKeystoreService.Stub.asInterface(ServiceManager.getService(
                    IKeystoreService.DESCRIPTOR + "/default")).deleteKey(descriptor);
        } catch (ServiceSpecificException e) {
            if (e.errorCode != ResponseCode.KEY_NOT_FOUND) {
                Log.w(TAG, "Failed to delete the real key", e);
            }
        }
        return metadata;
    }

    /** Called when the real keystore made a key, ours would hide it. */
    public static boolean deleteReplaced(KeyDescriptor descriptor) throws RemoteException {
        return descriptor.domain == Domain.APP && deleteKey(descriptor);
    }

    @Nullable
    public static KeyEntryResponse getKeyEntry(IKeystoreService keystore,
            KeyDescriptor descriptor) throws RemoteException {
        IKeyboxService service = getService();
        KeyMetadata metadata = service == null ? null : service.getKey(descriptor);
        if (metadata == null) return null;
        sKeyIds.add(metadata.key.nspace);
        KeyEntryResponse response = new KeyEntryResponse();
        response.metadata = metadata;
        response.iSecurityLevel = keystore.getSecurityLevel(metadata.keySecurityLevel);
        return response;
    }

    @Nullable
    public static KeyStoreOperation createOperation(KeyDescriptor descriptor,
            Collection<KeyParameter> params) throws RemoteException {
        if (descriptor.domain == Domain.KEY_ID && !sKeyIds.contains(descriptor.nspace)) {
            return null;
        }
        IKeyboxService service = getService();
        CreateOperationResponse response = service == null ? null
                : service.createOperation(descriptor, params.toArray(new KeyParameter[0]));
        return response == null ? null
                : new KeyStoreOperation(response.iOperation, null, null);
    }

    @Nullable
    public static KeyDescriptor grant(KeyDescriptor descriptor, int granteeUid, int access)
            throws RemoteException {
        IKeyboxService service = getService();
        return service == null ? null : service.grant(descriptor, granteeUid, access);
    }

    public static boolean ungrant(KeyDescriptor descriptor, int granteeUid)
            throws RemoteException {
        IKeyboxService service = getService();
        return service != null && service.ungrant(descriptor, granteeUid);
    }

    public static boolean deleteKey(KeyDescriptor descriptor) throws RemoteException {
        IKeyboxService service = getService();
        return service != null && service.deleteKey(descriptor);
    }

    public static boolean updateCertificates(KeyDescriptor descriptor, byte[] certificate,
            byte[] chain) throws RemoteException {
        IKeyboxService service = getService();
        return service != null && service.updateCertificates(descriptor, certificate, chain);
    }

    private static String[] getAliases(int domain) throws RemoteException {
        IKeyboxService service = getService();
        return service == null || domain != Domain.APP ? new String[0] : service.listAliases();
    }

    public static int countEntries(int domain, int count) throws RemoteException {
        return count + getAliases(domain).length;
    }

    public static KeyDescriptor[] listEntries(int domain, KeyDescriptor[] entries)
            throws RemoteException {
        return merge(entries, getAliases(domain), null, null);
    }

    public static KeyDescriptor[] listEntriesBatched(int domain, @Nullable String startPast,
            KeyDescriptor[] entries) throws RemoteException {
        // the rest goes in the next batch
        String last = entries.length == 0 ? null : entries[entries.length - 1].alias;
        return merge(entries, getAliases(domain), startPast, last);
    }

    private static KeyDescriptor[] merge(KeyDescriptor[] entries, String[] aliases,
            @Nullable String startPast, @Nullable String last) {
        if (aliases.length == 0) return entries;
        TreeMap<String, KeyDescriptor> merged = new TreeMap<>();
        for (KeyDescriptor entry : entries) merged.put(entry.alias, entry);
        for (String alias : aliases) {
            if (startPast != null && alias.compareTo(startPast) <= 0) continue;
            if (last != null && alias.compareTo(last) > 0) continue;
            KeyDescriptor entry = new KeyDescriptor();
            entry.domain = Domain.APP;
            entry.nspace = Process.myUid();
            entry.alias = alias;
            merged.put(alias, entry);
        }
        return merged.values().toArray(new KeyDescriptor[0]);
    }
}
