/*
 * SPDX-FileCopyrightText: 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on https://github.com/beakthoven/TrickyStoreOSS
 */
package com.android.server.security;

import android.Manifest;
import android.annotation.Nullable;
import android.app.ApplicationPackageManager;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.UserInfo;
import android.database.ContentObserver;
import android.hardware.security.keymint.Algorithm;
import android.hardware.security.keymint.EcCurve;
import android.hardware.security.keymint.ErrorCode;
import android.hardware.security.keymint.KeyParameter;
import android.hardware.security.keymint.KeyParameterValue;
import android.hardware.security.keymint.KeyPurpose;
import android.hardware.security.keymint.SecurityLevel;
import android.hardware.security.keymint.Tag;
import android.hardware.security.keymint.TagType;
import android.os.Binder;
import android.os.Environment;
import android.os.Process;
import android.os.ServiceSpecificException;
import android.os.UserHandle;
import android.provider.Settings;
import android.system.keystore2.Authorization;
import android.system.keystore2.CreateOperationResponse;
import android.system.keystore2.Domain;
import android.system.keystore2.KeyDescriptor;
import android.system.keystore2.KeyMetadata;
import android.system.keystore2.KeyPermission;
import android.system.keystore2.ResponseCode;
import android.util.Slog;
import android.util.SparseArray;
import android.util.SparseIntArray;

import com.android.internal.annotations.GuardedBy;
import com.android.internal.os.BackgroundThread;
import com.android.internal.util.yaap.IKeyboxService;
import com.android.internal.util.yaap.KeyboxImitationHooks;
import com.android.internal.util.yaap.KeyboxParser;
import com.android.internal.util.yaap.KeyboxParser.Keybox;
import com.android.internal.util.yaap.PixelPropsUtils;
import com.android.server.LocalServices;
import com.android.server.SystemService;
import com.android.server.pm.UserManagerInternal;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.lang.ref.WeakReference;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.IntPredicate;

/** @hide */
public final class KeyboxService extends SystemService {
    private static final String TAG = "KeyboxService";
    private static final int MAX_ALIAS_LENGTH = 4096;
    private static final int MAX_CERTIFICATE_SIZE = 64 * 1024;
    private static final int MAX_PARAMS = 256;
    private static final int MAX_KEYS_PER_UID = 1000;
    private static final int MAX_GRANTS_PER_KEY = 64;
    private static final int MAX_GENERATIONS_PER_UID = 4;
    private static final int MAX_OPERATIONS_PER_UID = 32;
    private static final int GRANTABLE = KeyPermission.GET_INFO | KeyPermission.USE
            | KeyPermission.UPDATE | KeyPermission.DELETE;

    // we can't enforce the others, or keystore rejects them
    private static final Set<Integer> SUPPORTED_TAGS = Set.of(
            Tag.PURPOSE, Tag.ALGORITHM, Tag.KEY_SIZE, Tag.BLOCK_MODE, Tag.DIGEST, Tag.PADDING,
            Tag.CALLER_NONCE, Tag.EC_CURVE, Tag.RSA_PUBLIC_EXPONENT, Tag.RSA_OAEP_MGF_DIGEST,
            Tag.NO_AUTH_REQUIRED, Tag.ACTIVE_DATETIME, Tag.ORIGINATION_EXPIRE_DATETIME,
            Tag.USAGE_EXPIRE_DATETIME, Tag.USAGE_COUNT_LIMIT, Tag.INCLUDE_UNIQUE_ID,
            Tag.ATTESTATION_CHALLENGE, Tag.ATTESTATION_ID_BRAND, Tag.ATTESTATION_ID_DEVICE,
            Tag.ATTESTATION_ID_PRODUCT, Tag.ATTESTATION_ID_MANUFACTURER,
            Tag.ATTESTATION_ID_MODEL, Tag.ATTESTATION_ID_SERIAL, Tag.ATTESTATION_ID_IMEI,
            Tag.ATTESTATION_ID_SECOND_IMEI, Tag.ATTESTATION_ID_MEID, Tag.CERTIFICATE_SERIAL,
            Tag.CERTIFICATE_SUBJECT, Tag.CERTIFICATE_NOT_BEFORE, Tag.CERTIFICATE_NOT_AFTER);
    private static final Set<Integer> DEVICE_ID_TAGS = Set.of(
            Tag.ATTESTATION_ID_SERIAL, Tag.ATTESTATION_ID_IMEI, Tag.ATTESTATION_ID_SECOND_IMEI,
            Tag.ATTESTATION_ID_MEID);
    private static final Set<Long> RSA_SIZES = Set.of(512L, 768L, 1024L, 2048L, 3072L, 4096L);

    private record Alias(int uid, String name) {}

    private static volatile boolean sHasKeybox;

    private final SecureRandom mRandom = new SecureRandom();
    private final KeyboxAttestation mAttestation;
    private final KeyboxStorage mStorage;

    private final Object mLock = new Object();
    @GuardedBy("mLock") private Map<String, Keybox> mKeyboxes = Map.of();
    @GuardedBy("mLock") private final Map<Alias, KeyboxKey> mKeys = new HashMap<>();
    @GuardedBy("mLock") private boolean mLoaded;
    @GuardedBy("mLock") private final SparseArray<byte[]> mOwners = new SparseArray<>();
    @GuardedBy("mLock") private final SparseIntArray mGenerating = new SparseIntArray();
    @GuardedBy("mLock") private int mClearCount;
    @GuardedBy("mLock") private final SparseArray<List<WeakReference<KeyboxOperation>>>
            mOperations = new SparseArray<>();

    public KeyboxService(Context context) {
        super(context);
        File dir = new File(Environment.getDataSystemDirectory(), "keybox");
        mAttestation = new KeyboxAttestation(context, dir);
        mStorage = new KeyboxStorage(dir, mAttestation);
    }

    @Override
    public void onStart() {
        LocalServices.addService(KeyboxService.class, this);
        publishBinderService(KeyboxImitationHooks.SERVICE_NAME, new BinderService());
        // set the vbmeta props before apps start, this can take a while
        new Thread(() -> {
            mAttestation.getBootKey();
            mAttestation.getBootHash();
            mAttestation.getTee();
        }, TAG).start();
    }

    @Override
    public void onBootPhase(int phase) {
        if (phase != PHASE_SYSTEM_SERVICES_READY) return;
        getContext().getContentResolver().registerContentObserver(
                Settings.Secure.getUriFor(Settings.Secure.KEYBOX_DATA), false,
                new ContentObserver(BackgroundThread.getHandler()) {
                    @Override
                    public void onChange(boolean selfChange) {
                        loadKeybox();
                    }
                });
        LocalServices.getService(UserManagerInternal.class).addUserLifecycleListener(
                new UserManagerInternal.UserLifecycleListener() {
                    @Override
                    public void onUserRemoved(UserInfo user) {
                        clearUids(uid -> UserHandle.getUserId(uid) == user.id);
                    }
                });
        loadKeybox();
    }

    private void loadKeybox() {
        String xml = Settings.Secure.getString(getContext().getContentResolver(),
                Settings.Secure.KEYBOX_DATA);
        if (xml == null) xml = "";
        synchronized (mLock) {
            try {
                Map<String, Keybox> keyboxes =
                        xml.isBlank() ? Map.of() : KeyboxParser.parse(xml);
                String digest = KeyboxStorage.sha256(xml);
                if (!digest.equals(mStorage.getKeyboxDigest())) {
                    Slog.i(TAG, "Keybox changed, clearing keys");
                    mKeys.clear();
                    mClearCount++;
                    mStorage.reset(digest);
                }
                mKeyboxes = keyboxes;
                if (sHasKeybox == keyboxes.isEmpty()) {
                    sHasKeybox = !keyboxes.isEmpty();
                    // StrongBox comes and goes with it
                    ApplicationPackageManager.invalidateHasSystemFeatureCache();
                }
            } catch (Exception e) {
                // the message can leak the key
                Slog.e(TAG, "Failed to load keybox: " + e.getClass().getSimpleName());
            }
        }
    }

    public static boolean hasKeybox() {
        return sHasKeybox;
    }

    /** Called when app data is cleared or the app is uninstalled. */
    public static void clearUid(int uid) {
        KeyboxService service = LocalServices.getService(KeyboxService.class);
        if (service != null) service.clearUids(other -> other == uid);
    }

    private void clearUids(IntPredicate uids) {
        synchronized (mLock) {
            loadKeys();
            mClearCount++;
            mKeys.keySet().removeIf(alias -> uids.test(alias.uid()));
            mStorage.deleteUids(uids);
            for (int i = mOwners.size() - 1; i >= 0; i--) {
                if (uids.test(mOwners.keyAt(i))) mOwners.removeAt(i);
            }
            for (KeyboxKey key : List.copyOf(mKeys.values())) {
                if (key.grants().stream().anyMatch(grant -> uids.test(grant.uid()))) {
                    save(key.withGrants(key.grants().stream()
                            .filter(grant -> !uids.test(grant.uid())).toList()));
                }
            }
        }
    }

    private static ServiceSpecificException error(int code, String message) {
        return new ServiceSpecificException(code, message);
    }

    @GuardedBy("mLock")
    private void loadKeys() {
        if (mLoaded) return;
        try {
            for (KeyboxKey key : mStorage.loadAll()) {
                mKeys.put(new Alias(key.uid(), key.alias()), key);
            }
            mLoaded = true;
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            Slog.e(TAG, "Failed to load keys", e);
        }
    }

    @GuardedBy("mLock")
    private void save(KeyboxKey key) {
        try {
            mStorage.save(key);
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            Slog.e(TAG, "Failed to save key of " + key.uid(), e);
            throw error(ResponseCode.SYSTEM_ERROR, "Failed to save key");
        }
        mKeys.put(new Alias(key.uid(), key.alias()), key);
    }

    @GuardedBy("mLock")
    private boolean delete(int uid, String alias) {
        boolean existed = mKeys.remove(new Alias(uid, alias)) != null
                || mStorage.exists(uid, alias);
        if (existed && !mStorage.delete(uid, alias)) {
            throw error(ResponseCode.SYSTEM_ERROR, "Failed to delete key");
        }
        return existed;
    }

    // nspace is ignored for apps, keystore2 always uses the caller's uid
    private static boolean isOwnAlias(KeyDescriptor descriptor) {
        return descriptor.domain == Domain.APP && descriptor.alias != null;
    }

    /** Name and signers of the app, so another app can't get the keys by reusing the uid. */
    @Nullable
    private byte[] getOwner(int uid) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            Set<String> signers = new HashSet<>();
            for (PackageInfo info : mAttestation.getPackages(uid)) {
                Arrays.stream(info.signatures).forEach(s -> signers.add(s.toCharsString()));
            }
            String name = getContext().getPackageManager().getNameForUid(uid);
            digest.update(String.valueOf(name).getBytes());
            signers.stream().sorted().forEach(signer -> digest.update(signer.getBytes()));
            return digest.digest();
        } catch (GeneralSecurityException | PackageManager.NameNotFoundException e) {
            Slog.w(TAG, "No owner for " + uid, e);
            return null;
        }
    }

    @GuardedBy("mLock")
    private boolean isOwnerSame(KeyboxKey key) {
        byte[] owner = mOwners.get(key.uid());
        if (owner == null) {
            owner = getOwner(key.uid());
            if (owner == null) return false;
            mOwners.put(key.uid(), owner);
        }
        return Arrays.equals(owner, key.owner());
    }

    @GuardedBy("mLock")
    private void checkLoaded(int uid, String alias) {
        if (!mLoaded && mStorage.exists(uid, alias)) {
            throw error(ResponseCode.SYSTEM_ERROR, "Key can't be loaded right now");
        }
    }

    @GuardedBy("mLock")
    @Nullable
    private KeyboxKey find(int uid, KeyDescriptor descriptor, int access) {
        loadKeys();
        KeyboxKey found = null;
        int granted = GRANTABLE | KeyPermission.GRANT;
        if (isOwnAlias(descriptor)) {
            checkLoaded(uid, descriptor.alias);
            found = mKeys.get(new Alias(uid, descriptor.alias));
        } else if (descriptor.domain == Domain.KEY_ID || descriptor.domain == Domain.GRANT) {
            boolean byId = descriptor.domain == Domain.KEY_ID;
            for (KeyboxKey key : mKeys.values()) {
                if (byId && key.id() != descriptor.nspace) continue;
                if (byId && key.uid() == uid) {
                    found = key;
                    break;
                }
                for (KeyboxKey.Grant grant : key.grants()) {
                    if (grant.uid() == uid && (byId || grant.id() == descriptor.nspace)) {
                        found = key;
                        granted = grant.access();
                    }
                }
            }
        }
        if (found == null) return null;
        if ((granted & access) == 0 || !isOwnerSame(found)) {
            throw error(ResponseCode.PERMISSION_DENIED, "No access to key");
        }
        return found;
    }

    /** Everything we don't support goes to the real keystore, it gives the right error too. */
    private boolean isSupported(int uid, KeyParameter[] params) {
        if (params.length > MAX_PARAMS) return false;
        Set<Integer> seen = new HashSet<>();
        try {
            for (KeyParameter param : params) {
                if (!SUPPORTED_TAGS.contains(param.tag)) return false;
                if (!seen.add(param.tag) && !KeyboxParams.isRepeatable(param.tag)) return false;
                if (KeyboxParams.type(param.tag) == TagType.BOOL && !param.value.getBoolValue()) {
                    return false;
                }
            }
            byte[] challenge = KeyboxParams.getBlob(params, Tag.ATTESTATION_CHALLENGE);
            if (challenge == null || challenge.length > 128
                    || !seen.contains(Tag.NO_AUTH_REQUIRED)) {
                return false;
            }
            // attest keys can't do anything else
            if (KeyboxParams.has(params, Tag.PURPOSE, KeyPurpose.ATTEST_KEY)
                    && Arrays.stream(params).filter(p -> p.tag == Tag.PURPOSE).count() > 1) {
                return false;
            }
            long size = KeyboxParams.get(params, Tag.KEY_SIZE, 0);
            if (KeyboxParams.has(params, Tag.ALGORITHM, Algorithm.RSA)) {
                long exponent = KeyboxParams.get(params, Tag.RSA_PUBLIC_EXPONENT, 0);
                if (seen.contains(Tag.EC_CURVE) || (exponent != 3 && exponent != 65537)
                        || !RSA_SIZES.contains(size)) {
                    return false;
                }
            } else {
                if (!KeyboxParams.has(params, Tag.ALGORITHM, Algorithm.EC)) return false;
                String curve = curveName(params);
                if (KeyboxParams.has(params, Tag.EC_CURVE, EcCurve.CURVE_25519)) {
                    // new in KeyMint 2, either signs or agrees
                    if (size != 256 || mAttestation.getVersion() < 200
                            || KeyboxParams.has(params, Tag.PURPOSE, KeyPurpose.ATTEST_KEY)
                            || KeyboxParams.has(params, Tag.PURPOSE, KeyPurpose.SIGN)
                                    == KeyboxParams.has(params, Tag.PURPOSE,
                                            KeyPurpose.AGREE_KEY)) {
                        return false;
                    }
                } else if (curve == null || !curve.equals("secp" + size + "r1")) {
                    return false;
                }
            }
        } catch (RuntimeException e) {
            Slog.w(TAG, "Malformed params from " + uid, e);
            return false;
        }
        if (seen.stream().anyMatch(DEVICE_ID_TAGS::contains)
                && !hasPermission(uid, Manifest.permission.READ_PRIVILEGED_PHONE_STATE)) {
            return false;
        }
        return !seen.contains(Tag.INCLUDE_UNIQUE_ID) || canGetUniqueId(uid);
    }

    private boolean hasPermission(int uid, String permission) {
        return getContext().checkPermission(permission, Process.INVALID_PID, uid)
                == PackageManager.PERMISSION_GRANTED;
    }

    // gms and gsf don't have the permission but keystore2 allows them
    private boolean canGetUniqueId(int uid) {
        if (hasPermission(uid, "android.permission.REQUEST_UNIQUE_ID_ATTESTATION")) return true;
        String[] packages = getContext().getPackageManager().getPackagesForUid(uid);
        return packages != null && Arrays.stream(packages).anyMatch(
                name -> name.equals("com.google.android.gms")
                        || name.equals("com.google.android.gsf"));
    }

    @Nullable
    private static String curveName(KeyParameter[] params) {
        return switch ((int) KeyboxParams.get(params, Tag.EC_CURVE, -1)) {
            case EcCurve.P_224 -> "secp224r1";
            case EcCurve.P_256 -> "secp256r1";
            case EcCurve.P_384 -> "secp384r1";
            case EcCurve.P_521 -> "secp521r1";
            case EcCurve.CURVE_25519 ->
                    KeyboxParams.has(params, Tag.PURPOSE, KeyPurpose.AGREE_KEY)
                            ? "X25519" : "Ed25519";
            default -> null;
        };
    }

    private static KeyPair generateKeyPair(KeyParameter[] params)
            throws GeneralSecurityException {
        String curve = curveName(params);
        if (curve != null && curve.endsWith("25519")) {
            return KeyPairGenerator.getInstance(curve).generateKeyPair();
        }
        AlgorithmParameterSpec spec = curve != null ? new ECGenParameterSpec(curve)
                : new RSAKeyGenParameterSpec((int) KeyboxParams.get(params, Tag.KEY_SIZE, 0),
                        BigInteger.valueOf(
                                KeyboxParams.get(params, Tag.RSA_PUBLIC_EXPONENT, 0)));
        KeyPairGenerator generator = KeyPairGenerator.getInstance(curve != null ? "EC" : "RSA");
        generator.initialize(spec);
        return generator.generateKeyPair();
    }

    private static X509Certificate parseCertificate(byte[] certificate)
            throws GeneralSecurityException {
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(certificate));
    }

    @Nullable
    private KeyMetadata generateKey(int uid, int level, KeyDescriptor descriptor,
            @Nullable KeyDescriptor attestationKey, KeyParameter[] params, String processName) {
        if (UserHandle.getAppId(uid) < Process.FIRST_APPLICATION_UID
                || !isOwnAlias(descriptor) || descriptor.alias.length() > MAX_ALIAS_LENGTH) {
            return null;
        }
        if (level == SecurityLevel.STRONGBOX
                && KeyboxParams.has(params, Tag.ATTESTATION_CHALLENGE) && hasKeybox()) {
            // apps try the TEE next
            throw error(ErrorCode.HARDWARE_TYPE_UNAVAILABLE, "No StrongBox");
        }
        if (level != SecurityLevel.TRUSTED_ENVIRONMENT || !isSupported(uid, params)) return null;
        Keybox keybox;
        KeyboxKey signer = null;
        int clearCount;
        synchronized (mLock) {
            if (mKeyboxes.isEmpty()) return null;
            loadKeys();
            checkLoaded(uid, descriptor.alias);
            if (!mLoaded) return null;
            String algorithm = curveName(params) != null ? "EC" : "RSA";
            keybox = mKeyboxes.getOrDefault(algorithm, mKeyboxes.values().iterator().next());
            if (attestationKey != null) {
                signer = find(uid, attestationKey, KeyPermission.USE);
                if (signer == null) return null;
                if (!KeyboxParams.has(signer.params(), Tag.PURPOSE, KeyPurpose.ATTEST_KEY)) {
                    throw error(ErrorCode.INCOMPATIBLE_PURPOSE, "Not an attestation key");
                }
            }
            if (!mKeys.containsKey(new Alias(uid, descriptor.alias))
                    && mKeys.keySet().stream().filter(alias -> alias.uid() == uid).count()
                            >= MAX_KEYS_PER_UID) {
                Slog.w(TAG, "Too many keys for " + uid);
                return null;
            }
            if (mGenerating.get(uid) >= MAX_GENERATIONS_PER_UID) {
                throw error(ResponseCode.BACKEND_BUSY, "Too many keys being generated");
            }
            mGenerating.put(uid, mGenerating.get(uid) + 1);
            clearCount = mClearCount;
        }
        try {
            KeyMetadata metadata = new KeyMetadata();
            metadata.keySecurityLevel = level;
            metadata.modificationTimeMs = System.currentTimeMillis();
            metadata.authorizations = mAttestation.authorize(params,
                    PixelPropsUtils.getSecurityPatchForProcess(getContext(), uid, processName),
                    uid);
            X509Certificate issuer;
            PrivateKey issuerKey;
            if (signer != null) {
                issuer = parseCertificate(signer.metadata().certificate);
                issuerKey = signer.privateKey();
            } else {
                issuer = keybox.certificates().get(0);
                issuerKey = keybox.privateKey();
                ByteArrayOutputStream chain = new ByteArrayOutputStream();
                for (X509Certificate certificate : keybox.certificates()) {
                    chain.write(certificate.getEncoded());
                }
                metadata.certificateChain = chain.toByteArray();
            }
            KeyPair keyPair = generateKeyPair(params);
            metadata.certificate = mAttestation.certify(keyPair.getPublic(), params,
                    metadata.authorizations, uid, issuer, issuerKey);
            if (metadata.certificate.length > MAX_CERTIFICATE_SIZE) {
                throw error(ResponseCode.INVALID_ARGUMENT, "Certificate is too big");
            }
            byte[] owner = getOwner(uid);
            if (owner == null) throw error(ResponseCode.SYSTEM_ERROR, "Unknown app");
            synchronized (mLock) {
                // data was cleared meanwhile, keystore retries when busy
                if (clearCount != mClearCount) throw error(ResponseCode.BACKEND_BUSY, "Cleared");
                metadata.key = new KeyDescriptor();
                metadata.key.domain = Domain.KEY_ID;
                metadata.key.nspace = mRandom.nextLong();
                save(new KeyboxKey(uid, descriptor.alias, keyPair.getPrivate(), metadata, owner,
                        List.of()));
            }
            return metadata;
        } catch (ServiceSpecificException e) {
            throw e;
        } catch (Exception e) {
            Slog.e(TAG, "Failed to generate key for " + uid, e);
            throw error(ErrorCode.UNKNOWN_ERROR, "Failed to generate key");
        } finally {
            synchronized (mLock) {
                mGenerating.put(uid, mGenerating.get(uid) - 1);
            }
        }
    }

    private void useKey(KeyboxKey used) {
        long uses = KeyboxParams.get(used.params(), Tag.USAGE_COUNT_LIMIT, 0);
        if (uses == 0) return;
        synchronized (mLock) {
            KeyboxKey key = mKeys.get(new Alias(used.uid(), used.alias()));
            if (key == null || key.id() != used.id()) {
                throw error(ErrorCode.INVALID_KEY_BLOB, "Key is gone");
            }
            Authorization[] authorizations = key.metadata().authorizations.clone();
            for (int i = 0; i < authorizations.length; i++) {
                KeyParameter param = authorizations[i].keyParameter;
                if (param.tag != Tag.USAGE_COUNT_LIMIT) continue;
                if (param.value.getInteger() == 1) {
                    delete(key.uid(), key.alias());
                    return;
                }
                Authorization updated = new Authorization();
                updated.securityLevel = authorizations[i].securityLevel;
                updated.keyParameter = KeyboxParams.of(param.tag,
                        KeyParameterValue.integer(param.value.getInteger() - 1));
                authorizations[i] = updated;
            }
            save(key.withAuthorizations(authorizations));
        }
    }

    @GuardedBy("mLock")
    private void track(int uid, KeyboxOperation operation) {
        List<WeakReference<KeyboxOperation>> operations = mOperations.get(uid);
        if (operations == null) mOperations.put(uid, operations = new ArrayList<>());
        operations.removeIf(ref -> ref.get() == null);
        if (operations.size() >= MAX_OPERATIONS_PER_UID) {
            KeyboxOperation oldest = operations.remove(0).get();
            if (oldest != null) BackgroundThread.getHandler().post(oldest::close);
        }
        operations.add(new WeakReference<>(operation));
    }

    private final class BinderService extends IKeyboxService.Stub {
        @Override
        public KeyMetadata generateKey(int level, KeyDescriptor descriptor,
                KeyDescriptor attestationKey, KeyParameter[] params, String processName) {
            int uid = Binder.getCallingUid();
            return Binder.withCleanCallingIdentity(() -> KeyboxService.this.generateKey(uid,
                    level, descriptor, attestationKey, params, processName));
        }

        @Override
        public KeyMetadata getKey(KeyDescriptor descriptor) {
            int uid = Binder.getCallingUid();
            return Binder.withCleanCallingIdentity(() -> {
                synchronized (mLock) {
                    KeyboxKey key = find(uid, descriptor, KeyPermission.GET_INFO);
                    return key != null ? key.metadata() : null;
                }
            });
        }

        @Override
        public CreateOperationResponse createOperation(KeyDescriptor descriptor,
                KeyParameter[] params) {
            int uid = Binder.getCallingUid();
            return Binder.withCleanCallingIdentity(() -> {
                KeyboxKey key;
                synchronized (mLock) {
                    key = find(uid, descriptor, KeyPermission.USE);
                }
                if (key == null) return null;
                KeyboxOperation operation =
                        KeyboxOperation.begin(key, params, () -> useKey(key));
                synchronized (mLock) {
                    track(uid, operation);
                }
                CreateOperationResponse response = new CreateOperationResponse();
                response.iOperation = operation;
                return response;
            });
        }

        @Override
        public KeyDescriptor grant(KeyDescriptor descriptor, int granteeUid, int access) {
            int uid = Binder.getCallingUid();
            return Binder.withCleanCallingIdentity(() -> {
                synchronized (mLock) {
                    KeyboxKey key = find(uid, descriptor, KeyPermission.GRANT);
                    if (key == null) return null;
                    if ((access & ~GRANTABLE) != 0) {
                        throw error(ResponseCode.PERMISSION_DENIED, "Can't grant " + access);
                    }
                    long id = key.grants().stream().filter(grant -> grant.uid() == granteeUid)
                            .map(KeyboxKey.Grant::id).findFirst().orElseGet(mRandom::nextLong);
                    List<KeyboxKey.Grant> grants = new ArrayList<>(key.grants());
                    grants.removeIf(grant -> grant.uid() == granteeUid);
                    if (grants.size() >= MAX_GRANTS_PER_KEY) {
                        throw error(ResponseCode.SYSTEM_ERROR, "Too many grants");
                    }
                    grants.add(new KeyboxKey.Grant(id, granteeUid, access));
                    save(key.withGrants(grants));
                    KeyDescriptor result = new KeyDescriptor();
                    result.domain = Domain.GRANT;
                    result.nspace = id;
                    return result;
                }
            });
        }

        @Override
        public boolean ungrant(KeyDescriptor descriptor, int granteeUid) {
            int uid = Binder.getCallingUid();
            return Binder.withCleanCallingIdentity(() -> {
                synchronized (mLock) {
                    KeyboxKey key = find(uid, descriptor, KeyPermission.GRANT);
                    if (key == null) return false;
                    save(key.withGrants(key.grants().stream()
                            .filter(grant -> grant.uid() != granteeUid).toList()));
                    return true;
                }
            });
        }

        @Override
        public boolean deleteKey(KeyDescriptor descriptor) {
            int uid = Binder.getCallingUid();
            return Binder.withCleanCallingIdentity(() -> {
                synchronized (mLock) {
                    if (isOwnAlias(descriptor)) return delete(uid, descriptor.alias);
                    KeyboxKey key = find(uid, descriptor, KeyPermission.DELETE);
                    return key != null && delete(key.uid(), key.alias());
                }
            });
        }

        @Override
        public boolean updateCertificates(KeyDescriptor descriptor, byte[] certificate,
                byte[] chain) {
            int uid = Binder.getCallingUid();
            return Binder.withCleanCallingIdentity(() -> {
                synchronized (mLock) {
                    KeyboxKey key = find(uid, descriptor, KeyPermission.UPDATE);
                    if (key == null) return false;
                    if ((certificate != null ? certificate.length : 0)
                            + (chain != null ? chain.length : 0) > MAX_CERTIFICATE_SIZE) {
                        throw error(ResponseCode.INVALID_ARGUMENT, "Certificates are too big");
                    }
                    save(key.withCertificates(certificate, chain));
                    return true;
                }
            });
        }

        @Override
        public String[] listAliases() {
            int uid = Binder.getCallingUid();
            return Binder.withCleanCallingIdentity(() -> {
                synchronized (mLock) {
                    loadKeys();
                    return mKeys.values().stream()
                            .filter(key -> key.uid() == uid && isOwnerSame(key))
                            .map(KeyboxKey::alias).toArray(String[]::new);
                }
            });
        }
    }
}
