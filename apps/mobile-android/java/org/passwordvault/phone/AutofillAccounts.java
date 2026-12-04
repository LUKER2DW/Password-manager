// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.app.KeyguardManager;
import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** The device-local autofill labels. The key is available only on an unlocked phone. */
final class AutofillAccounts {
    private static final String STORE = "AndroidKeyStore";
    private static final String ALIAS = "vault-autofill-accounts-v1";
    private static final int MAX_BYTES = 8 * 1024 * 1024;
    private static final int IV_BYTES = 12;
    private static final int TAG_BYTES = 16;
    private static final Pattern ID = Pattern.compile("[0-9a-f]{32}");

    private AutofillAccounts() {}

    private static AtomicFile file(Context context, String id) {
        return id != null && ID.matcher(id).matches()
                ? new AtomicFile(new File(context.getFilesDir(), "autofill-accounts-" + id + ".bin"))
                : null;
    }

    private static boolean unlocked(Context context) {
        KeyguardManager lock = context.getSystemService(KeyguardManager.class);
        return lock != null && lock.isDeviceSecure() && !lock.isDeviceLocked();
    }

    private static SecretKey key(boolean create) throws Exception {
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        Key present = store.getKey(ALIAS, null);
        if (present instanceof SecretKey) return (SecretKey) present;
        if (!create) return null;
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUnlockedDeviceRequired(true)
                .build());
        return generator.generateKey();
    }

    static synchronized void save(Context context, String id, byte[] labels) {
        if (labels == null) return;
        AtomicFile file = file(context, id);
        FileOutputStream stream = null;
        try {
            if (file == null || labels.length > MAX_BYTES || !unlocked(context)) return;
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key(true));
            cipher.updateAAD(id.getBytes(StandardCharsets.US_ASCII));
            byte[] iv = cipher.getIV();
            if (iv.length != IV_BYTES) return;
            byte[] sealed = cipher.doFinal(labels);
            stream = file.startWrite();
            stream.write(iv);
            stream.write(sealed);
            file.finishWrite(stream);
        } catch (Exception unavailable) {
            if (stream != null) file.failWrite(stream);
        } finally {
            Arrays.fill(labels, (byte) 0);
        }
    }

    /** The caller wipes the returned array after matching it against the current vault. */
    static synchronized byte[] load(Context context, String id) {
        AtomicFile file = file(context, id);
        if (file == null || !unlocked(context)
                || file.getBaseFile().length() > MAX_BYTES + IV_BYTES + TAG_BYTES) return null;
        try {
            SecretKey key = key(false);
            if (key == null) return null;
            byte[] sealed = file.readFully();
            if (sealed.length < IV_BYTES + TAG_BYTES
                    || sealed.length > MAX_BYTES + IV_BYTES + TAG_BYTES) return null;
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BYTES * 8, sealed, 0, IV_BYTES));
            cipher.updateAAD(id.getBytes(StandardCharsets.US_ASCII));
            return cipher.doFinal(sealed, IV_BYTES, sealed.length - IV_BYTES);
        } catch (Exception unavailable) {
            return null;
        }
    }

    static synchronized void forget(Context context, String id) {
        AtomicFile file = file(context, id);
        if (file != null) file.delete();
    }
}
