package org.hamelinports.ims;

import android.content.Context;
import android.media.AudioManager;

/** Only the session that acquired the process route may release it. */
final class CommunicationRoute {
    private static long owner;
    private static final java.util.Set<Long> initialized = new java.util.HashSet<>();
    static synchronized void update(Context context, long token, boolean active) {
        AudioManager manager = context.getSystemService(AudioManager.class);
        if (manager == null) return;
        if (active) {
            owner = token;
            if (!initialized.add(token)) return;
            android.media.AudioDeviceInfo selected = manager.getCommunicationDevice();
            // A connected headset takes precedence over Telecom's stale process pin.
            for (android.media.AudioDeviceInfo device : manager.getAvailableCommunicationDevices()) {
                if (device.getType() == android.media.AudioDeviceInfo.TYPE_BLUETOOTH_SCO
                        || device.getType() == android.media.AudioDeviceInfo.TYPE_BLE_HEADSET) {
                    selected = device;
                    break;
                }
            }
            if (selected != null) manager.setCommunicationDevice(selected);
        } else if (owner == token) {
            owner = 0;
            manager.clearCommunicationDevice();
        }
    }
    static synchronized void release(Context context, long token) {
        update(context, token, false);
        initialized.remove(token);
    }
}
