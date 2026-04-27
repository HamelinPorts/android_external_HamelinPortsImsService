package org.hamelinports.ims;

import android.content.Context;
import android.media.AudioManager;
import android.os.SystemProperties;
import android.util.Log;

/**
 * Vendor-specific AudioManager.setParameters keys some primary audio HALs
 * require to wake the VoIP encode loop on call setup. Without them the HAL
 * streams zero buffers even though the codec analog mic chain is fully wired.
 *
 * Behavior is gated by the system property
 * {@code lineage.audio.requires_voip_start}: when "1", call enter/leave hooks
 * push {@code sprd_voip_start=1} / {@code sprd_voip_start=0} via AudioManager.
 * Other devices leave the property at its default and incur no calls.
 *
 * The {@code lineage.*} namespace is used (not {@code ro.vendor.*}) because
 * Android 16 hides vendor-prefixed properties placed in /system/build.prop
 * from system_app's Java SystemProperties.get(), even when the SELinux label
 * is vendor_default_prop and shell getprop returns the value normally.
 */
final class VendorAudioParams {
    private static final String TAG = "HPSVendorAudio";

    private static final String PROP_REQUIRES_VOIP_START =
            "lineage.audio.requires_voip_start";
    private static final String KEY_VOIP_START = "sprd_voip_start";

    private VendorAudioParams() {}

    /** Call before the AudioRecord/AudioTrack for IMS media is opened. */
    static void enterImsCall(Context ctx) {
        setVoipStart(ctx, true);
    }

    /** Call after the IMS media session is torn down. */
    static void leaveImsCall(Context ctx) {
        setVoipStart(ctx, false);
    }

    private static void setVoipStart(Context ctx, boolean on) {
        String prop = SystemProperties.get(PROP_REQUIRES_VOIP_START, "0");
        Log.i(TAG, "setVoipStart(" + on + ") prop=" + prop);
        if (!"1".equals(prop)) return;
        try {
            AudioManager am = ctx.getSystemService(AudioManager.class);
            if (am == null) {
                Log.w(TAG, "AudioManager null");
                return;
            }
            String kv = KEY_VOIP_START + "=" + (on ? "1" : "0");
            am.setParameters(kv);
            Log.i(TAG, "setParameters(\"" + kv + "\") OK");
        } catch (Throwable t) {
            Log.w(TAG, "setVoipStart(" + on + ") failed", t);
        }
    }
}
