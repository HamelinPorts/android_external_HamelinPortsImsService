package org.hamelinports.ims.sip;

/**
 * The SIP User-Agent of every request (RFC 3261 §20.41). Some P-CSCFs admit
 * only User-Agents they know and answer others with 404, so a device sets the
 * value its carrier accepts in {@link #PROPERTY}. Without it the app names
 * itself, never a device or vendor.
 *
 * <p>Pure Java, so the host tests drive it directly.
 */
public final class SipUserAgent {
    /** Set by the device configuration; read once per registration attempt. */
    public static final String PROPERTY = "persist.lineage.ims.user_agent";

    /** RFC 3261 product/version of this implementation. */
    public static final String DEFAULT = "HamelinPortsIms/1.0";

    /** PROP_VALUE_MAX less the terminator: longer is no system property value. */
    static final int MAX_LENGTH = 91;

    /**
     * {@code configured} without surrounding blanks if it is a usable header
     * value, else {@link #DEFAULT}. Usable: 1 to {@link #MAX_LENGTH} printable
     * ASCII characters; CR or LF would end the header and start another.
     */
    public static String fromProperty(String configured) {
        if (configured == null) return DEFAULT;
        String value = configured.trim();
        if (value.isEmpty() || value.length() > MAX_LENGTH) return DEFAULT;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c > 0x7e) return DEFAULT;
        }
        return value;
    }

    private SipUserAgent() {}
}
