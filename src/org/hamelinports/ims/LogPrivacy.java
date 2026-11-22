package org.hamelinports.ims;

/** Mask complete identifiers, including short prefixes and network endpoints. */
public final class LogPrivacy {
    private LogPrivacy() {}
    public static String mask(String value) {
        return value == null ? "<absent>" : value.isEmpty() ? "<empty>" : "<redacted>";
    }
}
