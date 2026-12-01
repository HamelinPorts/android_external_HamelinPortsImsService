package org.hamelinports.ims.net;

import java.util.Arrays;
import java.util.Locale;
import java.util.function.Function;

/**
 * The ESP integrity algorithms of sec-agree (TS 33.203 §6.3, Annex H) and the
 * expansion of the IMS integrity key IK into the ESP key (TS 33.203 Annex I).
 *
 * <p>Pure Java, so the host tests drive it directly.
 */
public enum IntegrityAlgorithm {
    /** HMAC-MD5-96 (RFC 2403): the 128-bit IK is the ESP key. */
    HMAC_MD5_96("hmac-md5-96", 128),
    /** HMAC-SHA-1-96 (RFC 2404): IK followed by 32 zero bits is the 160-bit ESP key. */
    HMAC_SHA_1_96("hmac-sha-1-96", 160);

    /** Length of IK (TS 33.102 §6.3.2). */
    public static final int IK_BITS = 128;
    /** Truncated ICV length of both algorithms. */
    public static final int TRUNCATION_BITS = 96;

    /** The alg parameter value in Security-Client/-Server. */
    public final String secAgreeName;
    public final int keyBits;

    IntegrityAlgorithm(String secAgreeName, int keyBits) {
        this.secAgreeName = secAgreeName;
        this.keyBits = keyBits;
    }

    /** The algorithm named by a Security-Server alg parameter, or null if unsupported. */
    public static IntegrityAlgorithm fromSecAgreeName(String alg) {
        if (alg == null) return null;
        String lower = alg.toLowerCase(Locale.ROOT);
        for (IntegrityAlgorithm a : values()) {
            if (a.secAgreeName.equals(lower)) return a;
        }
        return null;
    }

    /**
     * Runs {@code use} on the ESP integrity key for this algorithm: IK
     * zero-padded at the end to {@link #keyBits}. The key buffer is zeroed when
     * {@code use} returns or throws, so {@code use} must copy what it keeps
     * (IpSecAlgorithm does). Throws IllegalArgumentException if IK is not 128
     * bits.
     */
    public <T> T withEspKey(byte[] ik, Function<byte[], T> use) {
        byte[] key = espKey(ik);
        try {
            return use.apply(key);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    private byte[] espKey(byte[] ik) {
        if (ik == null || ik.length * 8 != IK_BITS) {
            throw new IllegalArgumentException("IK must be " + IK_BITS + " bits");
        }
        return Arrays.copyOf(ik, keyBits / 8);
    }
}
