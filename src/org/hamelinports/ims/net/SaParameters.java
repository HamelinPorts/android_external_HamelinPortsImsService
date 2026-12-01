package org.hamelinports.ims.net;

/**
 * Checks the SPIs of one IMS SA set before anything is allocated. An SPI is
 * an unsigned 32-bit value held in an int, so a kernel-chosen SPI may be
 * negative here.
 *
 * <p>Pure Java, so the host tests drive it directly.
 */
public final class SaParameters {
    /** RFC 4303 §2.1: SPIs 1..255 are reserved, 0 means "no SA". */
    public static final long MIN_SPI = 256;

    /** Whether {@code spi}, read as unsigned, may name an SA. */
    public static boolean isValidSpi(int spi) {
        return Integer.toUnsignedLong(spi) >= MIN_SPI;
    }

    /**
     * Throws IllegalArgumentException unless every SPI is valid, each side's
     * pair is distinct and no server SPI equals one of the UE's (TS 33.203
     * §7.1). The message carries no SPI values.
     */
    public static void validate(int serverSpiC, int serverSpiS, int ueSpiC, int ueSpiS) {
        if (!isValidSpi(serverSpiC) || !isValidSpi(serverSpiS) || serverSpiC == serverSpiS) {
            throw new IllegalArgumentException("invalid server SPIs");
        }
        if (!isValidSpi(ueSpiC) || !isValidSpi(ueSpiS) || ueSpiC == ueSpiS) {
            throw new IllegalArgumentException("invalid UE SPIs");
        }
        if (serverSpiC == ueSpiC || serverSpiC == ueSpiS
                || serverSpiS == ueSpiC || serverSpiS == ueSpiS) {
            throw new IllegalArgumentException("server SPI collides with the UE's");
        }
    }

    private SaParameters() {}
}
