package org.hamelinports.ims.sip;

import org.hamelinports.ims.net.IntegrityAlgorithm;
import org.hamelinports.ims.net.SaParameters;

import java.util.Random;

/**
 * The UE's IPsec offer in Security-Client (TS 33.203 §7.2, RFC 3329): its
 * SPIs and ports for the two SA pairs. Immutable. SPIs are unsigned 32-bit
 * values held in an int.
 *
 * <p>Pure Java, so the host tests drive it directly.
 */
public final class SecurityClientOffer {
    static final int SPI_MIN = 10000;
    static final int SPI_RANGE = 50000;
    static final int PORT_BASE = 7100;
    static final int PORT_PAIRS = 900;

    public final int spiC;
    public final int spiS;
    public final int portC;
    public final int portS;

    SecurityClientOffer(int spiC, int spiS, int portC, int portS) {
        this.spiC = spiC;
        this.spiS = spiS;
        this.portC = portC;
        this.portS = portS;
    }

    /** The offer of an initial registration: spi-s = spi-c + 1, port-s = port-c - 1. */
    public static SecurityClientOffer initial(Random random) {
        int spiC = SPI_MIN + random.nextInt(SPI_RANGE);
        int portC = PORT_BASE + random.nextInt(PORT_PAIRS) * 2 + 1;
        return new SecurityClientOffer(spiC, spiC + 1, portC, portC - 1);
    }

    /** New ports for a fresh transaction; a bounded search cannot hang on RNG failure. */
    public static SecurityClientOffer fresh(Random random, SecurityClientOffer previous) {
        for(int i=0;i<64;++i){SecurityClientOffer offer=initial(random);
            if(previous==null || (offer.portC!=previous.portC && offer.portS!=previous.portS))return offer;
        }
        throw new IllegalStateException("SECURITY_PORT_SELECTION_EXHAUSTED");
    }

    /**
     * This offer with the inbound SPIs reserved in the kernel. Throws
     * IllegalArgumentException unless both are at least 256 (unsigned) and
     * distinct.
     */
    public SecurityClientOffer withReservedSpis(int reservedSpiC, int reservedSpiS) {
        if (!SaParameters.isValidSpi(reservedSpiC) || !SaParameters.isValidSpi(reservedSpiS)
                || reservedSpiC == reservedSpiS) {
            throw new IllegalArgumentException("invalid reserved SPIs");
        }
        return new SecurityClientOffer(reservedSpiC, reservedSpiS, portC, portS);
    }

    /**
     * The offer of a re-registration over this offer's SAs (TS 33.203 §7.4)
     * for which no SA is installed: new SPIs that collide with neither of this
     * offer's, a new port-c and the same port-s.
     */
    public SecurityClientOffer forReRegistration(Random random) {
        int newSpiC;
        do {
            newSpiC = SPI_MIN + random.nextInt(SPI_RANGE);
        } while (usesSpi(newSpiC) || usesSpi(newSpiC + 1));
        int newPortC;
        do {
            newPortC = PORT_BASE + random.nextInt(PORT_PAIRS) * 2 + 1;
        } while (newPortC == portC);
        return new SecurityClientOffer(newSpiC, newSpiC + 1, newPortC, portS);
    }

    private static void validateSpis(int c, int s) {
        if (Integer.toUnsignedLong(c) < 256 || Integer.toUnsignedLong(s) < 256 || c == s) {
            throw new IllegalArgumentException("SECURITY_SPI_INVALID");
        }
    }

    /** Re-registration over this offer's SAs (TS 33.203 §7.4), with reserved SPIs. */
    public SecurityClientOffer forReRegistration(Random random, int spiC, int spiS,
            int avoidPortC) {
        validateSpis(spiC, spiS);
        if (usesSpi(spiC) || usesSpi(spiS)) {
            throw new IllegalArgumentException("SECURITY_SPI_INVALID");
        }
        for (int i = 0; i < 64; i++) {
            int newPortC = PORT_BASE + random.nextInt(PORT_PAIRS) * 2 + 1;
            if (newPortC != portC && newPortC != avoidPortC) {
                return new SecurityClientOffer(spiC, spiS, newPortC, portS);
            }
        }
        throw new IllegalStateException("SECURITY_PORT_SELECTION_EXHAUSTED");
    }

    /** Whether {@code spi} is this offer's spi-c or spi-s. */
    public boolean usesSpi(int spi) {
        return spi == spiC || spi == spiS;
    }

    /**
     * The Security-Client header value: one mechanism per supported integrity
     * algorithm, null encryption. The P-CSCF rejects an offer without
     * hmac-md5-96 with 403.
     */
    public String headerValue() {
        String common = "ipsec-3gpp;prot=esp;mod=trans"
                + ";spi-c=" + Integer.toUnsignedString(spiC)
                + ";spi-s=" + Integer.toUnsignedString(spiS)
                + ";port-c=" + portC
                + ";port-s=" + portS;
        StringBuilder value = new StringBuilder();
        for (IntegrityAlgorithm alg : IntegrityAlgorithm.values()) {
            if (value.length() > 0) value.append(", ");
            value.append(common).append(";alg=").append(alg.secAgreeName).append(";ealg=null");
        }
        return value.toString();
    }
}
