package org.hamelinports.ims.net;

import android.content.Context;
import android.net.IpSecAlgorithm;
import android.net.IpSecManager;
import android.net.IpSecTransform;
import android.os.SystemClock;
import android.util.Log;

import org.hamelinports.ims.sip.SecurityClientOffer;

import java.net.InetAddress;

/**
 * The four transport-mode ESP SAs of one IMS registration (TS 33.203 §7.4):
 * {@link #reserveInbound} reserves the UE's inbound SPIs before REGISTER,
 * {@link #setupTransportMode} builds the SAs on them after the 401.
 *
 * <p>SPIs are unsigned 32-bit values held in an int; logs print them unsigned.
 */
public final class IpsecHelper {
    private static final String TAG = "HamelinPortsIms";

    /** Kernel draws until the inbound pair is usable; a bound keeps a broken allocator finite. */
    private static final int RESERVE_ATTEMPTS = 8;

    /** The SPIs and transforms of one registration. Closing it twice is a no-op. */
    public static class IpsecResult implements AutoCloseable {
        public IpSecTransform outTransform;   // SA1: UE:portC→PCSCF:portS, SPI=PCSCF spiS
        public IpSecTransform outTransformS;  // SA3: UE:portS→PCSCF:portC, SPI=PCSCF spiC
        public IpSecTransform inTransform;    // SA2: PCSCF:portS→UE:portC, SPI=UE spiC
        public IpSecTransform inTransformS;   // SA4: PCSCF:portC→UE:portS, SPI=UE spiS
        public IpSecManager.SecurityParameterIndex outSpi;
        public IpSecManager.SecurityParameterIndex outSpiS;
        public IpSecManager.SecurityParameterIndex inSpi;
        public IpSecManager.SecurityParameterIndex inSpiS;
        /** elapsedRealtime of the inbound SPI reservation. */
        private long mReservedAtMs;
        private boolean mClosed;

        /**
         * Milliseconds since the inbound SPIs were reserved. The kernel drops
         * a reserved SPI that has no SA after net.core.xfrm_acq_expires, so a
         * build that fails at this age points at an expired reservation.
         */
        public long reservationAgeMs() {
            return SystemClock.elapsedRealtime() - mReservedAtMs;
        }

        @Override
        public synchronized void close() {
            if (mClosed) return;
            mClosed = true;
            int failures = SaTransaction.closeAll(outTransform, outTransformS, inTransform,
                    inTransformS, outSpi, outSpiS, inSpi, inSpiS);
            if (failures > 0) {
                Log.w(TAG, "IPsec: " + failures + " SA resources failed to close");
            }
        }
    }

    /**
     * Reserves two inbound SPIs on {@code localAddr}, chosen by the kernel so
     * they cannot clash with another SA of this host. The pair is distinct,
     * at least 256 and shares no SPI with {@code previous} (the last offer,
     * which the P-CSCF may still hold SAs for; null if none). The caller owns
     * the result and must close it.
     */
    public static IpsecResult reserveInbound(Context ctx, InetAddress localAddr,
            SecurityClientOffer previous) throws IpSecManager.ResourceUnavailableException {
        IpSecManager ism = ctx.getSystemService(IpSecManager.class);
        for (int attempt = 0; attempt < RESERVE_ATTEMPTS; attempt++) {
            try (SaTransaction tx = new SaTransaction()) {
                IpSecManager.SecurityParameterIndex spiC =
                        tx.add(ism.allocateSecurityParameterIndex(localAddr));
                IpSecManager.SecurityParameterIndex spiS =
                        tx.add(ism.allocateSecurityParameterIndex(localAddr));
                int c = spiC.getSpi();
                int s = spiS.getSpi();
                if (c == s || !SaParameters.isValidSpi(c) || !SaParameters.isValidSpi(s)
                        || (previous != null && (previous.usesSpi(c) || previous.usesSpi(s)))) {
                    continue;
                }
                IpsecResult reservation = new IpsecResult();
                reservation.inSpi = spiC;
                reservation.inSpiS = spiS;
                reservation.mReservedAtMs = SystemClock.elapsedRealtime();
                tx.commit();
                Log.i(TAG, "IPsec inbound SPIs reserved: spiC=" + unsigned(c)
                        + " spiS=" + unsigned(s) + " attempts=" + (attempt + 1));
                return reservation;
            }
        }
        throw new IllegalStateException("no usable inbound SPI pair in "
                + RESERVE_ATTEMPTS + " attempts");
    }

    /**
     * Builds the four SAs into {@code reservation}, whose inbound SPIs must be
     * {@code ueSpiC}/{@code ueSpiS}:
     *   outbound (UE→P-CSCF): SPI = server's spi-s, and spi-c for SA3
     *   inbound  (P-CSCF→UE): SPI = UE's spi-c, and spi-s for SA4
     *
     * All SAs use the negotiated integrity algorithm with the ESP key
     * expanded from IK (TS 33.203 Annex I), null encryption.
     *
     * The UE binds to port-s (server port; we use 6100).
     * The P-CSCF sends both responses and new requests (NOTIFY) on the same
     * TCP connection to port-s, using UE's spi-s for the inbound SA.
     *
     * On a throw every SPI and transform opened here is closed again; the
     * reservation stays with its owner.
     */
    public static IpsecResult setupTransportMode(
            Context ctx,
            InetAddress localAddr,
            InetAddress pcscfAddr,
            int serverSpiS,
            int serverSpiC,
            int ueSpiC,
            int ueSpiS,
            byte[] ik,
            IntegrityAlgorithm integrity,
            IpsecResult reservation) throws Exception {
        /* Before any allocation: a bad set must not leave half an SA behind. */
        SaParameters.validate(serverSpiC, serverSpiS, ueSpiC, ueSpiS);
        if (reservation.inSpi == null || reservation.inSpiS == null
                || reservation.inSpi.getSpi() != ueSpiC || reservation.inSpiS.getSpi() != ueSpiS) {
            throw new IllegalArgumentException("UE SPIs do not match the reservation");
        }
        if (reservation.outSpi != null) {
            throw new IllegalStateException("SAs already built on this reservation");
        }

        IpSecManager ism = ctx.getSystemService(IpSecManager.class);

        /* SPIs only: the integrity key must never reach the log. */
        Log.i(TAG, "IPsec setup: alg=" + integrity.secAgreeName
                + " serverSpiS=" + unsigned(serverSpiS) + " serverSpiC=" + unsigned(serverSpiC)
                + " ueSpiC=" + unsigned(ueSpiC) + " ueSpiS=" + unsigned(ueSpiS));

        /* IpSecAlgorithm keeps its own copy of the key. */
        IpSecAlgorithm auth = integrity.withEspKey(ik, key -> new IpSecAlgorithm(
                ipSecName(integrity), key, IntegrityAlgorithm.TRUNCATION_BITS));

        try (SaTransaction tx = new SaTransaction()) {
            // Outbound: UE sends to P-CSCF. P-CSCF allocated spi-s for receiving.
            IpSecManager.SecurityParameterIndex outSpi =
                    tx.add(ism.allocateSecurityParameterIndex(pcscfAddr, serverSpiS));
            IpSecTransform outTransform = tx.add(new IpSecTransform.Builder(ctx)
                    .setAuthentication(auth)
                    .buildTransportModeTransform(localAddr, outSpi));
            Log.i(TAG, "IPsec outbound SA created: SPI=" + unsigned(serverSpiS));

            // Inbound SA #1: P-CSCF responses on the client connection use spi-c.
            IpSecTransform inTransform = tx.add(new IpSecTransform.Builder(ctx)
                    .setAuthentication(auth)
                    .buildTransportModeTransform(pcscfAddr, reservation.inSpi));
            Log.i(TAG, "IPsec inbound SA #1 (spiC) created: SPI=" + unsigned(ueSpiC));

            // Inbound SA #2: P-CSCF server-initiated requests (NOTIFY) use spi-s.
            IpSecTransform inTransformS = tx.add(new IpSecTransform.Builder(ctx)
                    .setAuthentication(auth)
                    .buildTransportModeTransform(pcscfAddr, reservation.inSpiS));
            Log.i(TAG, "IPsec inbound SA #2 (spiS) created: SPI=" + unsigned(ueSpiS));

            // Outbound SA #2 (SA3): for server socket responses (SYN-ACK to NOTIFY).
            // UE:portS → PCSCF:portC, encrypted with P-CSCF's spiC.
            IpSecManager.SecurityParameterIndex outSpiS =
                    tx.add(ism.allocateSecurityParameterIndex(pcscfAddr, serverSpiC));
            IpSecTransform outTransformS = tx.add(new IpSecTransform.Builder(ctx)
                    .setAuthentication(auth)
                    .buildTransportModeTransform(localAddr, outSpiS));
            Log.i(TAG, "IPsec outbound SA #2 (serverSpiC) created: SPI=" + unsigned(serverSpiC));

            reservation.outSpi = outSpi;
            reservation.outTransform = outTransform;
            reservation.inTransform = inTransform;
            reservation.inTransformS = inTransformS;
            reservation.outSpiS = outSpiS;
            reservation.outTransformS = outTransformS;
            tx.commit();
        }
        Log.i(TAG, "IPsec: 4 SAs built, reservation age=" + reservation.reservationAgeMs() + " ms");
        return reservation;
    }

    /**
     * Builds the two inbound SAs of a refresh (TS 33.203 §7.4) on the
     * reserved SPIs of {@code reservation}, keyed by the registration's IK and
     * algorithm. The outbound SAs are keyed by the P-CSCF's SPIs, which a
     * refresh does not change, so none is built here.
     *
     * On a throw every transform opened here is closed again; the reservation
     * stays with its owner.
     */
    public static void installInbound(Context ctx, InetAddress pcscfAddr, byte[] ik,
            IntegrityAlgorithm integrity, IpsecResult reservation) throws Exception {
        if (integrity == null) {
            throw new IllegalArgumentException("no integrity algorithm");
        }
        if (reservation.inSpi == null || reservation.inSpiS == null) {
            throw new IllegalArgumentException("no inbound SPI reservation");
        }
        if (reservation.inTransform != null || reservation.outSpi != null) {
            throw new IllegalStateException("SAs already built on this reservation");
        }

        /* IpSecAlgorithm keeps its own copy of the key. */
        IpSecAlgorithm auth = integrity.withEspKey(ik, key -> new IpSecAlgorithm(
                ipSecName(integrity), key, IntegrityAlgorithm.TRUNCATION_BITS));

        try (SaTransaction tx = new SaTransaction()) {
            IpSecTransform inTransform = tx.add(new IpSecTransform.Builder(ctx)
                    .setAuthentication(auth)
                    .buildTransportModeTransform(pcscfAddr, reservation.inSpi));
            IpSecTransform inTransformS = tx.add(new IpSecTransform.Builder(ctx)
                    .setAuthentication(auth)
                    .buildTransportModeTransform(pcscfAddr, reservation.inSpiS));
            reservation.inTransform = inTransform;
            reservation.inTransformS = inTransformS;
            tx.commit();
        }
        Log.i(TAG, "IPsec: 2 refresh inbound SAs built: spiC=" + unsigned(reservation.inSpi.getSpi())
                + " spiS=" + unsigned(reservation.inSpiS.getSpi())
                + " reservation age=" + reservation.reservationAgeMs() + " ms");
    }

    private static String unsigned(int spi) {
        return Integer.toUnsignedString(spi);
    }

    private static String ipSecName(IntegrityAlgorithm integrity) {
        switch (integrity) {
            case HMAC_MD5_96:
                return IpSecAlgorithm.AUTH_HMAC_MD5;
            case HMAC_SHA_1_96:
                return IpSecAlgorithm.AUTH_HMAC_SHA1;
        }
        throw new IllegalArgumentException("unmapped " + integrity);
    }

    private IpsecHelper() {}
}
