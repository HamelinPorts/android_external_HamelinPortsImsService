package org.hamelinports.ims.sip;

import android.content.Context;
import android.util.Log;

import org.hamelinports.ims.auth.AkaHelper;
import org.hamelinports.ims.net.EspRoutingFix;
import org.hamelinports.ims.net.IntegrityAlgorithm;
import org.hamelinports.ims.net.IpsecHelper;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Random;

/**
 * AkaProvider implementation that bridges between the native
 * HamelinPortsImsAuthManager and Android's existing AKA + IPsec helpers.
 *
 * Per call cycle (one onAuthChallenge per REGISTER cycle):
 *   1. Run USIM AKA via AkaHelper.runUsimAka — returns RES, CK, IK
 *   2. Install the four TS 33.203 §7.4 IPsec SAs into the kernel
 *      via IpsecHelper.setupTransportMode (keyed by IK)
 *   3. Install the four port-pair kernel xfrm policies via
 *      EspRoutingFix.addXfrmPolicy (referencing the SAs by SPI)
 *   4. Return AkaResult{res, ck, ik} — native uses RES for digest,
 *      CK/IK aren't used downstream but ride home for symmetry.
 *
 * The provider owns the inbound SPI reservation from construction and
 * the SAs built on it for the lifetime of the registration cycle, so the
 * kernel SAs stay installed. close() releases them on stop(), and on a
 * failed SA set-up right away.
 */
public final class HamelinPortsAkaProviderImpl
        implements AkaProvider, AutoCloseable {

    /** Timer F/B (64*T1) lets transactions or a P-CSCF switch using the previous pair finish. */
    public static final long REFRESH_SA_DRAIN_MS = 32_000;

    private static final String TAG = "HamelinPortsIms";

    private final Context  mContext;
    private final int      mSlotId;
    private final SecurityClientOffer mUeSec;
    private final InetAddress mPcscf;
    private final InetAddress mLocalAddr;
    private final String   mLocalIp;
    private IpsecHelper.IpsecResult mIpsec;
    private boolean mRuleAdded;
    private byte[] mRefreshIk;
    private IntegrityAlgorithm mRefreshAlgorithm;
    private IpsecHelper.IpsecResult mPendingRefresh;
    private SecurityClientOffer mPendingRefreshOffer;
    private IpsecHelper.IpsecResult mActiveRefresh;
    /** Offer of the newest refresh pair the network accepted; null before the first. */
    private SecurityClientOffer mActiveRefreshOffer;
    private final List<RetiringRefresh> mRetiringRefreshes = new ArrayList<>();
    private int mLastRefreshPortC;
    private boolean mClosed;

    private static final class RetiringRefresh {
        final IpsecHelper.IpsecResult pair;
        final long notBeforeMs;

        RetiringRefresh(IpsecHelper.IpsecResult pair, long notBeforeMs) {
            this.pair = pair;
            this.notBeforeMs = notBeforeMs;
        }
    }

    /** P-CSCF Security-Server ports of the installed xfrm policies; 0 until installed. */
    private int mPolicyPcscfPortC;
    private int mPolicyPcscfPortS;

    public HamelinPortsAkaProviderImpl(Context ctx,
                                  int slotId,
                                  SecurityClientOffer ueSec,
                                  InetAddress pcscf,
                                  InetAddress localAddr,
                                  String localIp,
                                  IpsecHelper.IpsecResult reserved) {
        mContext   = ctx;
        mSlotId    = slotId;
        mUeSec     = ueSec;
        mPcscf     = pcscf;
        mLocalAddr = localAddr;
        mLocalIp   = localIp;
        mIpsec     = reserved;
    }

    @Override
    public synchronized AkaResult onAuthChallenge(byte[] rand, byte[] autn,
                                     long serverSpiC, long serverSpiS,
                                     int  serverPortC, int serverPortS,
                                     String alg) {
        if (mClosed || mRefreshIk != null) return null;
        final IpsecHelper.IpsecResult reservation = mIpsec;
        if (reservation == null) {
            Log.e(TAG, "AKA: no inbound SPI reservation");
            return null;
        }
        IntegrityAlgorithm integrity = IntegrityAlgorithm.fromSecAgreeName(alg);
        if (integrity == null) {
            Log.e(TAG, "AKA: unsupported Security-Server algorithm");
            return null;
        }
        AkaHelper.Challenge ch = new AkaHelper.Challenge();
        ch.rand  = rand;
        ch.autn  = autn;
        ch.spiC  = (int) serverSpiC;
        ch.spiS  = (int) serverSpiS;
        ch.portC = serverPortC;
        ch.portS = serverPortS;
        ch.alg   = alg;

        AkaHelper.AkaResult aka = AkaHelper.runUsimAka(mContext, ch);
        if (aka == null) {
            Log.e(TAG, "AKA: USIM rejected challenge or returned AUTS");
            return null;
        }

        try {
            // Install kernel SAs (these hold the keys; lifetime tied to
            // the IpsecResult). Must stay alive across the entire
            // registration session — close() releases them on stop().
            IpsecHelper.setupTransportMode(
                    mContext, mLocalAddr, mPcscf,
                    (int) serverSpiS, (int) serverSpiC,
                    mUeSec.spiC, mUeSec.spiS, aka.ik, integrity, reservation);

            // Install kernel-wide port-pair xfrm policies (selectors
            // that reference the SAs by SPI — this is what makes the
            // kernel ESP-wrap reSIProcate's plain TCP traffic).
            String pcscfStr = stripScope(mPcscf.getHostAddress());
            /* Recorded before each install, so close() also undoes a partial one. */
            mRuleAdded = true;
            EspRoutingFix.addRule(mLocalIp);
            mPolicyPcscfPortC = serverPortC;
            mPolicyPcscfPortS = serverPortS;
            EspRoutingFix.addXfrmPolicy(mSlotId, mLocalIp, pcscfStr,
                    mUeSec.portC, mUeSec.portS,
                    serverPortC, serverPortS,
                    (int) serverSpiC, (int) serverSpiS);

            mRefreshIk = aka.ik.clone();
            mRefreshAlgorithm = integrity;
            return new AkaResult(aka.res, aka.ck, aka.ik);
        } catch (Exception e) {
            /* Exception class only: its text may carry addresses. */
            Log.e(TAG, "IPSEC_SETUP outcome=FAILED reservation_age_ms="
                    + reservation.reservationAgeMs() + " error=" + e.getClass().getSimpleName());
            close();
            return null;
        }
    }

    public String localIp() { return mLocalIp; }

    public synchronized SecurityClientOffer beginRefresh(Random random) throws Exception {
        if (mRefreshIk == null) throw new IllegalStateException("IPSEC_REFRESH_WITHOUT_SA");
        abandonRefresh();
        IpsecHelper.IpsecResult reservation = IpsecHelper.reserveInbound(mContext, mLocalAddr, mUeSec);
        boolean keep = false;
        try {
            SecurityClientOffer offer = mUeSec.forReRegistration(random, reservation.inSpi.getSpi(),
                    reservation.inSpiS.getSpi(), mLastRefreshPortC);
            mPendingRefresh = reservation;
            mPendingRefreshOffer = offer;
            mLastRefreshPortC = offer.portC;
            keep = true;
            return offer;
        } finally {
            if (!keep) reservation.close();
        }
    }

    /** Returns the number of early retirements, or -1 if the new pair could not be installed. */
    public synchronized int switchToRefresh(long nowMs) {
        IpsecHelper.IpsecResult pending = mPendingRefresh;
        SecurityClientOffer offer = mPendingRefreshOffer;
        if (pending == null) return -1;
        mPendingRefresh = null;
        mPendingRefreshOffer = null;
        try {
            IpsecHelper.installInbound(mContext, mPcscf, mRefreshIk, mRefreshAlgorithm, pending);
        } catch (Exception e) {
            pending.close();
            return -1;
        }
        if (mActiveRefresh != null) {
            mRetiringRefreshes.add(new RetiringRefresh(mActiveRefresh, nowMs + REFRESH_SA_DRAIN_MS));
        }
        mActiveRefresh = pending;
        mActiveRefreshOffer = offer;
        // The P-CSCF uses the AKA, newest or previous pair, so close older pairs to avoid exhausting the per-UID IPsec quota.
        int retired = 0;
        while (mRetiringRefreshes.size() > 1) {
            mRetiringRefreshes.remove(0).pair.close();
            retired++;
        }
        return retired;
    }

    public synchronized boolean abandonRefresh() {
        if (mPendingRefresh == null) return false;
        mPendingRefresh.close();
        mPendingRefresh = null;
        mPendingRefreshOffer = null;
        return true;
    }

    /**
     * The Security-Client offer of the SAs in use: the newest refresh pair the
     * network accepted, else the registration's.
     */
    public synchronized SecurityClientOffer currentOffer() {
        return mActiveRefreshOffer != null ? mActiveRefreshOffer : mUeSec;
    }

    public synchronized int retireRefreshSas(long nowMs, boolean callActive) {
        if (callActive) return 0;
        int retired = 0;
        for (Iterator<RetiringRefresh> it = mRetiringRefreshes.iterator(); it.hasNext();) {
            RetiringRefresh refresh = it.next();
            if (nowMs >= refresh.notBeforeMs) {
                refresh.pair.close();
                it.remove();
                retired++;
            }
        }
        return retired;
    }

    public synchronized long nextRefreshRetireAtMs() {
        long earliest = -1;
        for (RetiringRefresh refresh : mRetiringRefreshes) {
            if (earliest < 0 || earliest > refresh.notBeforeMs) earliest = refresh.notBeforeMs;
        }
        return earliest;
    }

    /** The retained refresh IK itself, not a copy, so a host test can verify that close() wipes it. */
    synchronized byte[] retainedRefreshIk() {
        return mRefreshIk;
    }

    @Override
    public void close() {
        close(true);
    }

    public synchronized void close(boolean removeRoutingRule) {
        if (mClosed) return;
        mClosed = true;
        if (mRefreshIk != null) {
            Arrays.fill(mRefreshIk, (byte) 0);
            mRefreshIk = null;
        }
        mRefreshAlgorithm = null;
        abandonRefresh();
        if (mActiveRefresh != null) {
            mActiveRefresh.close();
            mActiveRefresh = null;
        }
        mActiveRefreshOffer = null;
        for (RetiringRefresh refresh : mRetiringRefreshes) refresh.pair.close();
        mRetiringRefreshes.clear();
        if (mIpsec != null) {
            mIpsec.close();
            mIpsec = null;
        }
        if (mRuleAdded) {
            /* A newer provider on the same address still needs the rule. */
            if (removeRoutingRule) EspRoutingFix.removeRule(mLocalIp);
            mRuleAdded = false;
        }
        /* Tear down the four kernel xfrm policies installed at AKA time.
         * Without this, the per-cycle random (uePortC, uePortS) selectors
         * accumulate one stale quartet per REGISTER cycle (next cycle's
         * del-then-add only matches its own ports). */
        if (mPolicyPcscfPortC != 0) {
            EspRoutingFix.removeXfrmPolicy(mSlotId, mLocalIp,
                    stripScope(mPcscf.getHostAddress()),
                    mUeSec.portC, mUeSec.portS, mPolicyPcscfPortC, mPolicyPcscfPortS);
            mPolicyPcscfPortC = 0;
            mPolicyPcscfPortS = 0;
        }
    }

    private static String stripScope(String ip) {
        int i = ip.indexOf('%');
        return i > 0 ? ip.substring(0, i) : ip;
    }
}
