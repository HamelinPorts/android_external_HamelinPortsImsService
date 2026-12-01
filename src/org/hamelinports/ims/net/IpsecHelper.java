package org.hamelinports.ims.net;

import android.content.Context;
import android.net.IpSecAlgorithm;
import android.net.IpSecManager;
import android.net.IpSecTransform;
import android.util.Log;
import java.net.InetAddress;
import java.util.Arrays;
import org.hamelinports.ims.sip.SecurityClientOffer;

/** Owned reservations and transactional construction of the four IMS SAs. */
public final class IpsecHelper {
    private static final String TAG = "HamelinPortsIms";
    public static class IpsecResult implements AutoCloseable {
        public IpSecTransform outTransform, outTransformS, inTransform, inTransformS;
        public IpSecManager.SecurityParameterIndex outSpi, outSpiS, inSpi, inSpiS;
        private boolean closed;
        @Override public synchronized void close() {
            if (closed) return;
            closed=true;
            // One failure must never skip the remaining resources. No exception text/values.
            for (AutoCloseable resource : new AutoCloseable[]{outTransform,outTransformS,inTransform,inTransformS,outSpi,outSpiS,inSpi,inSpiS}) {
                if(resource!=null)try { resource.close(); } catch(Exception e) { Log.w(TAG,"IPSEC_CLEANUP outcome=RESOURCE_CLOSE_FAILED"); }
            }
        }
    }
    public static IpsecResult reserveInbound(Context ctx, InetAddress local, SecurityClientOffer previous) throws Exception {
        IpSecManager ism=ctx.getSystemService(IpSecManager.class);
        for(int attempt=0;attempt<8;++attempt) {
            IpsecResult result=new IpsecResult();boolean keep=false;
            try {
                result.inSpi=ism.allocateSecurityParameterIndex(local);
                result.inSpiS=ism.allocateSecurityParameterIndex(local);
                int c=result.inSpi.getSpi(),s=result.inSpiS.getSpi();
                if(c==s || !validSpi(c) || !validSpi(s) || (previous!=null && (previous.usesSpi(c)||previous.usesSpi(s))))continue;
                keep=true;return result;
            } finally { if(!keep)result.close(); }
        }
        throw new IllegalStateException("IPSEC_RESERVATION_EXHAUSTED");
    }
    private static boolean validSpi(int spi) { return Integer.toUnsignedLong(spi)>=256; }
    public static IpsecResult setupTransportMode(Context ctx,InetAddress local,InetAddress peer,
            int serverSpiS,int serverSpiC,int ueSpiC,int ueSpiS,byte[] ik,
            IntegrityAlgorithm integrity,IpsecResult result) throws Exception {
        boolean committed=false;
        try {
            if(!validSpi(serverSpiC)||!validSpi(serverSpiS)||serverSpiC==serverSpiS
                    || serverSpiC==ueSpiC || serverSpiC==ueSpiS || serverSpiS==ueSpiC || serverSpiS==ueSpiS)
                throw new IllegalArgumentException("IPSEC_SERVER_SPI_INVALID");
            if(result.inSpi==null || result.inSpiS==null || result.inSpi.getSpi()!=ueSpiC || result.inSpiS.getSpi()!=ueSpiS)
                throw new IllegalArgumentException("IPSEC_RESERVATION_MISMATCH");
            IpSecAlgorithm auth = authentication(ik, integrity);
            IpSecManager ism=ctx.getSystemService(IpSecManager.class);
            result.outSpi=ism.allocateSecurityParameterIndex(peer,serverSpiS);
            result.outTransform=new IpSecTransform.Builder(ctx).setAuthentication(auth).buildTransportModeTransform(local,result.outSpi);
            buildInbound(ctx, peer, auth, result);
            result.outSpiS=ism.allocateSecurityParameterIndex(peer,serverSpiC);
            result.outTransformS=new IpSecTransform.Builder(ctx).setAuthentication(auth).buildTransportModeTransform(local,result.outSpiS);
            committed=true;Log.i(TAG,"IPSEC_SETUP outcome=COMPLETE sa_count=4");return result;
        } finally {if(!committed)result.close();}
    }

    public static void installInbound(Context ctx, InetAddress peer, byte[] ik,
            IntegrityAlgorithm integrity, IpsecResult reservation) throws Exception {
        boolean committed = false;
        try {
            buildInbound(ctx, peer, authentication(ik, integrity), reservation);
            Log.i(TAG, "IPSEC_SETUP outcome=COMPLETE sa_count=2");
            committed = true;
        } finally {
            if (!committed) reservation.close();
        }
    }

    private static void buildInbound(Context ctx, InetAddress peer, IpSecAlgorithm auth,
            IpsecResult result) throws Exception {
        result.inTransform = new IpSecTransform.Builder(ctx).setAuthentication(auth)
                .buildTransportModeTransform(peer, result.inSpi);
        result.inTransformS = new IpSecTransform.Builder(ctx).setAuthentication(auth)
                .buildTransportModeTransform(peer, result.inSpiS);
    }

    private static IpSecAlgorithm authentication(byte[] ik, IntegrityAlgorithm integrity) {
        if (integrity == null) throw new IllegalArgumentException("IPSEC_ALGORITHM_UNSUPPORTED");
        byte[] key = integrity.espKey(ik);
        try {
            return new IpSecAlgorithm(ipSecName(integrity), key,
                    IntegrityAlgorithm.TRUNCATION_BITS);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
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
