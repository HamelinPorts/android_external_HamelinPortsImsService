package org.hamelinports.ims;

import android.net.Network;
import java.io.IOException;
import java.net.BindException;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;

/** Per-call reservation. ImsMedia keys RTCP by its actual local port minus one. */
final class AudioSocketPair {
    static final int MAX_ATTEMPTS = 32;
    final DatagramSocket rtp;
    final DatagramSocket rtcp;

    interface Binder { void bind(DatagramSocket socket) throws IOException; }
    interface Factory { DatagramSocket open(InetAddress address, int port) throws IOException; }

    private AudioSocketPair(DatagramSocket rtp, DatagramSocket rtcp) {
        this.rtp = rtp;
        this.rtcp = rtcp;
    }

    static AudioSocketPair allocate(Network network, InetAddress address) throws IOException {
        if (network == null || address == null) throw new IOException("AUDIO_NETWORK_UNAVAILABLE");
        return allocate(address, network::bindSocket,
                (a, p) -> new DatagramSocket(new InetSocketAddress(a, p)));
    }

    // Injectable socket operations let host controls exercise collisions without an IMS PDN.
    static AudioSocketPair allocate(InetAddress address, Binder binder, Factory factory)
            throws IOException {
        for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
            DatagramSocket rtp = null;
            DatagramSocket rtcp = null;
            boolean transferred = false;
            try {
                rtp = factory.open(address, 0);
                int port = rtp.getLocalPort();
                // RFC 3550's even/odd convention, as well as ImsMedia's adjacency contract.
                if ((port & 1) != 0 || port < 1024 || port == 65535) continue;
                try {
                    rtcp = factory.open(address, port + 1);
                } catch (BindException collision) {
                    continue;
                }
                if (rtcp.getLocalPort() != port + 1) throw new IOException("AUDIO_PAIR_INVALID");
                binder.bind(rtp);
                binder.bind(rtcp);
                AudioSocketPair pair = new AudioSocketPair(rtp, rtcp);
                transferred = true;
                return pair;
            } finally {
                if (!transferred) {
                    if (rtcp != null) rtcp.close();
                    if (rtp != null) rtp.close();
                }
            }
        }
        throw new IOException("AUDIO_PAIR_EXHAUSTED");
    }
}
