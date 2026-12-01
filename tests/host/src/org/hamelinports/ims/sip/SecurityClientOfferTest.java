package org.hamelinports.ims.sip;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.Random;

@RunWith(JUnit4.class)
public class SecurityClientOfferTest {

    /** Returns the queued values from nextInt(bound), then falls back to a seeded Random. */
    private static final class ScriptedRandom extends Random {
        private final Deque<Integer> mValues = new ArrayDeque<>();

        ScriptedRandom(Integer... values) {
            super(7);
            mValues.addAll(Arrays.asList(values));
        }

        @Override
        public int nextInt(int bound) {
            Integer v = mValues.poll();
            return v != null ? v : super.nextInt(bound);
        }
    }

    private static void assertInRange(SecurityClientOffer o) {
        assertTrue("spi-c " + o.spiC, o.spiC >= 10000 && o.spiC < 60000);
        assertEquals(o.spiC + 1, o.spiS);
        assertTrue("port-c " + o.portC, o.portC >= 7101 && o.portC <= 8899);
        assertEquals("port-c odd", 1, o.portC % 2);
    }

    @Test
    public void headerValueIsTheRegistrationOffer() {
        SecurityClientOffer o = new SecurityClientOffer(12345, 12346, 7101, 7100);
        String common = "ipsec-3gpp;prot=esp;mod=trans;spi-c=12345;spi-s=12346;port-c=7101;port-s=7100";
        assertEquals(common + ";alg=hmac-md5-96;ealg=null, " + common + ";alg=hmac-sha-1-96;ealg=null",
                o.headerValue());
    }

    @Test
    public void initialOfferPairsSpisAndPorts() {
        Random r = new Random(1);
        for (int i = 0; i < 10_000; i++) {
            SecurityClientOffer o = SecurityClientOffer.initial(r);
            assertInRange(o);
            assertEquals(o.portC - 1, o.portS);
        }
        SecurityClientOffer edge = SecurityClientOffer.initial(new ScriptedRandom(0, 0));
        assertEquals(10000, edge.spiC);
        assertEquals(7101, edge.portC);
        assertEquals(7100, edge.portS);
        SecurityClientOffer top = SecurityClientOffer.initial(new ScriptedRandom(49999, 899));
        assertEquals(59999, top.spiC);
        assertEquals(8899, top.portC);
    }

    @Test
    public void reRegistrationUsesReservedSpisAndSkipsBothPorts() {
        SecurityClientOffer current = new SecurityClientOffer(20000, 20001, 7301, 7300);
        SecurityClientOffer next = current.forReRegistration(
                new ScriptedRandom(100, 0, 899), Integer.MIN_VALUE, -1, 7101);
        assertEquals(Integer.MIN_VALUE, next.spiC);
        assertEquals(-1, next.spiS);
        assertNotEquals(current.portC, next.portC);
        assertNotEquals(7101, next.portC);
        assertEquals(8899, next.portC);
        assertEquals(current.portS, next.portS);
        assertTrue(next.headerValue().contains(
                ";spi-c=2147483648;spi-s=4294967295;port-c=8899;port-s=7300;"));
    }

    @Test
    public void reRegistrationRejectsInvalidOrCollidingSpis() {
        SecurityClientOffer current = new SecurityClientOffer(20000, 20001, 7301, 7300);
        for (int[] pair : new int[][] {
                {255, 256}, {256, 0}, {30000, 30000},
                {20000, 30000}, {20001, 30000}, {30000, 20000}, {30000, 20001}}) {
            try {
                current.forReRegistration(new Random(1), pair[0], pair[1], 0);
                fail("expected invalid SPI");
            } catch (IllegalArgumentException e) {
                assertEquals("SECURITY_SPI_INVALID", e.getMessage());
            }
        }
    }

    @Test
    public void reRegistrationBoundsPortSelection() {
        SecurityClientOffer current = new SecurityClientOffer(20000, 20001, 7301, 7300);
        int[] draws = {0};
        Random colliding = new Random() {
            @Override
            public int nextInt(int bound) {
                assertEquals(SecurityClientOffer.PORT_PAIRS, bound);
                assertTrue(++draws[0] <= 64);
                return draws[0] % 2 == 0 ? 100 : 0;
            }
        };
        try {
            current.forReRegistration(colliding, 30000, 30001, 7101);
            fail("expected port selection exhaustion");
        } catch (IllegalStateException e) {
            assertEquals("SECURITY_PORT_SELECTION_EXHAUSTED", e.getMessage());
            assertEquals(64, draws[0]);
        }
    }
}
