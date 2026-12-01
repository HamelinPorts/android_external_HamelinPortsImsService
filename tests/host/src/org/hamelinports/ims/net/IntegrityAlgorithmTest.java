package org.hamelinports.ims.net;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

import java.util.concurrent.atomic.AtomicReference;

@RunWith(JUnit4.class)
public class IntegrityAlgorithmTest {

    private static byte[] ik() {
        byte[] ik = new byte[16];
        for (int i = 0; i < ik.length; i++) ik[i] = (byte) (0xa0 + i);
        return ik;
    }

    @Test
    public void namesMapToAlgorithms() {
        assertEquals(IntegrityAlgorithm.HMAC_MD5_96,
                IntegrityAlgorithm.fromSecAgreeName("hmac-md5-96"));
        assertEquals(IntegrityAlgorithm.HMAC_SHA_1_96,
                IntegrityAlgorithm.fromSecAgreeName("HMAC-SHA-1-96"));
        assertNull(IntegrityAlgorithm.fromSecAgreeName("hmac-sha-256-128"));
        assertNull(IntegrityAlgorithm.fromSecAgreeName(""));
        assertNull(IntegrityAlgorithm.fromSecAgreeName(null));
    }

    /** TS 33.203 Annex I: HMAC-MD5-96 keys ESP with IK unchanged. */
    @Test
    public void md5KeyIsIk() {
        byte[] ik = ik();
        byte[] key = IntegrityAlgorithm.HMAC_MD5_96.withEspKey(ik, byte[]::clone);
        assertArrayEquals(ik, key);
        assertEquals(128, key.length * 8);
        assertArrayEquals("IK is not modified", ik(), ik);
    }

    /** TS 33.203 Annex I: HMAC-SHA-1-96 keys ESP with IK followed by 32 zero bits. */
    @Test
    public void sha1KeyIsIkPaddedWithZeros() {
        byte[] ik = ik();
        byte[] key = IntegrityAlgorithm.HMAC_SHA_1_96.withEspKey(ik, byte[]::clone);
        byte[] want = new byte[20];
        System.arraycopy(ik, 0, want, 0, 16);
        assertArrayEquals(want, key);
        assertEquals(160, key.length * 8);
        assertArrayEquals("IK is not modified", ik(), ik);
    }

    @Test
    public void keyIsZeroedAfterUse() {
        for (IntegrityAlgorithm alg : IntegrityAlgorithm.values()) {
            byte[] ik = ik();
            AtomicReference<byte[]> seen = new AtomicReference<>();
            String result = alg.withEspKey(ik, key -> {
                seen.set(key);
                assertNotEquals("key is set during use", 0, key[0]);
                return "built";
            });
            assertEquals("built", result);
            assertArrayEquals(alg + " key zeroed", new byte[alg.keyBits / 8], seen.get());
            assertArrayEquals("IK is not modified", ik(), ik);
        }
    }

    @Test
    public void keyIsZeroedWhenUseThrows() {
        for (IntegrityAlgorithm alg : IntegrityAlgorithm.values()) {
            byte[] ik = ik();
            AtomicReference<byte[]> seen = new AtomicReference<>();
            IllegalStateException thrown = assertThrows(IllegalStateException.class,
                    () -> alg.withEspKey(ik, key -> {
                        seen.set(key);
                        throw new IllegalStateException("build failed");
                    }));
            assertEquals("build failed", thrown.getMessage());
            assertArrayEquals(alg + " key zeroed", new byte[alg.keyBits / 8], seen.get());
            assertArrayEquals("IK is not modified", ik(), ik);
        }
    }

    @Test
    public void ikMustBe128Bits() {
        assertThrows(IllegalArgumentException.class,
                () -> IntegrityAlgorithm.HMAC_SHA_1_96.withEspKey(new byte[15], k -> k));
        assertThrows(IllegalArgumentException.class,
                () -> IntegrityAlgorithm.HMAC_MD5_96.withEspKey(new byte[20], k -> k));
        assertThrows(IllegalArgumentException.class,
                () -> IntegrityAlgorithm.HMAC_MD5_96.withEspKey(null, k -> k));
    }
}
