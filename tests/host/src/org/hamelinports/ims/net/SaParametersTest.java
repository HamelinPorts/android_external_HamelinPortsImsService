package org.hamelinports.ims.net;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public class SaParametersTest {

    /** 0xFFFFFFFF as an int. */
    private static final int SPI_MAX = -1;

    @Test
    public void spiIsReadUnsigned() {
        assertFalse(SaParameters.isValidSpi(0));
        assertFalse(SaParameters.isValidSpi(255));
        assertTrue(SaParameters.isValidSpi(256));
        assertTrue(SaParameters.isValidSpi(Integer.MAX_VALUE));
        assertTrue(SaParameters.isValidSpi(Integer.MIN_VALUE));
        assertTrue(SaParameters.isValidSpi(SPI_MAX));
    }

    @Test
    public void distinctValidSpisPass() {
        SaParameters.validate(1000, 1001, 11111, 11112);
        SaParameters.validate(SPI_MAX, Integer.MIN_VALUE, 256, (int) 0xFFFFFFFEL);
    }

    @Test
    public void invalidServerSpisAreRejected() {
        assertRejected("invalid server SPIs", 0, 1001, 11111, 11112);
        assertRejected("invalid server SPIs", 1000, 255, 11111, 11112);
        assertRejected("invalid server SPIs", 1000, 1000, 11111, 11112);
        assertRejected("invalid server SPIs", SPI_MAX, SPI_MAX, 11111, 11112);
    }

    @Test
    public void invalidUeSpisAreRejected() {
        assertRejected("invalid UE SPIs", 1000, 1001, 1, 11112);
        assertRejected("invalid UE SPIs", 1000, 1001, 11111, 11111);
    }

    @Test
    public void collisionWithTheUeIsRejected() {
        String why = "server SPI collides with the UE's";
        assertRejected(why, 11111, 1001, 11111, 11112);
        assertRejected(why, 11112, 1001, 11111, 11112);
        assertRejected(why, 1000, 11111, 11111, 11112);
        assertRejected(why, 1000, 11112, 11111, 11112);
        assertRejected(why, 1000, SPI_MAX, SPI_MAX, 11112);
    }

    private static void assertRejected(String why, int serverSpiC, int serverSpiS,
            int ueSpiC, int ueSpiS) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> SaParameters.validate(serverSpiC, serverSpiS, ueSpiC, ueSpiS));
        assertEquals(why, e.getMessage());
    }
}
