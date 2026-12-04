package org.hamelinports.ims.sip;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.JUnit4;

@RunWith(JUnit4.class)
public class SipUserAgentTest {

    @Test
    public void unsetPropertyGivesTheNeutralDefault() {
        /* SystemProperties.get returns "" for an unset property. */
        assertEquals(SipUserAgent.DEFAULT, SipUserAgent.fromProperty(""));
        assertEquals(SipUserAgent.DEFAULT, SipUserAgent.fromProperty(null));
        assertEquals("HamelinPortsIms/1.0", SipUserAgent.DEFAULT);
    }

    @Test
    public void defaultNamesNoDeviceOrVendor() {
        String ua = SipUserAgent.DEFAULT.toLowerCase(java.util.Locale.ROOT);
        for (String name : new String[] {"sm-", "samsung", "galaxy", "a515", "x205", "unisoc"}) {
            assertFalse(name, ua.contains(name));
        }
    }

    @Test
    public void setPropertyIsUsedVerbatim() {
        assertEquals("SM-A515F-WI1 Samsung IMS 6.0",
                SipUserAgent.fromProperty("SM-A515F-WI1 Samsung IMS 6.0"));
        assertEquals("Vendor/2 (comment; x)", SipUserAgent.fromProperty("Vendor/2 (comment; x)"));
    }

    @Test
    public void surroundingBlanksAreDropped() {
        assertEquals("Phone/1", SipUserAgent.fromProperty("  Phone/1\t"));
        assertEquals(SipUserAgent.DEFAULT, SipUserAgent.fromProperty("   "));
    }

    @Test
    public void headerBreakingOrNonAsciiValuesFallBackToTheDefault() {
        for (String bad : new String[] {
                "Phone/1\r\nVia: injected", "Phone\n1", "Phone\u00001", "Phone\u007f",
                "Teléfono/1", "Phone€"}) {
            assertEquals(bad, SipUserAgent.DEFAULT, SipUserAgent.fromProperty(bad));
        }
    }

    @Test
    public void lengthIsBoundedByASystemPropertyValue() {
        String max = "U".repeat(SipUserAgent.MAX_LENGTH);
        assertEquals(max, SipUserAgent.fromProperty(max));
        assertEquals(SipUserAgent.DEFAULT, SipUserAgent.fromProperty(max + "U"));
    }
}
