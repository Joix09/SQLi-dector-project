package lab.sqli.shop.detector;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class NormalizerTest {

    @Test
    void lowerCasesAndCollapsesWhitespace() {
        assertEquals("union select 1", Normalizer.normalize("  UNION \t\n  SeLeCt   1 "));
    }

    @Test
    void decodesDoubleUrlEncoding() {
        // %2527 arrives at the app as "%27" after the servlet has decoded once; we decode the rest.
        assertEquals("' or '1'='1", Normalizer.normalize("%27%20or%20%271%27%3D%271"));
        assertEquals("'", Normalizer.normalize("%2527"));
    }

    @Test
    void replacesInlineCommentsWithSpace() {
        assertEquals("1 union select null", Normalizer.normalize("1/**/UNION/**/SELECT/**/NULL"));
        assertEquals("1 union select 2", Normalizer.normalize("1/*abc*/union/* x */select/**/2"));
    }

    @Test
    void keepsContentOfMysqlVersionComments() {
        assertEquals("1 union select null", Normalizer.normalize("1 /*!50000UNION*/ SELECT null"));
    }

    @Test
    void replacesControlCharacters() {
        assertEquals("a b", Normalizer.normalize("a\u0000b"));
    }

    @Test
    void leavesMalformedPercentAlone() {
        assertEquals("50% off", Normalizer.normalize("50% off"));
        assertEquals("100%", Normalizer.normalize("100%"));
    }

    @Test
    void keepsPlusSign() {
        assertEquals("john+shop@example.com", Normalizer.normalize("john+shop@example.com"));
    }

    @Test
    void handlesNullAndEmpty() {
        assertEquals("", Normalizer.normalize(null));
        assertEquals("", Normalizer.normalize(""));
    }
}
