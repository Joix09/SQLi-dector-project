package lab.sqli.shop.detector;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.BufferedReader;
import java.io.StringReader;
import java.util.List;

import org.junit.jupiter.api.Test;

class RuleSetTest {

    @Test
    void v1HasEightDocumentedRules() {
        RuleSet v1 = RuleSet.load("v1");
        assertEquals("v1", v1.version());
        assertEquals(List.of("R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8"),
                v1.rules().stream().map(Rule::id).toList());
        for (Rule r : v1.rules()) {
            assertFalse(r.attackClass().isBlank(), r.id() + " needs an attack class");
            assertFalse(r.description().isBlank(), r.id() + " needs a description");
            assertFalse(r.reference().isBlank(), r.id() + " needs a reference");
        }
    }

    @Test
    void unknownVersionFails() {
        assertThrows(IllegalArgumentException.class, () -> RuleSet.load("v999"));
        assertThrows(IllegalArgumentException.class, () -> RuleSet.load("../etc/passwd"));
    }

    @Test
    void rejectsBrokenFiles() {
        assertThrows(IllegalArgumentException.class,
                () -> RuleSet.parse("t", new BufferedReader(new StringReader("R1\tonly-two-columns\n"))));
        assertThrows(IllegalArgumentException.class,
                () -> RuleSet.parse("t", new BufferedReader(new StringReader("R1\tc\t(unclosed\td\tr\n"))));
        assertThrows(IllegalArgumentException.class,
                () -> RuleSet.parse("t", new BufferedReader(new StringReader("R1\tc\ta\td\tr\nR1\tc\tb\td\tr\n"))));
    }
}
