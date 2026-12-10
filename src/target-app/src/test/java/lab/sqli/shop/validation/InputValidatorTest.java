package lab.sqli.shop.validation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

/** Unit tests for the allow-list validation of the secure build (no database needed). */
class InputValidatorTest {

    @Test
    void acceptsNumericIds() {
        assertEquals(42L, InputValidator.id(" 42 "));
    }

    @Test
    void rejectsInjectedIds() {
        assertThrows(ValidationException.class, () -> InputValidator.id("1 OR 1=1"));
        assertThrows(ValidationException.class, () -> InputValidator.id("1;SELECT pg_sleep(5)"));
        assertThrows(ValidationException.class, () -> InputValidator.id("-1"));
    }

    @Test
    void sortOnlyFromAllowList() {
        assertEquals("price DESC, id ASC", InputValidator.sortClause("PRICE_DESC"));
        assertEquals("id ASC", InputValidator.sortClause(null));
        assertThrows(ValidationException.class, () -> InputValidator.sortClause("(SELECT 1)"));
        assertThrows(ValidationException.class, () -> InputValidator.sortClause("name; DROP TABLE users"));
    }

    @Test
    void legitimateApostropheNamesAreAllowed() {
        // Benign input that a naive quote filter would block.
        assertEquals("Seán O'Brien", InputValidator.authorName("Seán O'Brien"));
    }

    @Test
    void authorRejectsSqlSyntax() {
        assertThrows(ValidationException.class, () -> InputValidator.authorName("x' OR '1'='1' --"));
    }

    @Test
    void likeWildcardsAreEscaped() {
        assertEquals("50\\% off\\_x", InputValidator.escapeLike("50% off_x"));
    }

    @Test
    void passwordAllowsAnyCharacters() {
        assertEquals("p@ss'word;--", InputValidator.password("p@ss'word;--"));
        assertThrows(ValidationException.class, () -> InputValidator.password(""));
    }
}
