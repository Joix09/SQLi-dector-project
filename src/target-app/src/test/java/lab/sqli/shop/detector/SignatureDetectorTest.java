package lab.sqli.shop.detector;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

/**
 * Unit tests for rule set v1 with known malicious and benign inputs (paper, Section 2.4).
 * Known gaps and known false positives are tested explicitly, so that the tuning from v1 to v2
 * can be reported (they are expected to change in later rule set versions).
 */
class SignatureDetectorTest {

    private final SignatureDetector detector = new SignatureDetector(RuleSet.load("v1"));

    private Set<String> rules(String input) {
        return detector.inspect("param:test", input).stream().map(Detection::ruleId).collect(Collectors.toSet());
    }

    private void assertDetectedBy(String rule, String... inputs) {
        for (String in : inputs) {
            Set<String> hits = rules(in);
            assertTrue(hits.contains(rule), "expected " + rule + " to match [" + in + "] but got " + hits);
        }
    }

    private void assertClean(String... inputs) {
        for (String in : inputs) {
            Set<String> hits = rules(in);
            assertTrue(hits.isEmpty(), "expected no match for [" + in + "] but got " + hits);
        }
    }

    // ---------- one test per attack class ----------

    @Test
    void r1Tautology() {
        assertDetectedBy("R1", "admin' or '1'='1", "x' OR 'a'='a", "' or 1=1", "abc' AND 'x'='x");
    }

    @Test
    void r2CommentInjection() {
        assertDetectedBy("R2", "admin' --", "admin'--", "admin'#", "x\" -- ");
    }

    @Test
    void r3UnionQuery() {
        assertDetectedBy("R3",
                "-1 union select null,null,null,null,null",
                "1 UNION ALL SELECT card_number,card_holder,expiry,NULL,NULL FROM payment_cards");
    }

    @Test
    void r4StackedQueries() {
        assertDetectedBy("R4", "1; drop table users", "1;SELECT pg_sleep(5)--", "x'; update users set role='admin'");
    }

    @Test
    void r5TimeBased() {
        assertDetectedBy("R5", "1 and pg_sleep(5) is null", "1' and sleep(5)--", "1; waitfor delay '0:0:5'");
    }

    @Test
    void r6ErrorBased() {
        assertDetectedBy("R6", "1 and 1=cast(version() as int)", "1 and extractvalue(1,concat(0x7e,version()))",
                "1 AND 7823=CAST((CHR(113)||CHR(107))||(SELECT 1)::text AS NUMERIC)");
    }

    @Test
    void r7BooleanBased() {
        assertDetectedBy("R7", "1 and 4567=4567", "1 AND 4567=4568", "1) and 4567=4567 and (7890=7890", "1 or 2>1");
    }

    @Test
    void r8SchemaEnumeration() {
        assertDetectedBy("R8", "1 union select table_name,null,null,null,null from information_schema.tables",
                "select tablename from pg_tables", "pg_catalog.pg_user");
    }

    // ---------- evasion that normalization handles ----------

    @Test
    void evasionCaughtAfterNormalization() {
        assertDetectedBy("R3", "1/**/union/**/select/**/null");          // space2comment
        assertDetectedBy("R3", "1 UnIoN SeLeCt null");                    // randomcase
        assertDetectedBy("R3", "1 /*!50000union*/ select null");          // MySQL version comment
        assertDetectedBy("R1", "%27%20or%20%271%27%3D%271");              // double URL encoding
        assertDetectedBy("R3", "1\tunion\nselect\r\nnull");               // whitespace manipulation
    }

    // ---------- benign input that must NOT be flagged ----------

    @Test
    void benignInputIsClean() {
        assertClean(
                "lamp", "Desk lamp", "1", "42", "price", "price_desc",
                "Seán O'Brien", "O'Brien", "Rock 'n' roll",
                "select a size", "drop shipping", "1-2 days", "European Union",
                "john.doe+shop@example.com", "50% off", "100% cotton",
                "It's great -- really", "C# for beginners", "AND/OR logic book",
                "Desk lamp; floor lamp", "price < 50 and > 10", "5 = five",
                "Great keyboard -- loud but satisfying.",
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36");
    }

    // ---------- documented limits of v1 (tuning targets for v2) ----------

    @Test
    void knownFalsePositiveOfV1() {
        // Legitimate review text with a semicolon followed by an SQL keyword. Expected to be flagged
        // by R4 in v1 (hypothesis H2 in the paper). If v2 fixes this, move it to benignInputIsClean.
        assertEquals(Set.of("R4"), rules("Great lamp; select the bigger one if you can"));
    }

    @Test
    void knownGapsOfV1() {
        // Payloads that v1 does NOT catch. If a later rule set catches them, move them up.
        assertClean(
                "1 and 5 not between 0 and 4",       // sqlmap tamper 'between' (no = < > operator)
                "1 and 1234=(select 1234)",          // boolean probe with a sub-query on the right side
                "un/**/ion select null",             // keyword fragmentation with comments
                "1 or true",                         // boolean literal instead of a comparison
                "x') or ('1'='1");                   // tautology after a closing parenthesis (login password -> md5('...'))
    }

    // ---------- several inputs, several locations ----------

    @Test
    void inspectAllReportsEveryLocation() {
        Map<String, List<String>> inputs = new LinkedHashMap<>();
        inputs.put("param:username", List.of("admin' --"));
        inputs.put("param:password", List.of("x"));
        inputs.put("header:User-Agent", List.of("1 union select null"));
        List<Detection> hits = detector.inspectAll(inputs);
        assertEquals(Set.of("param:username", "header:User-Agent"),
                hits.stream().map(Detection::location).collect(Collectors.toSet()));
    }
}
