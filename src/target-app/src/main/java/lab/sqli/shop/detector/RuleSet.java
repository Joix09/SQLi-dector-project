package lab.sqli.shop.detector;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * A versioned set of signatures, loaded from {@code /detector/rules-<version>.tsv} on the classpath.
 *
 * File format: one rule per line, five TAB-separated columns
 *   id  attack_class  regex  description  reference
 * Empty lines and lines starting with '#' are ignored. Regexes are written exactly as Java regex
 * (no extra escaping) and are matched case-insensitively against the normalized input.
 *
 * To tune the detector, copy rules-v1.tsv to rules-v2.tsv, change it, and start the app with
 * LAB_DETECTOR_RULES=v2. Never edit a version that has already been used for measurements.
 */
public final class RuleSet {

    private final String version;
    private final List<Rule> rules;

    private RuleSet(String version, List<Rule> rules) {
        this.version = version;
        this.rules = List.copyOf(rules);
    }

    public String version() {
        return version;
    }

    public List<Rule> rules() {
        return rules;
    }

    public static RuleSet load(String version) {
        if (!version.matches("v\\d+[a-z0-9_-]*")) {
            throw new IllegalArgumentException("invalid rule set version: " + version);
        }
        String resource = "/detector/rules-" + version + ".tsv";
        try (InputStream in = RuleSet.class.getResourceAsStream(resource)) {
            if (in == null) {
                throw new IllegalArgumentException("rule set not found on classpath: " + resource);
            }
            return parse(version, new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    static RuleSet parse(String version, BufferedReader reader) throws IOException {
        List<Rule> rules = new ArrayList<>();
        Set<String> ids = new HashSet<>();
        String line;
        int lineNo = 0;
        while ((line = reader.readLine()) != null) {
            lineNo++;
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] f = line.split("\t");
            if (f.length != 5) {
                throw new IllegalArgumentException("line " + lineNo + ": expected 5 tab-separated columns, got " + f.length);
            }
            String id = f[0].trim();
            if (!ids.add(id)) {
                throw new IllegalArgumentException("line " + lineNo + ": duplicate rule id " + id);
            }
            try {
                Pattern p = Pattern.compile(f[2], Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
                rules.add(new Rule(id, f[1].trim(), p, f[3].trim(), f[4].trim()));
            } catch (PatternSyntaxException e) {
                throw new IllegalArgumentException("line " + lineNo + ": invalid regex for " + id + ": " + e.getMessage(), e);
            }
        }
        if (rules.isEmpty()) {
            throw new IllegalArgumentException("rule set " + version + " contains no rules");
        }
        return new RuleSet(version, rules);
    }
}
