package lab.sqli.shop.detector;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Signature-based SQL injection detector (negative security model): an input is suspicious when
 * at least one rule of the rule set matches its normalized form. Every matching rule is reported,
 * not only the first, so that the analysis can attribute each detection and each false positive
 * to specific rules.
 *
 * Plain Java, no Spring dependency, so it can be unit-tested and reused in other layers.
 */
public final class SignatureDetector {

    private final RuleSet ruleSet;

    public SignatureDetector(RuleSet ruleSet) {
        this.ruleSet = ruleSet;
    }

    public RuleSet ruleSet() {
        return ruleSet;
    }

    /** Inspects one input value. */
    public List<Detection> inspect(String location, String value) {
        String normalized = Normalizer.normalize(value);
        if (normalized.isEmpty()) {
            return List.of();
        }
        List<Detection> hits = new ArrayList<>();
        for (Rule rule : ruleSet.rules()) {
            if (rule.matches(normalized)) {
                hits.add(new Detection(rule.id(), rule.attackClass(), location));
            }
        }
        return hits;
    }

    /** Inspects many inputs: location -> values (e.g. "param:id" -> ["1"]). */
    public List<Detection> inspectAll(Map<String, List<String>> inputs) {
        List<Detection> hits = new ArrayList<>();
        inputs.forEach((location, values) -> {
            for (String v : values) {
                hits.addAll(inspect(location, v));
            }
        });
        return hits;
    }
}
