package lab.sqli.shop.detector;

import java.util.regex.Pattern;

/**
 * One signature of the detector.
 *
 * @param id          rule ID, e.g. "R1"
 * @param attackClass attack type from the taxonomy of Halfond et al. (paper, Table 1)
 * @param pattern     regular expression, applied to the normalized input
 * @param description what the rule looks for and why it exists
 * @param reference   source the rule is based on (paper reference, OWASP/CRS)
 */
public record Rule(String id, String attackClass, Pattern pattern, String description, String reference) {

    public boolean matches(String normalizedInput) {
        return pattern.matcher(normalizedInput).find();
    }
}
