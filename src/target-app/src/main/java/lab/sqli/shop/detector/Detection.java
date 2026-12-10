package lab.sqli.shop.detector;

/**
 * One rule that matched one input.
 *
 * @param ruleId      matching rule, e.g. "R3"
 * @param attackClass attack class of that rule
 * @param location    where the input came from, e.g. "param:id", "header:User-Agent", "path"
 */
public record Detection(String ruleId, String attackClass, String location) {}
