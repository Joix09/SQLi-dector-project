package lab.sqli.shop.validation;

import java.util.Map;
import java.util.regex.Pattern;

/**
 * Allow-list input validation used by the secure build (OWASP SQL Injection Prevention Cheat Sheet).
 * Validation is the second layer: the first layer is that every value is bound as a parameter.
 * Apostrophes are allowed in names on purpose (O'Brien is a legitimate name); parameterization
 * makes them harmless, so rejecting them would only break legitimate users.
 */
public final class InputValidator {

    private InputValidator() {}

    private static final Pattern ID = Pattern.compile("\\d{1,9}");
    private static final Pattern USERNAME = Pattern.compile("[A-Za-z0-9._-]{1,50}");
    private static final Pattern AUTHOR = Pattern.compile("\\p{L}[\\p{L} .'\\-]{0,49}");

    /** Allowed sort keys mapped to fixed SQL fragments. Nothing from the user reaches the SQL text. */
    private static final Map<String, String> SORT = Map.of(
            "id", "id ASC",
            "name", "name ASC",
            "name_desc", "name DESC",
            "price", "price ASC, id ASC",
            "price_desc", "price DESC, id ASC",
            "category", "category ASC, id ASC");

    public static long id(String value) {
        String v = require(value, "id").trim();
        if (!ID.matcher(v).matches()) {
            throw new ValidationException("id must be a positive number");
        }
        return Long.parseLong(v);
    }

    public static String username(String value) {
        String v = require(value, "username").trim();
        if (!USERNAME.matcher(v).matches()) {
            throw new ValidationException("username has an invalid format");
        }
        return v;
    }

    public static String password(String value) {
        String v = require(value, "password");
        if (v.isEmpty() || v.length() > 100) {
            throw new ValidationException("password must be 1-100 characters");
        }
        return v; // any characters allowed in passwords; the value is only ever bound as a parameter
    }

    public static String searchTerm(String value) {
        String v = require(value, "q").trim();
        if (v.length() > 100) {
            throw new ValidationException("search term is too long");
        }
        return v;
    }

    public static String authorName(String value) {
        String v = require(value, "author").trim();
        if (!AUTHOR.matcher(v).matches()) {
            throw new ValidationException("author may only contain letters, spaces, apostrophes, dots and hyphens");
        }
        return v;
    }

    public static String reviewText(String value) {
        String v = require(value, "text").trim();
        if (v.isEmpty() || v.length() > 1000) {
            throw new ValidationException("review text must be 1-1000 characters");
        }
        return v;
    }

    public static String sortClause(String key) {
        String k = key == null || key.isBlank() ? "id" : key.trim().toLowerCase();
        String clause = SORT.get(k);
        if (clause == null) {
            throw new ValidationException("sort must be one of " + SORT.keySet());
        }
        return clause;
    }

    /** Escapes LIKE wildcards so that % and _ typed by the user are matched literally. */
    public static String escapeLike(String value) {
        return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    private static String require(String value, String name) {
        if (value == null) {
            throw new ValidationException(name + " is required");
        }
        return value;
    }
}
