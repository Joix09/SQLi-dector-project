package lab.sqli.shop.detector;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Turns an input value into a canonical form before the signatures are matched, so that payloads
 * that only differ in form (encoding, casing, comments, whitespace) look the same. This is the
 * defence against simple evasion (paper, Section 2.4.2), similar to the transformation functions
 * of ModSecurity / OWASP CRS (t:urlDecodeUni, t:lowercase, t:replaceComments, t:compressWhitespace).
 *
 * Steps, in order:
 *  1. percent-decode repeatedly (max 3 rounds) to undo double/triple URL encoding
 *  2. replace control characters (e.g. null bytes) with a space
 *  3. lower-case
 *  4. MySQL executable comments "/*!50000 ... *&#47;" keep their content (the database runs it)
 *  5. replace other inline comments "/* ... *&#47;" with a space
 *  6. collapse all whitespace to a single space and trim
 *
 * Known limitation (documented for v1): replacing a comment with a space means keyword
 * fragmentation such as "un/**&#47;ion" becomes "un ion" and is not recognized as UNION.
 */
public final class Normalizer {

    private static final int MAX_DECODE_ROUNDS = 3;
    private static final Pattern CONTROL = Pattern.compile("[\\p{Cntrl}&&[^\\t\\n\\r]]");
    private static final Pattern MYSQL_VERSION_COMMENT = Pattern.compile("/\\*!\\d*");
    private static final Pattern BLOCK_COMMENT = Pattern.compile("/\\*.*?\\*/", Pattern.DOTALL);
    private static final Pattern STRAY_COMMENT_END = Pattern.compile("\\*/");
    private static final Pattern WHITESPACE = Pattern.compile("\\s+");

    private Normalizer() {}

    public static String normalize(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        String v = value;
        for (int i = 0; i < MAX_DECODE_ROUNDS; i++) {
            String decoded = percentDecode(v);
            if (decoded.equals(v)) {
                break;
            }
            v = decoded;
        }
        v = CONTROL.matcher(v).replaceAll(" ");
        v = v.toLowerCase(Locale.ROOT);
        v = MYSQL_VERSION_COMMENT.matcher(v).replaceAll(" ");
        v = BLOCK_COMMENT.matcher(v).replaceAll(" ");
        v = STRAY_COMMENT_END.matcher(v).replaceAll(" ");
        v = WHITESPACE.matcher(v).replaceAll(" ").trim();
        return v;
    }

    /**
     * Decodes %XX sequences as UTF-8. Unlike URLDecoder it never throws on malformed input
     * (e.g. "50% off" stays as it is) and it does not turn '+' into a space, because the servlet
     * container has already done the form decoding once.
     */
    static String percentDecode(String s) {
        if (s.indexOf('%') < 0) {
            return s;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(s.length());
        byte[] in = s.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < in.length; i++) {
            if (in[i] == '%' && i + 2 < in.length && hex(in[i + 1]) >= 0 && hex(in[i + 2]) >= 0) {
                out.write(hex(in[i + 1]) * 16 + hex(in[i + 2]));
                i += 2;
            } else {
                out.write(in[i]);
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static int hex(byte b) {
        if (b >= '0' && b <= '9') return b - '0';
        if (b >= 'a' && b <= 'f') return b - 'a' + 10;
        if (b >= 'A' && b <= 'F') return b - 'A' + 10;
        return -1;
    }
}
