package lab.sqli.shop.validation;

/** Thrown by the secure build when input does not match the allow-list. Mapped to HTTP 400. */
public class ValidationException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    public ValidationException(String message) {
        super(message);
    }
}
