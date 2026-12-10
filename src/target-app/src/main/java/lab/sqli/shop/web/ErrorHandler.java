package lab.sqli.shop.web;

import java.util.Map;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import lab.sqli.shop.validation.ValidationException;

/**
 * The vulnerable build shows database error messages to the client (lab.verbose-errors=true),
 * a common misconfiguration that enables error-based injection. The secure build returns a
 * generic message.
 */
@RestControllerAdvice
public class ErrorHandler {

    private final boolean verboseErrors;

    public ErrorHandler(@Value("${lab.verbose-errors:false}") boolean verboseErrors) {
        this.verboseErrors = verboseErrors;
    }

    @ExceptionHandler(DataAccessException.class)
    public ResponseEntity<Map<String, String>> database(DataAccessException ex) {
        String message = verboseErrors ? String.valueOf(ex.getMostSpecificCause().getMessage()) : "Internal server error";
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", message));
    }

    @ExceptionHandler({ValidationException.class, NumberFormatException.class})
    public ResponseEntity<Map<String, String>> badInput(RuntimeException ex) {
        String message = ex instanceof ValidationException ? ex.getMessage() : "invalid number";
        return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(Map.of("error", message));
    }
}
