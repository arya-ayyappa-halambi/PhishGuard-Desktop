package com.phishguard.exception;

/**
 * Thrown when an unrecoverable SQL or persistence failure occurs during audit or blacklist I/O.
 */
public class DatabaseOperationException extends RuntimeException {
    public DatabaseOperationException(String message) {
        super(message);
    }

    public DatabaseOperationException(String message, Throwable cause) {
        super(message, cause);
    }
}
