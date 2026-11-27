package com.phishguard.exception;

/**
 * Thrown when an input URL or message content violates RFC syntax or is null/empty.
 */
public class InvalidUrlException extends Exception {
    public InvalidUrlException(String message) {
        super(message);
    }

    public InvalidUrlException(String message, Throwable cause) {
        super(message, cause);
    }
}
