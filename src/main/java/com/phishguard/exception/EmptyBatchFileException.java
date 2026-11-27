package com.phishguard.exception;

/**
 * Thrown when attempting to process a batch URL file that contains no valid records.
 */
public class EmptyBatchFileException extends Exception {
    public EmptyBatchFileException(String message) {
        super(message);
    }

    public EmptyBatchFileException(String message, Throwable cause) {
        super(message, cause);
    }
}
