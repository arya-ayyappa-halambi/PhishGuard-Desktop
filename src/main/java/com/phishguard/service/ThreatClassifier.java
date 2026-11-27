package com.phishguard.service;

import com.phishguard.exception.InvalidUrlException;
import com.phishguard.model.ScanResult;
import com.phishguard.model.ScannableItem;

/**
 * Common threat classification strategy interface.
 */
public interface ThreatClassifier {
    /**
     * Inspects a scannable item and produces an actionable threat verdict.
     *
     * @param item Payload to classify
     * @return ScanResult with classification details, confidence score, and status mark
     * @throws InvalidUrlException if target URL cannot be resolved
     */
    ScanResult classify(ScannableItem item) throws InvalidUrlException;
}
