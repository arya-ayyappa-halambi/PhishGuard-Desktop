package com.phishguard.model;

/**
 * Identity role for role-based access control inside the security console.
 */
public enum UserRole {
    USER("Standard Operator"),
    ADMIN("Security Administrator");

    private final String displayRole;

    UserRole(String displayRole) {
        this.displayRole = displayRole;
    }

    public String getDisplayRole() {
        return displayRole;
    }
}
