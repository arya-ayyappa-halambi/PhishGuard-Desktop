package com.phishguard.model;

/**
 * Abstract user entity defining identity and role enforcement.
 */
public abstract class User {
    private int userId;
    private String username;
    private String email;
    private UserRole role;

    public User(int userId, String username, String email, UserRole role) {
        this.userId = userId;
        this.username = username;
        this.email = email;
        this.role = role;
    }

    /**
     * Governs access control to domain blacklist and administrative batch tools.
     */
    public abstract boolean canManageBlacklist();

    public int getUserId() {
        return userId;
    }

    public void setUserId(int userId) {
        this.userId = userId;
    }

    public String getUsername() {
        return username;
    }

    public void setUsername(String username) {
        this.username = username;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public UserRole getRole() {
        return role;
    }

    public void setRole(UserRole role) {
        this.role = role;
    }
}
