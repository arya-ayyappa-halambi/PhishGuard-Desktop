package com.phishguard.model;

/**
 * Security administrator with elevated privileges for blacklist and policy management.
 */
public class AdminUser extends User {

    public AdminUser(int userId, String username, String email) {
        super(userId, username, email, UserRole.ADMIN);
    }

    @Override
    public boolean canManageBlacklist() {
        return true;
    }
}
