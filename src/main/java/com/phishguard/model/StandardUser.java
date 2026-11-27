package com.phishguard.model;

/**
 * Standard security operator without administrative permissions.
 */
public class StandardUser extends User {

    public StandardUser(int userId, String username, String email) {
        super(userId, username, email, UserRole.USER);
    }

    @Override
    public boolean canManageBlacklist() {
        return false;
    }
}
