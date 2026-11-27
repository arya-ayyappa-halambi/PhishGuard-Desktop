package com.phishguard.dao;

import java.io.InputStream;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Properties;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Thread-safe Singleton managing MySQL JDBC connections.
 */
public class DBConnection {
    private static final Logger LOGGER = Logger.getLogger(DBConnection.class.getName());
    private static DBConnection instance;

    private String url;
    private String user;
    private String password;
    private boolean driverLoaded = false;

    private DBConnection() {
        loadProperties();
    }

    public static synchronized DBConnection getInstance() {
        if (instance == null) {
            instance = new DBConnection();
        }
        return instance;
    }

    private void loadProperties() {
        try (InputStream input = getClass().getClassLoader().getResourceAsStream("db.properties")) {
            Properties prop = new Properties();
            if (input != null) {
                prop.load(input);
                this.url = prop.getProperty("db.url", "jdbc:mysql://localhost:3306/phishguard_db?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC&connectTimeout=2000");
                this.user = prop.getProperty("db.user", "root");
                this.password = prop.getProperty("db.password", "password");
                String driver = prop.getProperty("db.driver", "com.mysql.cj.jdbc.Driver");
                Class.forName(driver);
                this.driverLoaded = true;
            } else {
                LOGGER.warning("db.properties not found in classpath. Using defaults.");
                this.url = "jdbc:mysql://localhost:3306/phishguard_db?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC&connectTimeout=2000";
                this.user = "root";
                this.password = "password";
            }
        } catch (Exception ex) {
            LOGGER.log(Level.WARNING, "Unable to load database configuration or driver: {0}", ex.getMessage());
        }
    }

    public Connection getConnection() throws SQLException {
        if (!driverLoaded) {
            try {
                Class.forName("com.mysql.cj.jdbc.Driver");
                driverLoaded = true;
            } catch (ClassNotFoundException e) {
                throw new SQLException("MySQL driver not found in classpath.", e);
            }
        }
        DriverManager.setLoginTimeout(2);
        return DriverManager.getConnection(this.url, this.user, this.password);
    }

    public boolean testConnection() {
        try (Connection conn = getConnection()) {
            return conn != null && !conn.isClosed();
        } catch (Exception e) {
            return false;
        }
    }
}
