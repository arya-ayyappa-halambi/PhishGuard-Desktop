package com.phishguard.dao;

import com.phishguard.exception.DatabaseOperationException;
import java.util.List;
import java.util.Optional;

/**
 * Generic repository interface defining complete CRUD contract.
 *
 * @param <T> Domain entity type
 */
public interface Repository<T> {
    void save(T entity) throws DatabaseOperationException;
    Optional<T> findById(String id) throws DatabaseOperationException;
    List<T> findAll() throws DatabaseOperationException;
    void update(T entity) throws DatabaseOperationException;
    void deleteById(String id) throws DatabaseOperationException;
}
