package com.example.vulnlab.sqli;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.Map;

/** SQL Injection - versiones CORREGIDAS. */
@RestController
@RequestMapping("/api/sqli")
public class SqliSafeController {

    private static final Map<String, String> SORT_COLUMNS = Map.of("id", "id", "username", "username");

    private final JdbcTemplate jdbc;

    public SqliSafeController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    // v1: consulta parametrizada
    @GetMapping("/v1/safe")
    public List<Map<String, Object>> v1(@RequestParam String username) {
        return jdbc.queryForList("SELECT id, username, email FROM users WHERE username = ?", username);
    }

    // v2: los identificadores no admiten parametros, se usa lista blanca
    @GetMapping("/v2/safe/{column}")
    public List<Map<String, Object>> v2(@PathVariable String column) {
        return sorted(column);
    }

    // v3: conversion de tipo y parametro
    public record Filter(String minId) { }

    @PostMapping("/v3/safe")
    public List<Map<String, Object>> v3(@RequestBody Filter filter) {
        int minId;
        try {
            minId = Integer.parseInt(filter.minId());
        } catch (NumberFormatException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        return jdbc.queryForList("SELECT id, username FROM users WHERE role = 'USER' AND id >= ?", minId);
    }

    // v4: los datos almacenados tampoco son de confianza
    @PostMapping("/v4/safe/preference")
    public void savePreference(@RequestParam String user, @RequestHeader("X-Sort") String sort) {
        jdbc.update("MERGE INTO preferences KEY(username) VALUES (?, ?)", user, sort);
    }

    @GetMapping("/v4/safe")
    public List<Map<String, Object>> v4(@RequestParam String user) {
        String sort = jdbc.queryForObject(
                "SELECT sort_column FROM preferences WHERE username = ?", String.class, user);
        return sorted(sort);
    }

    private List<Map<String, Object>> sorted(String requested) {
        String column = SORT_COLUMNS.get(requested);
        if (column == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        return jdbc.queryForList("SELECT id, username FROM users ORDER BY " + column);
    }
}
