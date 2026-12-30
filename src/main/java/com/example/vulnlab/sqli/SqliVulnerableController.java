package com.example.vulnlab.sqli;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/** SQL Injection (CWE-89) - versiones VULNERABLES. */
@RestController
@RequestMapping("/api/sqli")
public class SqliVulnerableController {

    private final JdbcTemplate jdbc;

    public SqliVulnerableController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    // v1: concatenacion directa de un query param
    @GetMapping("/v1/vuln")
    public List<Map<String, Object>> v1(@RequestParam String username) {
        return jdbc.queryForList("SELECT id, username, email FROM users WHERE username = '" + username + "'");
    }

    // v2: path variable en ORDER BY con String.format
    @GetMapping("/v2/vuln/{column}")
    public List<Map<String, Object>> v2(@PathVariable String column) {
        String sql = String.format("SELECT id, username FROM users ORDER BY %s", column);
        return jdbc.queryForList(sql);
    }

    // v3: JSON; escapa comillas pero el valor va en contexto numerico
    public record Filter(String minId) { }

    @PostMapping("/v3/vuln")
    public List<Map<String, Object>> v3(@RequestBody Filter filter) {
        String escaped = filter.minId().replace("'", "''");
        StringBuilder sql = new StringBuilder("SELECT id, username FROM users WHERE role = 'USER'");
        sql.append(" AND id >= ").append(escaped);
        return jdbc.queryForList(sql.toString());
    }

    // v4: segundo orden. Se guarda de forma segura y se concatena al leerlo despues
    @PostMapping("/v4/vuln/preference")
    public void savePreference(@RequestParam String user, @RequestHeader("X-Sort") String sort) {
        jdbc.update("MERGE INTO preferences KEY(username) VALUES (?, ?)", user, sort);
    }

    @GetMapping("/v4/vuln")
    public List<Map<String, Object>> v4(@RequestParam String user) {
        String sort = jdbc.queryForObject(
                "SELECT sort_column FROM preferences WHERE username = ?", String.class, user);
        return jdbc.queryForList("SELECT id, username FROM users ORDER BY " + sort);
    }
}
