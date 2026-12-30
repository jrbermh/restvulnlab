package com.example.vulnlab.cwe862;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.security.Principal;
import java.util.List;
import java.util.Map;

/** Missing Authorization - versiones CORREGIDAS. */
@RestController
@RequestMapping("/api/cwe862")
public class AuthzSafeController {

    private final JdbcTemplate jdbc;

    public AuthzSafeController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    // v1: la consulta incluye al propietario autenticado
    @GetMapping("/v1/safe/{id}")
    public Map<String, Object> v1(@PathVariable int id, Principal user) {
        return owned(id, user);
    }

    // v2: control de rol
    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/v2/safe")
    public List<Map<String, Object>> v2() {
        return jdbc.queryForList("SELECT * FROM users");
    }

    // v3: el propietario sale de la sesion, nunca del cliente
    public record Update(int id, String content) { }

    @PutMapping("/v3/safe")
    public int v3(@RequestBody Update update, Principal user) {
        int rows = jdbc.update("UPDATE documents SET content = ? WHERE id = ? AND owner = ?",
                update.content(), update.id(), user.getName());
        if (rows == 0) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        return rows;
    }

    // v4: autorizacion comun antes de elegir el formato
    @GetMapping("/v4/safe/{id}")
    public Object v4(@PathVariable int id,
                     @RequestHeader(value = "X-Format", defaultValue = "view") String format,
                     Principal user) {
        Map<String, Object> doc = owned(id, user);
        return "export".equals(format) ? doc.get("TITLE") + ";" + doc.get("CONTENT") : doc;
    }

    private Map<String, Object> owned(int id, Principal user) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT * FROM documents WHERE id = ? AND owner = ?", id, user.getName());
        if (rows.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        return rows.get(0);
    }
}
