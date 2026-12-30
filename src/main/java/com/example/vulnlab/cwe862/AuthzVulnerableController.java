package com.example.vulnlab.cwe862;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/** Missing Authorization (CWE-862) - versiones VULNERABLES (requieren login, no autorizan). */
@RestController
@RequestMapping("/api/cwe862")
public class AuthzVulnerableController {

    private final JdbcTemplate jdbc;

    public AuthzVulnerableController(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    // v1: lectura de cualquier documento por id (IDOR)
    @GetMapping("/v1/vuln/{id}")
    public Map<String, Object> v1(@PathVariable int id) {
        return jdbc.queryForMap("SELECT * FROM documents WHERE id = ?", id);
    }

    // v2: funcion de administracion sin comprobar el rol
    @GetMapping("/v2/vuln")
    public List<Map<String, Object>> v2() {
        return jdbc.queryForList("SELECT * FROM users");
    }

    // v3: el propietario se toma del cuerpo de la peticion
    public record Update(int id, String owner, String content) { }

    @PutMapping("/v3/vuln")
    public int v3(@RequestBody Update update) {
        return jdbc.update("UPDATE documents SET content = ? WHERE id = ? AND owner = ?",
                update.content(), update.id(), update.owner());
    }

    // v4: la ruta principal comprueba propietario; la "exportacion" por cabecera no
    @GetMapping("/v4/vuln/{id}")
    public Object v4(@PathVariable int id,
                     @RequestHeader(value = "X-Format", defaultValue = "view") String format,
                     java.security.Principal user) {
        Map<String, Object> doc = jdbc.queryForMap("SELECT * FROM documents WHERE id = ?", id);
        return "export".equals(format) ? export(doc) : view(doc, user.getName());
    }

    private Object view(Map<String, Object> doc, String user) {
        return user.equals(doc.get("OWNER")) ? doc : Map.of("error", "prohibido");
    }

    private Object export(Map<String, Object> doc) {
        return doc.get("TITLE") + ";" + doc.get("CONTENT");
    }
}
