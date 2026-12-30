package com.example.vulnlab.csrf;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.security.Principal;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Cross-Site Request Forgery (CWE-352) - versiones VULNERABLES. */
@RestController
@RequestMapping("/api/csrf")
public class CsrfVulnerableController {

    private final Map<String, String> emails = new ConcurrentHashMap<>();
    private final Map<String, Integer> balances = new ConcurrentHashMap<>();
    private final ObjectMapper mapper = new ObjectMapper();

    // v1: POST de formulario sin token
    @PostMapping("/v1/vuln")
    public String v1(@RequestParam String email, Principal user) {
        emails.put(user.getName(), email);
        return "email cambiado a " + emails.get(user.getName()).length() + " caracteres";
    }

    // v2: operacion que cambia estado mediante GET
    @GetMapping("/v2/vuln")
    public String v2(@RequestParam int amount, Principal user) {
        int total = balances.merge(user.getName(), -amount, Integer::sum);
        return "saldo " + total;
    }

    // v3: JSON aceptado como text/plain (peticion "simple", sin preflight CORS)
    @PostMapping(value = "/v3/vuln", consumes = "text/plain")
    public String v3(@RequestBody String body, Principal user) throws IOException {
        String email = mapper.readTree(body).path("email").asText();
        emails.put(user.getName(), email);
        return "ok";
    }

    // v4: "proteccion" basada en Referer que acepta si falta o si contiene el host
    @PostMapping("/v4/vuln")
    public String v4(@RequestHeader(value = "Referer", required = false) String referer,
                     @RequestParam Map<String, String> form, Principal user) {
        if (isTrusted(referer)) {
            apply(user.getName(), form);
            return "ok";
        }
        return "rechazado";
    }

    private boolean isTrusted(String referer) {
        return referer == null || referer.contains("localhost");
    }

    private void apply(String user, Map<String, String> changes) {
        changes.forEach((key, value) -> {
            if ("email".equals(key)) {
                emails.put(user, value);
            }
        });
    }
}
