package com.example.vulnlab.csrf;

import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpStatus;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Principal;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/** Cross-Site Request Forgery - versiones CORREGIDAS. */
@RestController
@RequestMapping("/api/csrf")
public class CsrfSafeController {

    private static final String ORIGIN = "http://localhost:8080";

    private final Map<String, String> emails = new ConcurrentHashMap<>();
    private final Map<String, Integer> balances = new ConcurrentHashMap<>();

    /** Token de Spring Security (v1 y v2). Usar la misma sesion (cookie) al enviarlo. */
    @GetMapping("/token")
    public Map<String, String> token(CsrfToken token) {
        return Map.of("header", token.getHeaderName(), "parameter", token.getParameterName(),
                "token", token.getToken());
    }

    // v1: token sincronizador validado por Spring Security
    @PostMapping("/v1/safe")
    public String v1(@RequestParam String email, Principal user) {
        emails.put(user.getName(), email);
        return "ok";
    }

    // v2: el cambio de estado pasa a POST y queda cubierto por el token
    @PostMapping("/v2/safe")
    public String v2(@RequestParam int amount, Principal user) {
        if (amount <= 0 || amount > 1000) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        return "saldo " + balances.merge(user.getName(), -amount, Integer::sum);
    }

    // v3: exige application/json, cabecera propia y Origin correcto (fuerzan preflight)
    public record EmailChange(String email) { }

    @PostMapping(value = "/v3/safe", consumes = "application/json")
    public String v3(@RequestBody EmailChange change,
                     @RequestHeader("X-Requested-With") String requestedWith,
                     @RequestHeader("Origin") String origin, Principal user) {
        if (!"XMLHttpRequest".equals(requestedWith) || !ORIGIN.equals(origin)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        emails.put(user.getName(), change.email());
        return "ok";
    }

    // v4: token propio ligado a la sesion, obligatorio y comparado en tiempo constante
    @GetMapping("/v4/safe/token")
    public String issue(HttpSession session) {
        String token = UUID.randomUUID().toString();
        session.setAttribute("v4token", token);
        return token;
    }

    @PostMapping("/v4/safe")
    public String v4(@RequestHeader("X-Lab-Token") String sent, @RequestParam String email,
                     HttpSession session, Principal user) {
        String expected = (String) session.getAttribute("v4token");
        if (expected == null || !MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8), sent.getBytes(StandardCharsets.UTF_8))) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        emails.put(user.getName(), email);
        return "ok";
    }
}
