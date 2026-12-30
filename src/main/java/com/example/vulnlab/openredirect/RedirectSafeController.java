package com.example.vulnlab.openredirect;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.Set;

/** Open Redirect - versiones CORREGIDAS. */
@RestController
@RequestMapping("/api/redirect")
public class RedirectSafeController {

    private static final Set<String> HOSTS = Set.of("example.com", "www.example.com");
    private static final Map<String, String> DESTINATIONS = Map.of("home", "/", "docs", "/docs");

    // v1: el usuario elige una clave, no una URL
    @GetMapping("/v1/safe")
    public ResponseEntity<Void> v1(@RequestParam String url) {
        return redirect(URI.create(DESTINATIONS.getOrDefault(url, "/")));
    }

    // v2: solo rutas relativas con un caracter seguro tras la barra
    @GetMapping("/v2/safe")
    public ResponseEntity<Void> v2(@RequestHeader("X-Return-To") String target) {
        boolean local = target.matches("/(?:[A-Za-z0-9_-][A-Za-z0-9_/-]*)?");
        return redirect(URI.create(local ? target : "/"));
    }

    // v3: esquema https y host exacto
    @GetMapping("/v3/safe")
    public ResponseEntity<Void> v3(@CookieValue("next") String next) {
        return redirect(validated(next));
    }

    // v4: se valida despues de decodificar
    public record LoginState(String state) { }

    @PostMapping("/v4/safe")
    public ResponseEntity<Void> v4(@RequestBody LoginState login) {
        String decoded;
        try {
            decoded = new String(Base64.getDecoder().decode(login.state()), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            decoded = "/";
        }
        return redirect(validated(decoded));
    }

    private URI validated(String candidate) {
        try {
            URI uri = URI.create(candidate);
            if ("https".equals(uri.getScheme()) && uri.getUserInfo() == null
                    && uri.getHost() != null && HOSTS.contains(uri.getHost())) {
                return uri;
            }
        } catch (IllegalArgumentException ignored) {
            // URL mal formada: destino por defecto
        }
        return URI.create("/");
    }

    private ResponseEntity<Void> redirect(URI target) {
        return ResponseEntity.status(302).location(target).build();
    }
}
