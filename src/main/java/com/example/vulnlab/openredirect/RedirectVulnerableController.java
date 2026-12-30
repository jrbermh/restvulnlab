package com.example.vulnlab.openredirect;

import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.view.RedirectView;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** Open Redirect (CWE-601) - versiones VULNERABLES. */
@RestController
@RequestMapping("/api/redirect")
public class RedirectVulnerableController {

    // v1: destino directo desde query param
    @GetMapping("/v1/vuln")
    public void v1(@RequestParam String url, HttpServletResponse response) throws IOException {
        response.sendRedirect(url);
    }

    // v2: cabecera con comprobacion startsWith("/") ("//host" lo evita)
    @GetMapping("/v2/vuln")
    public ResponseEntity<Void> v2(@RequestHeader("X-Return-To") String target) {
        if (!target.startsWith("/")) {
            target = "http://" + target;
        }
        return ResponseEntity.status(302).header("Location", target).build();
    }

    // v3: cookie validada con contains (example.com.atacante.test lo evita)
    @GetMapping("/v3/vuln")
    public RedirectView v3(@CookieValue("next") String next) {
        return new RedirectView(next.contains("example.com") ? next : "/");
    }

    // v4: "state" en Base64 dentro de JSON; host validado con endsWith
    public record LoginState(String state) { }

    @PostMapping("/v4/vuln")
    public ResponseEntity<Void> v4(@RequestBody LoginState login) {
        URI target = decode(login.state());
        URI destination = isAllowed(target) ? target : URI.create("/");
        return ResponseEntity.status(302).location(destination).build();
    }

    private URI decode(String state) {
        return URI.create(new String(Base64.getDecoder().decode(state), StandardCharsets.UTF_8));
    }

    private boolean isAllowed(URI uri) {
        return uri.getHost() != null && uri.getHost().endsWith("example.com");
    }
}
