package com.example.vulnlab.cwe113;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Set;

/** HTTP Header Injection - versiones CORREGIDAS. */
@RestController
@RequestMapping("/api/cwe113")
public class HeaderSafeController {

    private static final Set<String> LANGUAGES = Set.of("es", "en");
    private static final Set<String> THEMES = Set.of("light", "dark");

    // v1: lista blanca
    @GetMapping("/v1/safe")
    public void v1(@RequestParam String lang, HttpServletResponse response) {
        response.setHeader("Content-Language", LANGUAGES.contains(lang) ? lang : "es");
    }

    // v2: sin decodificacion adicional y con valores cerrados
    @GetMapping("/v2/safe")
    public void v2(@RequestParam String theme, HttpServletResponse response) {
        Cookie cookie = new Cookie("theme", THEMES.contains(theme) ? theme : "light");
        cookie.setHttpOnly(true);
        response.addCookie(cookie);
    }

    // v3: saneado y codificacion RFC 5987
    public record Download(Map<String, String> metadata) { }

    @PostMapping("/v3/safe")
    public void v3(@RequestBody Download download, HttpServletResponse response) throws IOException {
        String filename = download.metadata().getOrDefault("filename", "informe.txt")
                .replaceAll("[^A-Za-z0-9._-]", "_");
        response.addHeader("Content-Disposition", ContentDisposition.attachment()
                .filename(filename, StandardCharsets.UTF_8).build().toString());
        response.getWriter().write("informe");
    }

    // v4: validacion y cliente HTTP que no permite construir el mensaje a mano
    @PostMapping("/v4/safe")
    public String v4(@RequestParam String tenant, HttpServletRequest request)
            throws IOException, InterruptedException {
        if (!tenant.matches("[A-Za-z0-9_-]{1,40}")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        URI uri = URI.create("http://127.0.0.1:" + request.getLocalPort() + "/internal/echo");
        HttpRequest outbound = HttpRequest.newBuilder(uri).header("X-Tenant", tenant).GET().build();
        return HttpClient.newHttpClient().send(outbound, HttpResponse.BodyHandlers.ofString()).body();
    }
}
