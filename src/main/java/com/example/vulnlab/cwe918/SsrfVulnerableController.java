package com.example.vulnlab.cwe918;

import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Server-Side Request Forgery (CWE-918) - versiones VULNERABLES. */
@RestController
@RequestMapping(value = "/api/cwe918", produces = "text/plain")
public class SsrfVulnerableController {

    private final Map<String, String> webhooks = new ConcurrentHashMap<>();

    // v1: URL completa desde query param (incluye file:)
    @GetMapping("/v1/vuln")
    public String v1(@RequestParam String url) throws IOException {
        try (InputStream in = new URL(url).openStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    // v2: lista negra de nombres de host (evitable con [::1], 127.1, DNS...)
    public record Preview(String link) { }

    @PostMapping("/v2/vuln")
    public String v2(@RequestBody Preview preview) {
        String link = preview.link();
        if (link.contains("localhost") || link.contains("127.0.0.1")) {
            return "rechazado";
        }
        return new RestTemplate().getForObject(link, String.class);
    }

    // v3: cabecera usada como autoridad de la URL ("host@otro" cambia el destino)
    @GetMapping("/v3/vuln")
    public String v3(@RequestHeader("X-Service") String service) {
        String url = "http://" + service + ".example.com/status";
        return new RestTemplate().getForObject(url, String.class);
    }

    // v4: webhook almacenado e invocado despues, siguiendo redirecciones
    @PostMapping("/v4/vuln/{id}")
    public void register(@PathVariable String id, @RequestParam String callback) {
        if (callback.startsWith("http")) {
            webhooks.put(id, callback);
        }
    }

    @PostMapping("/v4/vuln/{id}/fire")
    public String fire(@PathVariable String id) throws IOException, InterruptedException {
        HttpClient client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.ALWAYS).build();
        HttpRequest request = HttpRequest.newBuilder(URI.create(webhooks.get(id))).GET().build();
        return client.send(request, HttpResponse.BodyHandlers.ofString()).body();
    }
}
