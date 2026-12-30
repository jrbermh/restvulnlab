package com.example.vulnlab.cwe918;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Server-Side Request Forgery - versiones CORREGIDAS: https, host exacto de una lista
 * cerrada, sin redirecciones y con timeout.
 */
@RestController
@RequestMapping(value = "/api/cwe918", produces = "text/plain")
public class SsrfSafeController {

    private static final Set<String> HOSTS = Set.of("example.com", "www.example.com");
    private static final Map<String, String> SERVICES = Map.of("web", "https://www.example.com/");

    private final Map<String, URI> webhooks = new ConcurrentHashMap<>();
    private final HttpClient client = HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(3))
            .build();

    @GetMapping("/v1/safe")
    public String v1(@RequestParam String url) throws IOException, InterruptedException {
        return fetch(validate(url));
    }

    public record Preview(String link) { }

    @PostMapping("/v2/safe")
    public String v2(@RequestBody Preview preview) throws IOException, InterruptedException {
        return fetch(validate(preview.link()));
    }

    // v3: la cabecera solo selecciona un destino predefinido
    @GetMapping("/v3/safe")
    public String v3(@RequestHeader("X-Service") String service) throws IOException, InterruptedException {
        String url = SERVICES.get(service);
        if (url == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        return fetch(URI.create(url));
    }

    // v4: se valida al registrar y se guarda ya validado
    @PostMapping("/v4/safe/{id}")
    public void register(@PathVariable String id, @RequestParam String callback) {
        webhooks.put(id, validate(callback));
    }

    @PostMapping("/v4/safe/{id}/fire")
    public String fire(@PathVariable String id) throws IOException, InterruptedException {
        URI target = webhooks.get(id);
        if (target == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        return fetch(target);
    }

    private URI validate(String candidate) {
        try {
            URI uri = URI.create(candidate);
            if ("https".equals(uri.getScheme()) && uri.getUserInfo() == null && uri.getHost() != null
                    && HOSTS.contains(uri.getHost()) && (uri.getPort() == -1 || uri.getPort() == 443)) {
                return uri;
            }
        } catch (IllegalArgumentException ignored) {
            // URL mal formada
        }
        throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "destino no permitido");
    }

    private String fetch(URI uri) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(5)).GET().build();
        return client.send(request, HttpResponse.BodyHandlers.ofString()).body();
    }
}
