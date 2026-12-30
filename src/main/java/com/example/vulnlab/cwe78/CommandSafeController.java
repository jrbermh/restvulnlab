package com.example.vulnlab.cwe78;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** OS Command Injection - versiones CORREGIDAS. */
@RestController
@RequestMapping(value = "/api/cwe78", produces = "text/plain")
public class CommandSafeController {

    // Debe empezar por alfanumerico: evita tambien la inyeccion de argumentos (-x)
    private static final Pattern HOST = Pattern.compile("[A-Za-z0-9][A-Za-z0-9.-]{0,252}");
    private static final Map<String, Path> DIRECTORIES = Map.of("tmp", Path.of(System.getProperty("java.io.tmpdir")));

    private final Map<String, String> profiles = new ConcurrentHashMap<>();

    // v1: argumentos separados, sin shell, con validacion y timeout
    @GetMapping("/v1/safe")
    public String v1(@RequestParam String host) throws IOException, InterruptedException {
        requireHost(host);
        Process p = new ProcessBuilder("ping", "-c", "1", host).redirectErrorStream(true).start();
        if (!p.waitFor(5, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            throw new ResponseStatusException(HttpStatus.GATEWAY_TIMEOUT);
        }
        return new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }

    // v2: API de Java en lugar de un proceso externo
    @GetMapping("/v2/safe")
    public String v2(@RequestHeader("X-Domain") String domain) throws IOException {
        requireHost(domain);
        return Arrays.stream(InetAddress.getAllByName(domain))
                .map(InetAddress::getHostAddress)
                .collect(Collectors.joining("\n"));
    }

    // v3: el directorio se elige de una lista cerrada y se lista con NIO
    public record ListRequest(String directory, boolean detailed) { }

    @PostMapping("/v3/safe")
    public String v3(@RequestBody ListRequest request) throws IOException {
        Path dir = request.directory() == null ? null : DIRECTORIES.get(request.directory());
        if (dir == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        try (Stream<Path> files = Files.list(dir)) {
            return files.limit(100).map(f -> f.getFileName().toString()).collect(Collectors.joining("\n"));
        }
    }

    // v4: el valor almacenado se devuelve como dato, nunca se ejecuta
    @PostMapping("/v4/safe/{profile}")
    public void save(@PathVariable String profile, @RequestParam String message) {
        profiles.put(profile, message);
    }

    @GetMapping("/v4/safe/{profile}")
    public String execute(@PathVariable String profile) {
        return profiles.getOrDefault(profile, "vacio");
    }

    private void requireHost(String host) {
        if (!HOST.matcher(host).matches()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
    }
}
