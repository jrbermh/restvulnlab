package com.example.vulnlab.lfi;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/** LFI / Path Traversal - versiones CORREGIDAS. */
@RestController
@RequestMapping(value = "/api/lfi", produces = "text/plain")
public class LfiSafeController {

    private final Path base;

    public LfiSafeController(@Value("${lab.data-dir}") String dataDir) {
        this.base = Path.of(dataDir, "public").toAbsolutePath().normalize();
    }

    // v1: normalizar y comprobar que la ruta real sigue dentro del directorio base
    @GetMapping("/v1/safe")
    public String v1(@RequestParam String file) throws IOException {
        return read(file);
    }

    // v2: lista blanca de caracteres (sin separadores)
    @GetMapping("/v2/safe/{name}")
    public String v2(@PathVariable String name) throws IOException {
        if (!name.matches("[A-Za-z0-9_-]+\\.txt")) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        return read(name);
    }

    // v3: el cookie solo selecciona una clave; la ruta la decide el servidor
    private static final Map<String, String> TEMPLATES = Map.of("welcome", "welcome.txt");

    @GetMapping("/v3/safe")
    public String v3(@CookieValue("template") String template) throws IOException {
        String file = TEMPLATES.get(template);
        if (file == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        return read(file);
    }

    // v4: se valida la ruta FINAL construida, no cada fragmento
    public record ReportRequest(String folder, Map<String, String> options) { }

    @PostMapping("/v4/safe")
    public String v4(@RequestBody ReportRequest request) throws IOException {
        String folder = request.folder() == null ? "" : request.folder() + "/";
        return read(folder + request.options().getOrDefault("name", "welcome") + ".txt");
    }

    private String read(String relative) throws IOException {
        Path candidate = base.resolve(relative).normalize();
        if (!candidate.startsWith(base) || !Files.isRegularFile(candidate)
                || !candidate.toRealPath().startsWith(base.toRealPath())) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        return Files.readString(candidate);
    }
}
