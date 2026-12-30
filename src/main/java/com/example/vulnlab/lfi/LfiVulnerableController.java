package com.example.vulnlab.lfi;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/** LFI / Path Traversal (CWE-22/98) - versiones VULNERABLES. */
@RestController
@RequestMapping(value = "/api/lfi", produces = "text/plain")
public class LfiVulnerableController {

    private final String base;

    public LfiVulnerableController(@Value("${lab.data-dir}") String dataDir) {
        this.base = dataDir + "/public/";
    }

    // v1: query param concatenado directamente
    @GetMapping("/v1/vuln")
    public String v1(@RequestParam String file) throws IOException {
        return Files.readString(Path.of(base + file));
    }

    // v2: path variable con filtro ingenuo no recursivo ("....//" lo evita); '~' se traduce a '/'
    @GetMapping("/v2/vuln/{name}")
    public String v2(@PathVariable String name) throws IOException {
        String path = name.replace('~', '/').replace("../", "");
        return Files.readString(Path.of(base, path));
    }

    // v3: cookie validada ANTES de decodificar
    @GetMapping("/v3/vuln")
    public String v3(@CookieValue("template") String template) throws IOException {
        if (template.contains("..")) {
            return "rechazado";
        }
        String decoded = URLDecoder.decode(template, StandardCharsets.UTF_8);
        return Files.readString(Path.of(base, decoded));
    }

    // v4: cuerpo JSON -> record -> construccion de ruta por capas
    public record ReportRequest(String folder, Map<String, String> options) { }

    @PostMapping("/v4/vuln")
    public String v4(@RequestBody ReportRequest request) throws IOException {
        return Files.readString(resolve(request));
    }

    private Path resolve(ReportRequest request) {
        StringBuilder path = new StringBuilder(base);
        if (request.folder() != null) {
            path.append(request.folder()).append('/');
        }
        path.append(request.options().getOrDefault("name", "welcome"));
        path.append(".txt");
        return Path.of(path.toString());
    }
}
