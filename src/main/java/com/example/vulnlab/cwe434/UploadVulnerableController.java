package com.example.vulnlab.cwe434;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.MediaType;
import org.springframework.http.MediaTypeFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Set;

/** Unrestricted File Upload (CWE-434) - versiones VULNERABLES. */
@RestController
@RequestMapping("/api/cwe434")
public class UploadVulnerableController {

    private static final Set<String> BLOCKED = Set.of("jsp", "exe", "sh");

    private final Path uploads;

    public UploadVulnerableController(@Value("${lab.data-dir}") String dataDir) {
        this.uploads = Path.of(dataDir, "uploads");
    }

    // v1: sin ninguna validacion, nombre original
    @PostMapping("/v1/vuln")
    public String v1(@RequestParam MultipartFile file) throws IOException {
        return store(file.getOriginalFilename(), file.getBytes());
    }

    // v2: confia en el Content-Type enviado por el cliente
    @PostMapping("/v2/vuln")
    public String v2(@RequestParam MultipartFile file) throws IOException {
        if (file.getContentType() == null || !file.getContentType().startsWith("image/")) {
            return "rechazado";
        }
        return store(file.getOriginalFilename(), file.getBytes());
    }

    // v3: lista negra de extensiones, sensible a mayusculas e incompleta
    @PostMapping("/v3/vuln")
    public String v3(@RequestParam MultipartFile file) throws IOException {
        String name = String.valueOf(file.getOriginalFilename());
        String extension = name.substring(name.lastIndexOf('.') + 1);
        if (BLOCKED.contains(extension)) {
            return "rechazado";
        }
        return store(name, file.getBytes());
    }

    // v4: JSON en Base64; comprueba que el nombre "contenga" .png
    public record Avatar(String filename, String data) { }

    @PostMapping("/v4/vuln")
    public String v4(@RequestBody Avatar avatar) throws IOException {
        if (!avatar.filename().toLowerCase().contains(".png")) {
            return "rechazado";
        }
        return store(avatar.filename(), Base64.getDecoder().decode(avatar.data()));
    }

    /** Sirve lo subido con el tipo segun extension (un .html se ejecuta en el navegador). */
    @GetMapping("/files/{name}")
    public ResponseEntity<Resource> serve(@PathVariable String name) {
        Resource resource = new FileSystemResource(uploads.resolve(name));
        MediaType type = MediaTypeFactory.getMediaType(name).orElse(MediaType.APPLICATION_OCTET_STREAM);
        return ResponseEntity.ok().contentType(type).body(resource);
    }

    private String store(String name, byte[] content) throws IOException {
        Files.write(uploads.resolve(name), content);
        return "/api/cwe434/files/" + name;
    }
}
