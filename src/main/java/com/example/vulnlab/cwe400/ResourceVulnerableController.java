package com.example.vulnlab.cwe400;

import org.springframework.web.bind.annotation.*;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

/** Uncontrolled Resource Consumption (CWE-400) - versiones VULNERABLES. */
@RestController
@RequestMapping("/api/cwe400")
public class ResourceVulnerableController {

    private final Map<String, byte[]> cache = new ConcurrentHashMap<>();

    // v1: tamano de memoria controlado por el usuario
    @GetMapping("/v1/vuln")
    public int v1(@RequestParam int size) {
        byte[] buffer = new byte[size];
        return buffer.length;
    }

    // v2: duracion del bloqueo del hilo controlada por cabecera (tope aparente mal aplicado)
    @GetMapping("/v2/vuln")
    public String v2(@RequestHeader("X-Delay") long delay) throws InterruptedException {
        long millis = Math.max(delay, 5_000);
        Thread.sleep(millis);
        return "ok";
    }

    // v3: ReDoS (backtracking polinomico de grado alto)
    public record Input(String value) { }

    @PostMapping("/v3/vuln")
    public boolean v3(@RequestBody Input input) {
        return Pattern.compile("(.*a){15}").matcher(input.value()).matches();
    }

    // v4: bomba gzip + cache sin limite
    @PostMapping(value = "/v4/vuln/{key}", consumes = "application/octet-stream")
    public int v4(@PathVariable String key, @RequestBody byte[] compressed) throws IOException {
        byte[] data = inflate(compressed);
        cache.put(key, data);
        return data.length;
    }

    private byte[] inflate(byte[] compressed) throws IOException {
        try (GZIPInputStream in = new GZIPInputStream(new ByteArrayInputStream(compressed))) {
            return in.readAllBytes();
        }
    }
}
