package com.example.vulnlab.cwe400;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.GZIPInputStream;

/** Uncontrolled Resource Consumption - versiones CORREGIDAS. */
@RestController
@RequestMapping("/api/cwe400")
public class ResourceSafeController {

    private static final int MAX_SIZE = 1_000_000;
    private static final int MAX_COMPRESSED = 100_000;
    private static final int MAX_ENTRIES = 20;

    private final Map<String, byte[]> cache = Collections.synchronizedMap(
            new LinkedHashMap<>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, byte[]> eldest) {
                    return size() > MAX_ENTRIES;
                }
            });

    // v1: rango permitido
    @GetMapping("/v1/safe")
    public int v1(@RequestParam int size) {
        require(size >= 0 && size <= MAX_SIZE);
        return new byte[size].length;
    }

    // v2: tope superior real
    @GetMapping("/v2/safe")
    public String v2(@RequestHeader("X-Delay") long delay) throws InterruptedException {
        Thread.sleep(Math.max(0, Math.min(delay, 500)));
        return "ok";
    }

    // v3: longitud acotada y comprobacion lineal equivalente sin regex
    public record Input(String value) { }

    @PostMapping("/v3/safe")
    public boolean v3(@RequestBody Input input) {
        String value = input.value();
        require(value != null && value.length() <= 200);
        return value.endsWith("a") && value.chars().filter(c -> c == 'a').count() >= 15
                && value.indexOf('\n') < 0 && value.indexOf('\r') < 0;
    }

    // v4: limite de entrada (sin cargarla entera), de salida descomprimida y cache LRU
    @PostMapping(value = "/v4/safe/{key}", consumes = "application/octet-stream")
    public int v4(@PathVariable String key, HttpServletRequest request) throws IOException {
        require(key.length() <= 64);
        byte[] compressed = request.getInputStream().readNBytes(MAX_COMPRESSED + 1);
        require(compressed.length <= MAX_COMPRESSED);
        try (GZIPInputStream in = new GZIPInputStream(new ByteArrayInputStream(compressed))) {
            byte[] data = in.readNBytes(MAX_SIZE + 1);
            require(data.length <= MAX_SIZE);
            cache.put(key, data);
            return data.length;
        }
    }

    private void require(boolean condition) {
        if (!condition) {
            throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE);
        }
    }
}
