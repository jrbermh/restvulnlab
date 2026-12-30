package com.example.vulnlab.cwe798;

import org.springframework.core.env.Environment;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.HexFormat;

/** Hard-coded Credentials - versiones CORREGIDAS: secretos externos y fallo cerrado. */
@RestController
@RequestMapping("/api/cwe798")
public class CredentialsSafeController {

    private final Environment env;

    public CredentialsSafeController(Environment env) {
        this.env = env;
    }

    // v1: hash BCrypt externo
    @PostMapping("/v1/safe")
    public boolean v1(@RequestHeader("X-Password") String password) {
        return new BCryptPasswordEncoder().matches(password, secret("lab.safe.admin-password-hash"));
    }

    // v2: clave desde el entorno y comparacion en tiempo constante
    @GetMapping("/v2/safe")
    public boolean v2(@RequestHeader("X-Api-Key") String apiKey) {
        return MessageDigest.isEqual(secret("lab.safe.api-key").getBytes(StandardCharsets.UTF_8),
                apiKey.getBytes(StandardCharsets.UTF_8));
    }

    // v3: clave de firma externa
    @PostMapping("/v3/safe")
    public String v3(@RequestBody String message) throws GeneralSecurityException {
        byte[] key = secret("lab.safe.signing-key").getBytes(StandardCharsets.UTF_8);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return HexFormat.of().formatHex(mac.doFinal(message.getBytes(StandardCharsets.UTF_8)));
    }

    // v4: credenciales de base de datos externas
    @GetMapping("/v4/safe")
    public boolean v4() throws SQLException {
        String user = secret("lab.safe.db-user");
        String password = secret("lab.safe.db-password");
        try (Connection connection = DriverManager.getConnection("jdbc:h2:mem:reports798safe", user, password)) {
            return connection.isValid(1);
        }
    }

    private String secret(String property) {
        String value = env.getProperty(property);
        if (value == null || value.isBlank()) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "secreto no configurado");
        }
        return value;
    }
}
