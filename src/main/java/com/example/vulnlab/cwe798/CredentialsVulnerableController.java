package com.example.vulnlab.cwe798;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.web.bind.annotation.*;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.HexFormat;

/** Hard-coded Credentials (CWE-798) - versiones VULNERABLES. Todos los secretos son ficticios. */
@RestController
@RequestMapping("/api/cwe798")
public class CredentialsVulnerableController {

    private static final String DB_USER = "lab_report";
    private static final String[] DB_PASSWORD_PARTS = {"FAKE", "db", "Passw0rd"};

    private final String signingKey;

    public CredentialsVulnerableController(@Value("${lab.cwe798.signing-key}") String signingKey) {
        this.signingKey = signingKey;
    }

    // v1: contrasena literal en la comparacion
    @PostMapping("/v1/vuln")
    public boolean v1(@RequestHeader("X-Password") String password) {
        return "FAKE-Admin-P4ss!".equals(password);
    }

    // v2: clave de API como constante en otra clase
    @GetMapping("/v2/vuln")
    public boolean v2(@RequestParam String apiKey) {
        return LabSecrets.API_KEY.equals(apiKey);
    }

    // v3: clave de firma versionada en application.properties
    @PostMapping("/v3/vuln")
    public String v3(@RequestBody String message) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(signingKey.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return HexFormat.of().formatHex(mac.doFinal(message.getBytes(StandardCharsets.UTF_8)));
    }

    // v4: credenciales de base de datos "ofuscadas" uniendo fragmentos
    @GetMapping("/v4/vuln")
    public boolean v4() throws SQLException {
        String password = String.join("-", DB_PASSWORD_PARTS);
        String url = "jdbc:h2:mem:reports798";
        try (Connection connection = DriverManager.getConnection(url, DB_USER, password)) {
            return connection.isValid(1);
        }
    }
}
